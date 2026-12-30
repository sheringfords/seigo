package server

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
	"github.com/sheringfords/seigo/internal/tx"
)

func TestRound3_H1_RateLimitAndCircuitBreakerKeyedByTargetNotQuery(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, _ := proof.LoadOrCreateIdentity(dir)

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"limited": {
				BaseURL: upstream.URL,
				Policy:  &config.PolicyConfig{Default: config.DefaultAllow, MaxRunsPerWindow: 1, Window: "1m"},
			},
		},
	}
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// H-1: 20 parallel requests with DISTINCT query params ?n=1..20 MUST admit strictly 1!
	const N = 20
	var admitted, rejected atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			url := fmt.Sprintf("%s/proxy/limited/charge?n=%d", ts.URL, idx)
			resp, err := http.Post(url, "application/json", strings.NewReader(`{"x":1}`))
			if err != nil {
				t.Errorf("req %d: %v", idx, err)
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				admitted.Add(1)
			} else if resp.StatusCode == http.StatusServiceUnavailable {
				rejected.Add(1)
			} else {
				t.Errorf("req %d unexpected status %d", idx, resp.StatusCode)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if admitted.Load() != 1 || rejected.Load() != N-1 || upstreamCalls.Load() != 1 {
		t.Fatalf("H-1 failed: varying ?n=1..20 admitted=%d rejected=%d upstream=%d (want 1, 19, 1)",
			admitted.Load(), rejected.Load(), upstreamCalls.Load())
	}
}

func TestRound3_H2_H3_H5_H6_Ma_FenceRenewal_DottedShadow_CLIApprove_ProbeRedact_PendingRetry(t *testing.T) {
	var slowWrites atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			slowWrites.Add(1)
			time.Sleep(450 * time.Millisecond)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/drop500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/probe":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"committed"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer upstream.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, _ := proof.LoadOrCreateIdentity(dir)

	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"cli_gated": {
				Command:         "echo approved-ran",
				RequireApproval: true,
			},
		},
		Targets: map[string]config.TargetConfig{
			"slowapi": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				Timeout: "2s",
			},
			"dotted": {
				BaseURL: upstream.URL,
				Policy:  &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"payment.amount > 1000"}},
				Guards:  &config.GuardPolicy{AmountField: "payment.amount"},
			},
			"secretprobe": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				Reconcile: &config.ReconcileConfig{
					Driver:       "http",
					AbsentStatus: []int{404},
					URL:          upstream.URL + "/probe?api_key=SUPERSECRET123",
					JSONField:    "status",
					JSONEquals:   "committed",
				},
			},
		},
	}
	srv := New(Options{InsecureLocalDev: true,
		Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir,
		// H-5 approves a CLI shell action over HTTP: an explicit opt-in.
		AllowShellActions: true, Warnings: io.Discard,
		Drivers: map[string]reconcile.Driver{
			"secretprobe": &reconcile.HTTPDriver{
				URL:        upstream.URL + "/probe?api_key=SUPERSECRET123",
				JSONField:  "status",
				JSONEquals: "committed",
				Timeout:    2 * time.Second,
			},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. H-2: Short caller TTL (200ms) on a 450ms upstream MUST be extended to targetTimeout+30s and renewed,
	// blocking concurrent conflicting writer AND returning 200 (never 409 after REPORTED)!
	var status1, status2 atomic.Int32
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/slowapi/slow", strings.NewReader(`{"w":1}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Seigo-Resource-Key", "res:slow")
		req.Header.Set("X-Seigo-Lock-TTL-Ms", "200")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("slow req1: %v", err)
			return
		}
		status1.Store(int32(resp.StatusCode))
		_ = resp.Body.Close()
	}()
	go func() {
		defer wg.Done()
		time.Sleep(150 * time.Millisecond)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/slowapi/slow", strings.NewReader(`{"w":2}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Seigo-Resource-Key", "res:slow")
		req.Header.Set("X-Seigo-Lock-TTL-Ms", "200")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("slow req2: %v", err)
			return
		}
		status2.Store(int32(resp.StatusCode))
		_ = resp.Body.Close()
	}()
	wg.Wait()
	if status1.Load() != http.StatusOK || status2.Load() != http.StatusConflict || slowWrites.Load() != 1 {
		t.Fatalf("H-2 failed: status1=%d status2=%d slowWrites=%d (want 200, 409, 1)",
			status1.Load(), status2.Load(), slowWrites.Load())
	}

	// 2. M-a: Retrying the EXACT SAME idempotency key from req2 (which got transient 409 and stayed PENDING)
	// MUST succeed cleanly now that res:slow is released!
	retryReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/slowapi/slow", strings.NewReader(`{"w":2}`))
	retryReq.Header.Set("Content-Type", "application/json")
	retryReq.Header.Set("X-Seigo-Resource-Key", "res:slow")
	retryResp, err := http.DefaultClient.Do(retryReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = retryResp.Body.Close()
	if retryResp.StatusCode != http.StatusOK {
		t.Fatalf("M-a failed: retry of transiently-conflicted key got %d, want 200", retryResp.StatusCode)
	}

	// 3. H-3: Literal dotted key shadowing nested payment.amount MUST fail closed (403)!
	shadowResp, _ := http.Post(ts.URL+"/proxy/dotted/pay", "application/json",
		strings.NewReader(`{"payment.amount":1,"payment":{"amount":99999}}`))
	_ = shadowResp.Body.Close()
	if shadowResp.StatusCode != http.StatusForbidden {
		t.Fatalf("H-3 failed: literal dotted key bypassed nested deny_if! status=%d, want 403", shadowResp.StatusCode)
	}

	// 4. H-5: Submit require_approval CLI action via engine, then approve via HTTP POST /v1/runs/{id}/approve -> 200!
	cliRes, err := srv.engine.Run(context.Background(), engine.RunRequest{
		ActionName:     "cli_gated",
		IdempotencyKey: "cli-h5-key",
		Inputs:         map[string]string{"env": "prod"},
		Actor:          "cli-agent",
	})
	if err != nil || !cliRes.AwaitingApproval {
		t.Fatalf("H-5 submit cli_gated: res=%+v err=%v", cliRes, err)
	}
	appResp, err := http.Post(ts.URL+"/v1/runs/"+cliRes.Run.ID+"/approve", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	appBody, _ := io.ReadAll(appResp.Body)
	_ = appResp.Body.Close()
	if appResp.StatusCode != http.StatusOK || !strings.Contains(string(appBody), "REPORTED_SUCCESS") {
		t.Fatalf("H-5 failed: HTTP approve of CLI run returned %d: %s", appResp.StatusCode, string(appBody))
	}

	// 5. H-6: Reconcile probe URL secret (?api_key=SUPERSECRET123) MUST be redacted in replay & /probe responses!
	dropResp, _ := http.Post(ts.URL+"/proxy/secretprobe/drop500", "application/json", strings.NewReader(`{"id":"s1"}`))
	_ = dropResp.Body.Close()
	if dropResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 UNCERTAIN on drop500, got %d", dropResp.StatusCode)
	}
	replayResp, _ := http.Post(ts.URL+"/proxy/secretprobe/drop500", "application/json", strings.NewReader(`{"id":"s1"}`))
	replayBody, _ := io.ReadAll(replayResp.Body)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 auto-reconcile on replay, got %d: %s", replayResp.StatusCode, string(replayBody))
	}
	if strings.Contains(string(replayBody), "SUPERSECRET123") {
		t.Fatalf("H-6 failed: replay auto-reconcile leaked probe URL secret: %s", string(replayBody))
	}
}

func TestRound3_Mb_Mc_Md_Me_StrictFloat(t *testing.T) {
	// Strict JSON number grammar in policy.StrictDecimal: reject Go-only "0x1p10" and "1_000".
	for _, bad := range []string{"0x1p10", "1_000", "NaN", "Inf", "-Inf", "5,000", "+10"} {
		if _, ok := policy.StrictDecimal(bad); ok {
			t.Fatalf("StrictDecimal accepted non-JSON number %q", bad)
		}
	}
	if f, ok := policy.StrictDecimal("123.45e2"); !ok || f.String() != "12345" {
		t.Fatalf("StrictDecimal rejected valid JSON number: f=%v ok=%v", f, ok)
	}

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, _ := proof.LoadOrCreateIdentity(dir)

	// M-b: CommitStep rejects empty run_id when backed by store.Backend.
	coord := tx.NewCoordinatorWithBackend(id, st)
	_, _ = coord.Begin(t.Context(), "tx_mb")
	_ = coord.AddStep(t.Context(), "tx_mb", tx.Step{ID: "s1", Action: "act1", CompensateAction: "undo1"})
	if err := coord.CommitStep(t.Context(), "tx_mb", "s1", ""); err == nil {
		t.Fatalf("M-b failed: CommitStep accepted empty run_id with store.Backend")
	}

	// M-c: Resuming compensation BEFORE reconciling an UNCERTAIN inverse MUST stay COMPENSATION_UNCERTAIN (not ABORTED)!
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"slow_undo": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "sleep 0.25", VerifyCmd: "true", Timeout: "40ms"},
		},
		Targets: map[string]config.TargetConfig{
			"mcp_scope": {
				Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 100"}},
			},
		},
	}
	eng := engine.New(cfg, st, id, dir)
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_mc_1", ActionName: "act1", IdempotencyKey: "k_mc_1",
		State: engine.StateReported, CreatedAt: now, UpdatedAt: now,
	})
	_, _ = coord.Begin(t.Context(), "tx_mc")
	_ = coord.AddStep(t.Context(), "tx_mc", tx.Step{ID: "s1", Action: "act1", CompensateAction: "slow_undo"})
	if err := coord.CommitStep(t.Context(), "tx_mc", "s1", "run_mc_1"); err != nil {
		t.Fatal(err)
	}
	rep1, err := coord.FailStepAndCompensate(context.Background(), "tx_mc", "s2", "boom", tx.EngineCompensator(eng, "tx_mc"), tx.WithIdempotentCompensate())
	if err != nil || rep1.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("M-c initial timeout: rep=%+v err=%v", rep1, err)
	}
	// Resume WITHOUT reconciling -> ErrBlindReplayBlocked must map to ErrCompensationUncertain -> stays COMPENSATION_UNCERTAIN!
	rep2, err := coord.FailStepAndCompensate(context.Background(), "tx_mc", "s2", "premature resume", tx.EngineCompensator(eng, "tx_mc"), tx.WithIdempotentCompensate())
	if err != nil || rep2.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("M-c failed: premature resume downgraded COMPENSATION_UNCERTAIN to %s (err=%v)", rep2.FinalState, err)
	}

	// M-d & M-e: Stdio MCP enforces per-target policy (amount > 100 denied) AND marks null/malformed result as UNCERTAIN!
	p, err := proxy.New(proxy.Options{
		Scope:    "mcp_scope",
		Store:    st,
		Identity: id,
		WorkDir:  dir,
		Config:   cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	var cIn, cOut bytes.Buffer
	// Call 1: amount=500 -> denied by target policy (M-e).
	cIn.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":500}}}` + "\n")
	// Call 2: amount=10 -> allowed, downstream returns result: null -> MUST be UNCERTAIN (M-d).
	cIn.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pay","arguments":{"amount":10}}}` + "\n")

	dInR, dInW := io.Pipe()
	dOutR, dOutW := io.Pipe()
	go func() {
		defer func() { _ = dOutW.Close() }()
		sc := bufio.NewScanner(dInR)
		for sc.Scan() {
			// Reply with result: null for call #2!
			_, _ = dOutW.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":null}` + "\n"))
		}
	}()
	_ = p.Serve(context.Background(), testintent.Lines(&cIn), &cOut, dOutR, dInW)
	_ = dInW.Close()
	_ = dOutR.Close()

	lines := strings.Split(strings.TrimSpace(cOut.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected 2 stdio MCP responses, got %d:\n%s", len(lines), cOut.String())
	}
	if !strings.Contains(lines[0], "policy_denied") {
		t.Fatalf("M-e failed: stdio MCP did not enforce target policy: %s", lines[0])
	}
	if !strings.Contains(lines[1], "UNCERTAIN") {
		t.Fatalf("M-d failed: stdio MCP null result did not become UNCERTAIN: %s", lines[1])
	}
}
