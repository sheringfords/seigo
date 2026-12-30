package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
	"github.com/sheringfords/seigo/internal/tx"
)

func TestRound4_N1_40RoundConcurrentSameKeyRace(t *testing.T) {
	var gatedCalls, deniedCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/gated") {
			gatedCalls.Add(1)
		} else {
			deniedCalls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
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
		Actions: map[string]config.Action{
			"cli_app": {Command: "echo ran", RequireApproval: true},
		},
		Targets: map[string]config.TargetConfig{
			"gated": {BaseURL: upstream.URL, RequireApproval: true},
			"denied": {
				BaseURL: upstream.URL,
				Policy:  &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 100"}},
			},
		},
	}
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	const rounds = 40
	const racers = 8

	// 1. 40 rounds of 8 concurrent HTTP racers on the same key for require_approval + approve-after-race.
	for round := 0; round < rounds; round++ {
		key := fmt.Sprintf("race-gated-%d", round)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/gated/gated", strings.NewReader(`{"x":1}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Seigo-Key", key)
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		close(start)
		wg.Wait()

		// ZERO unapproved executions allowed!
		if got := gatedCalls.Load(); got != int32(round) {
			t.Fatalf("round %d: unapproved execution leaked! gatedCalls=%d, want %d", round, got, round)
		}
		rec, err := st.GetRunByIdempotencyKey(context.Background(), key)
		if err != nil || rec.State != engine.StateAwaitingApproval {
			t.Fatalf("round %d: expected AWAITING_APPROVAL, got state=%v err=%v", round, rec, err)
		}
		// Approve and verify EXACTLY 1 execution!
		appResp, err := http.Post(ts.URL+"/v1/runs/"+rec.ID+"/approve", "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("round %d approve: %v", round, err)
		}
		_ = appResp.Body.Close()
		if appResp.StatusCode != http.StatusOK || gatedCalls.Load() != int32(round+1) {
			t.Fatalf("round %d approve failed: status=%d gatedCalls=%d want %d", round, appResp.StatusCode, gatedCalls.Load(), round+1)
		}
	}

	// 2. 40 rounds of 8 concurrent HTTP racers on the same key for deny_if -> ZERO executions!
	for round := 0; round < rounds; round++ {
		key := fmt.Sprintf("race-denied-%d", round)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/denied/pay", strings.NewReader(`{"amount":500}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Seigo-Key", key)
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	if deniedCalls.Load() != 0 {
		t.Fatalf("N-1 deny_if race leaked %d executions, want 0", deniedCalls.Load())
	}

	// 3. 40 rounds of 8 concurrent Engine racers on require_approval CLI action -> ZERO unapproved executions!
	for round := 0; round < rounds; round++ {
		key := fmt.Sprintf("race-cli-%d", round)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, _ := srv.engine.Run(context.Background(), engine.RunRequest{
					ActionName: "cli_app", IdempotencyKey: key, Actor: "cli-racer",
				})
				if res != nil && (res.Run.State == engine.StateReported || res.Run.State == engine.StateVerified) {
					t.Errorf("round %d: CLI require_approval executed without approval!", round)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
}

func TestRound4_N2_CompensationNeverRotatesPastUncertainAttempt(t *testing.T) {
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
			"refund": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "sleep 0.25", VerifyCmd: "true", Timeout: "40ms"},
		},
	}
	eng := engine.New(cfg, st, id, dir)
	coord := tx.NewCoordinatorWithBackend(id, st)

	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	// Commit step A.
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_n2_stepA", ActionName: "charge", IdempotencyKey: "k_n2_a",
		State: engine.StateReported, CreatedAt: now, UpdatedAt: now,
	})
	// Seed attempt #1 (comp:tx_n2:A) as cleanly FAILED.
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_n2_comp1", ActionName: "refund", IdempotencyKey: "comp:tx_n2:A",
		State: engine.StateFailed, ErrorSummary: "validation error", CreatedAt: now, UpdatedAt: now,
	})

	_, _ = coord.Begin(t.Context(), "tx_n2")
	_ = coord.AddStep(t.Context(), "tx_n2", tx.Step{ID: "A", Action: "charge", CompensateAction: "refund"})
	if err := coord.CommitStep(t.Context(), "tx_n2", "A", "run_n2_stepA"); err != nil {
		t.Fatal(err)
	}

	// Attempt 1 rotates to comp:tx_n2:A:2 (since base attempt is FAILED), which times out -> UNCERTAIN!
	rep1, err := coord.FailStepAndCompensate(context.Background(), "tx_n2", "B", "boom", tx.EngineCompensator(eng, "tx_n2"), tx.WithIdempotentCompensate())
	if err != nil || rep1.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("expected COMPENSATION_UNCERTAIN on :2 timeout, got %+v err=%v", rep1, err)
	}
	if _, err := st.GetRunByIdempotencyKey(context.Background(), "comp:tx_n2:A:2"); err != nil {
		t.Fatalf("expected comp:tx_n2:A:2 to exist: %v", err)
	}

	// Resume WITHOUT reconciling :2 -> MUST stay COMPENSATION_UNCERTAIN and NEVER create comp:tx_n2:A:3!
	rep2, err := coord.FailStepAndCompensate(context.Background(), "tx_n2", "B", "resume", tx.EngineCompensator(eng, "tx_n2"), tx.WithIdempotentCompensate())
	if err != nil || rep2.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("expected resume to stay COMPENSATION_UNCERTAIN, got %+v err=%v", rep2, err)
	}
	if _, err := st.GetRunByIdempotencyKey(context.Background(), "comp:tx_n2:A:3"); err == nil {
		t.Fatalf("N-2 violated! comp:tx_n2:A:3 was created despite :2 being UNCERTAIN!")
	}
}

func TestRound4_H6_M4_M5_M6_ReconciliationRedaction_StdioRetry_QuarantineTx_DupKeys(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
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
		Targets: map[string]config.TargetConfig{
			"api": {
				BaseURL: upstream.URL,
				Policy:  &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"a.b.c > 100"}},
			},
			"secretprobe": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
		},
	}
	srv := New(Options{InsecureLocalDev: true,
		Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir,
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

	// 1. H-6 residual: SUPERSECRET123 must NEVER appear in /probe, GET /v1/runs/{id}, /proof, or stored ReconciliationReason!
	dropResp, _ := http.Post(ts.URL+"/proxy/secretprobe/drop500", "application/json", strings.NewReader(`{"id":"h6"}`))
	runID := dropResp.Header.Get("X-Seigo-Run-Id")
	_ = dropResp.Body.Close()

	probeResp, _ := http.Post(ts.URL+"/v1/runs/"+runID+"/probe", "application/json", strings.NewReader(`{}`))
	probeBody, _ := io.ReadAll(probeResp.Body)
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusOK || strings.Contains(string(probeBody), "SUPERSECRET123") {
		t.Fatalf("H-6 /probe leaked secret or failed: status=%d body=%s", probeResp.StatusCode, string(probeBody))
	}
	for _, path := range []string{"/v1/runs/" + runID, "/v1/runs/" + runID + "/proof"} {
		gResp, _ := http.Get(ts.URL + path)
		gBody, _ := io.ReadAll(gResp.Body)
		_ = gResp.Body.Close()
		if strings.Contains(string(gBody), "SUPERSECRET123") {
			t.Fatalf("H-6 %s leaked secret: %s", path, string(gBody))
		}
	}
	stored, _ := st.GetRunByID(context.Background(), runID)
	if strings.Contains(stored.ReconciliationReason, "SUPERSECRET123") {
		t.Fatalf("H-6 stored ReconciliationReason leaked secret: %s", stored.ReconciliationReason)
	}

	// 2. M-5: QuarantineTx blocks unprefixed unseen tx ID "payroll-batch-7" via POST /v1/quarantine scope="tx"!
	qResp, _ := http.Post(ts.URL+"/v1/quarantine", "application/json",
		strings.NewReader(`{"target":"payroll-batch-7","scope":"tx","reason":"halt payroll"}`))
	_ = qResp.Body.Close()
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("M-5 quarantine tx status=%d", qResp.StatusCode)
	}
	txReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/secretprobe/ok", strings.NewReader(`{"ok":1}`))
	txReq.Header.Set("Content-Type", "application/json")
	txReq.Header.Set("X-Seigo-Tx-Id", "payroll-batch-7")
	txResp, _ := http.DefaultClient.Do(txReq)
	_ = txResp.Body.Close()
	if txResp.StatusCode != http.StatusForbidden {
		t.Fatalf("M-5 failed: quarantined unprefixed tx payroll-batch-7 got %d, want 403", txResp.StatusCode)
	}

	// 3. M-6: Case-folded duplicate JSON keys & partial-prefix dotted shadows rejected fail-closed!
	dupCaseResp, _ := http.Post(ts.URL+"/proxy/api/pay", "application/json",
		strings.NewReader(`{"amount":1,"Amount":99999}`))
	_ = dupCaseResp.Body.Close()
	if dupCaseResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("M-6 failed: case-folded duplicate JSON keys got %d, want 400", dupCaseResp.StatusCode)
	}
	partialShadowResp, _ := http.Post(ts.URL+"/proxy/api/pay", "application/json",
		strings.NewReader(`{"a.b":{"c":99999},"a":{"b":{"c":1}}}`))
	_ = partialShadowResp.Body.Close()
	if partialShadowResp.StatusCode != http.StatusForbidden {
		t.Fatalf("M-6 failed: partial-prefix dotted shadow bypassed deny_if! got %d, want 403", partialShadowResp.StatusCode)
	}

	// 4. M-4: Stdio MCP transient 409 RETRYABLE_CONFLICT retries cleanly once fence clears!
	lockTok, err := srv.concurrency.Acquire(t.Context(), "res:stdio409", "other", "other-agent", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	p, err := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow,
		Scope:    "stdio_retry",
		Store:    st,
		Identity: id,
		WorkDir:  dir,
		Guard:    guard.Request{ResourceKey: "res:stdio409"},
	})
	if err != nil {
		t.Fatal(err)
	}
	callJSON := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{"v":1}}}` + "\n"

	// Attempt 1 while locked -> resource_conflict (run transitions to RETRYABLE_CONFLICT).
	var cIn1, cOut1 bytes.Buffer
	cIn1.WriteString(callJSON)
	dInR1, dInW1 := io.Pipe()
	dOutR1, dOutW1 := io.Pipe()
	_ = dInR1.Close()
	_ = dOutW1.Close()
	_ = p.Serve(context.Background(), testintent.Lines(&cIn1), &cOut1, dOutR1, dInW1)
	if !strings.Contains(cOut1.String(), "resource_conflict") {
		t.Fatalf("M-4 attempt 1 expected resource_conflict, got: %s", cOut1.String())
	}

	// Release lock -> Attempt 2 with exact same call MUST succeed!
	if err := srv.concurrency.Abort(t.Context(), lockTok); err != nil {
		t.Fatal(err)
	}
	var cIn2, cOut2 bytes.Buffer
	cIn2.WriteString(callJSON)
	dInR2, dInW2 := io.Pipe()
	dOutR2, dOutW2 := io.Pipe()
	go func() {
		defer func() { _ = dOutW2.Close() }()
		sc := bufio.NewScanner(dInR2)
		for sc.Scan() {
			_, _ = dOutW2.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":"ok"}]}}` + "\n"))
		}
	}()
	_ = p.Serve(context.Background(), testintent.Lines(&cIn2), &cOut2, dOutR2, dInW2)
	_ = dInW2.Close()
	_ = dOutR2.Close()

	var resp2 struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(cOut2.Bytes()), &resp2); err != nil || resp2.Result.IsError {
		t.Fatalf("M-4 attempt 2 after lock release failed: %s (err=%v)", cOut2.String(), err)
	}
}
