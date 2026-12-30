package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
	"github.com/sheringfords/seigo/internal/tx"
)

func TestRound2_M1_ConcurrentRateLimit20Goroutines(t *testing.T) {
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
				Policy: &config.PolicyConfig{Default: config.DefaultAllow,
					MaxRunsPerWindow: 1,
					Window:           "1m",
				},
			},
		},
	}
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	const N = 20
	var admitted, rejected atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(`{"n":%d}`, idx)
			resp, err := http.Post(ts.URL+"/proxy/limited/charge", "application/json", strings.NewReader(body))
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
		t.Fatalf("20-parallel rate limit failed: admitted=%d rejected=%d upstream=%d (want 1, 19, 1)",
			admitted.Load(), rejected.Load(), upstreamCalls.Load())
	}
}

func TestRound2_C2_QuarantineSpoofing_ApprovalFencing_MandatoryGuards(t *testing.T) {
	var upstreamCalls atomic.Int32
	var lastFenceHeader atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		lastFenceHeader.Store(r.Header.Get("X-Seigo-Fence-Token"))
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
		Targets: map[string]config.TargetConfig{
			"api":   {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
			"gated": {BaseURL: upstream.URL, RequireApproval: true, FenceTokenHeader: true},
			"strict": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				Guards:  &config.GuardPolicy{RequireLease: true, RequireEpoch: true, RequireFencing: true},
			},
		},
	}
	srv := New(Options{
		Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir,
		Auth: AuthConfig{
			AgentTokens:    map[string]string{"alice-tok": "agent-alice", "bob-tok": "agent-bob"},
			OperatorTokens: map[string]string{"op-tok": "ops-1"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doReq := func(method, path, token string, hdrs map[string]string, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 1. Quarantine agent-alice; spoofing X-Seigo-Agent-Id: agent-bob with alice-tok MUST still be blocked (403)!
	qResp, _ := doReq(http.MethodPost, "/v1/quarantine", "op-tok", nil, `{"target":"agent-alice","reason":"compromised"}`)
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("quarantine status=%d", qResp.StatusCode)
	}
	spoofResp, _ := doReq(http.MethodPost, "/proxy/api/pay", "alice-tok", map[string]string{
		"X-Seigo-Agent-Id": "agent-bob",
	}, `{"order":"spoof"}`)
	if spoofResp.StatusCode != http.StatusForbidden || upstreamCalls.Load() != 0 {
		t.Fatalf("spoofed header bypassed quarantine! status=%d upstream=%d", spoofResp.StatusCode, upstreamCalls.Load())
	}

	// Unquarantined agent-bob succeeds.
	bobResp, _ := doReq(http.MethodPost, "/proxy/api/pay", "bob-tok", map[string]string{
		"X-Seigo-Key": "bob-key-1",
	}, `{"order":"legit"}`)
	if bobResp.StatusCode != http.StatusOK || upstreamCalls.Load() != 1 {
		t.Fatalf("healthy bob failed: status=%d upstream=%d", bobResp.StatusCode, upstreamCalls.Load())
	}

	// 2. Principal-scoped replay: alice (even before/without quarantine? test with a 3rd agent or bob vs op?):
	// Let's test unauthenticated /v1/health strips state_dir (C4).
	hResp, hBody := doReq(http.MethodGet, "/v1/health", "", nil, "")
	if hResp.StatusCode != http.StatusOK || strings.Contains(string(hBody), "state_dir") {
		t.Fatalf("unauthenticated /v1/health leaked state_dir: %s", string(hBody))
	}

	// 3. Approval dispatch MUST enforce persisted fencing on locked acct:42!
	lockTok, err := srv.concurrency.Acquire(t.Context(), "acct:42", "other-run", "other-agent", 0, time.Minute)
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	subResp, subBody := doReq(http.MethodPost, "/proxy/gated/transfer", "bob-tok", map[string]string{
		"X-Seigo-Resource-Key": "acct:42",
	}, `{"amount":500}`)
	if subResp.StatusCode != http.StatusAccepted {
		t.Fatalf("submit gated status=%d body=%s", subResp.StatusCode, subBody)
	}
	var subMap map[string]any
	_ = json.Unmarshal(subBody, &subMap)
	gatedRunID := subMap["run_id"].(string)

	// Approve while acct:42 is still locked -> MUST fail with 409 conflict and 0 new upstream calls!
	appBlocked, _ := doReq(http.MethodPost, "/v1/runs/"+gatedRunID+"/approve", "op-tok", nil, `{}`)
	if appBlocked.StatusCode != http.StatusConflict || upstreamCalls.Load() != 1 {
		t.Fatalf("approval bypassed locked resource! status=%d upstream=%d", appBlocked.StatusCode, upstreamCalls.Load())
	}

	// Release lock -> approval now succeeds and propagates X-Seigo-Fence-Token upstream!
	srv.concurrency.Abort(t.Context(), lockTok)
	appOK, _ := doReq(http.MethodPost, "/v1/runs/"+gatedRunID+"/approve", "op-tok", nil, `{}`)
	if appOK.StatusCode != http.StatusOK || upstreamCalls.Load() != 2 {
		t.Fatalf("approval after lock release failed: status=%d upstream=%d", appOK.StatusCode, upstreamCalls.Load())
	}
	ft, _ := lastFenceHeader.Load().(string)
	parsedFT, ftErr := protocol.ParseFenceToken(ft)
	if ftErr != nil || parsedFT.ResourceKey != "acct:42" {
		t.Fatalf("expected RFC-006 X-Seigo-Fence-Token for acct:42, got %q (err=%v)", ft, ftErr)
	}

	// 4. Mandatory guards on target `strict` fail closed when headers are omitted.
	strictResp, _ := doReq(http.MethodPost, "/proxy/strict/op", "bob-tok", nil, `{"x":1}`)
	if strictResp.StatusCode != http.StatusConflict && strictResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mandatory guard target allowed missing headers: status=%d", strictResp.StatusCode)
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("upstream called on mandatory guard violation: %d", upstreamCalls.Load())
	}
}

func TestRound2_H6_H7_H3_M6_PolicyNaN_TrailingJSON_MCPSSE_QueryRedaction(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"boom\"}]}}\n\n"))
		case "/mcp-garbage":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-json-at-all"))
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
				Policy:  &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000"}},
			},
			"open":        {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
			"mcp_sse":     {AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL + "/mcp-sse"},
			"mcp_garbage": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL + "/mcp-garbage"},
		},
	}
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// H7: "NaN" MUST NOT bypass deny_if amount > 1000.
	nanResp, _ := http.Post(ts.URL+"/proxy/api/pay", "application/json", strings.NewReader(`{"amount":"NaN"}`))
	_ = nanResp.Body.Close()
	if nanResp.StatusCode != http.StatusForbidden {
		t.Fatalf("NaN bypassed policy! status=%d, want 403", nanResp.StatusCode)
	}

	// H7/H5: Trailing second JSON object MUST be rejected (400).
	trailResp, _ := http.Post(ts.URL+"/proxy/api/pay", "application/json", strings.NewReader(`{"amount":10}{"amount":999999}`))
	_ = trailResp.Body.Close()
	if trailResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("trailing JSON object accepted! status=%d, want 400", trailResp.StatusCode)
	}

	// H7: Duplicate JSON keys MUST be rejected (400).
	dupResp, _ := http.Post(ts.URL+"/proxy/api/pay", "application/json", strings.NewReader(`{"amount":10,"amount":999999}`))
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate JSON keys accepted! status=%d, want 400", dupResp.StatusCode)
	}

	// H6: Unparsable lease amount ("5,000") MUST fail closed (403), never treated as 0.
	l, err := srv.leases.Issue(t.Context(), lease.Lease{
		AllowedActions: []string{"http:open:post:/pay"},
		ResourcePrefix: "/pay",
		MaxCalls:       5,
		MaxAmount:      model.MustDecimal("50"),
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	lJSON, _ := json.Marshal(l)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/open/pay", strings.NewReader(`{"amount":"5,000"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Seigo-Lease", string(lJSON))
	amtResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = amtResp.Body.Close()
	if amtResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unparsable lease amount '5,000' bypassed lease! status=%d, want 403", amtResp.StatusCode)
	}

	// H3: MCP over SSE (text/event-stream) with isError=true MUST be recorded as FAILED.
	sseResp, _ := http.Post(ts.URL+"/mcp/mcp_sse", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"do_thing","arguments":{"x":1}}}`))
	sseState := sseResp.Header.Get("X-Seigo-State")
	_ = sseResp.Body.Close()
	if sseState != engine.StateFailed {
		t.Fatalf("MCP SSE isError=true state=%q, want FAILED", sseState)
	}

	// H3: Unparsable 200 MCP response MUST be UNCERTAIN (never REPORTED_SUCCESS).
	garbResp, _ := http.Post(ts.URL+"/mcp/mcp_garbage", "application/json",
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"do_thing","arguments":{"x":2}}}`))
	garbState := garbResp.Header.Get("X-Seigo-State")
	_ = garbResp.Body.Close()
	if garbState != engine.StateUncertain {
		t.Fatalf("unparsable MCP 200 state=%q, want UNCERTAIN", garbState)
	}

	// M6: Query-string secret redaction in GET /v1/runs/{id} and GET /v1/runs/{id}/proof.
	qResp, _ := http.Post(ts.URL+"/proxy/open/hook?api_key=supersecret999&env=prod", "application/json", strings.NewReader(`{"ok":1}`))
	qRunID := qResp.Header.Get("X-Seigo-Run-Id")
	_ = qResp.Body.Close()
	runGet, _ := http.Get(ts.URL + "/v1/runs/" + qRunID)
	runBody, _ := io.ReadAll(runGet.Body)
	_ = runGet.Body.Close()
	if strings.Contains(string(runBody), "supersecret999") {
		t.Fatalf("GET /v1/runs/{id} leaked query-string secret: %s", string(runBody))
	}
	proofGet, _ := http.Get(ts.URL + "/v1/runs/" + qRunID + "/proof")
	proofBody, _ := io.ReadAll(proofGet.Body)
	_ = proofGet.Body.Close()
	if strings.Contains(string(proofBody), "supersecret999") {
		t.Fatalf("GET /v1/runs/{id}/proof leaked query-string secret: %s", string(proofBody))
	}
}

func TestRound2_C5_C1_M5_CLI_Proxy_Quarantine_LeaseLost_TxCLI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, _ := proof.LoadOrCreateIdentity(dir)

	// 1. C5: Stale owner CompleteDispatchedRun MUST NOT overwrite UNCERTAIN to REPORTED_SUCCESS!
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	run := store.RunRecord{
		ID: "run_c5_stale", ActionName: "act", IdempotencyKey: "k_c5",
		State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	gen, claimed, err := st.ClaimDispatchLease(context.Background(), run.ID, engine.StatePending, "owner-1", time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano), now)
	if err != nil || !claimed || gen != 1 {
		t.Fatalf("claim lease: gen=%d claimed=%v err=%v", gen, claimed, err)
	}
	// Recovery transitions expired DISPATCHED -> UNCERTAIN.
	recClaimed, err := st.ClaimTransition(context.Background(), run.ID, engine.StateDispatched, engine.StateUncertain, 0, "lease expired", now)
	if err != nil || !recClaimed {
		t.Fatalf("recovery transition failed: %v", err)
	}
	// Stale owner-1 tries to finalize as REPORTED_SUCCESS -> MUST fail with ErrLeaseLost!
	run.State = engine.StateReported
	if err := st.CompleteDispatchedRun(context.Background(), "owner-1", gen, run); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("stale owner overwrote UNCERTAIN! err=%v, want ErrLeaseLost", err)
	}
	after, _ := st.GetRunByID(context.Background(), run.ID)
	if after.State != engine.StateUncertain {
		t.Fatalf("run state=%s, want UNCERTAIN", after.State)
	}

	// 2. C2: CLI engine.Engine enforces Airlock quarantine!
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"charge":    {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo charged", VerifyCmd: "true", Timeout: "5s"},
			"slow_undo": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "sleep 0.25", VerifyCmd: "true", Timeout: "40ms"},
		},
	}
	eng := engine.New(cfg, st, id, dir)
	if _, err := eng.Guards.Airlock.Quarantine(t.Context(), "bad-cli-actor", "tainted"); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName: "charge", IdempotencyKey: "cli-q-1", Actor: "bad-cli-actor",
	}); !errors.Is(err, guard.ErrQuarantined) {
		t.Fatalf("CLI engine bypassed quarantine! err=%v", err)
	}

	// 3. C2 + H3: Stdio MCP proxy enforces Airlock quarantine AND records isError=true as FAILED!
	p, err := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow,
		Scope:    "testmcp",
		Store:    st,
		Identity: id,
		WorkDir:  dir,
		Guard:    guard.Request{AgentID: "bad-mcp-agent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Guards.Airlock.Quarantine(t.Context(), "bad-mcp-agent", "tainted mcp"); err != nil {
		t.Fatal(err)
	}
	var cIn bytes.Buffer
	cIn.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_db","arguments":{"k":1}}}` + "\n")
	var cOut bytes.Buffer
	dInR, dInW := io.Pipe()
	dOutR, dOutW := io.Pipe()
	_ = dInR.Close()
	_ = dOutW.Close()
	_ = p.Serve(context.Background(), testintent.Lines(&cIn), &cOut, dOutR, dInW)
	if !strings.Contains(cOut.String(), "quarantined") {
		t.Fatalf("stdio MCP proxy bypassed quarantine! out=%s", cOut.String())
	}

	// 4. C1: Compensation timeout -> COMPENSATION_UNCERTAIN -> reconcile -> resume -> COMPENSATED!
	coord := tx.NewCoordinatorWithBackend(id, st)
	_, _ = coord.Begin(t.Context(), "tx_c1_timeout")
	_ = coord.AddStep(t.Context(), "tx_c1_timeout", tx.Step{ID: "A", Action: "charge", CompensateAction: "slow_undo"})
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_c1_a", ActionName: "charge", IdempotencyKey: "k_c1_a",
		State: engine.StateReported, CreatedAt: now, UpdatedAt: now,
	})
	_ = coord.CommitStep(t.Context(), "tx_c1_timeout", "A", "run_c1_a")
	rep1, err := coord.FailStepAndCompensate(context.Background(), "tx_c1_timeout", "B", "step B failed", tx.EngineCompensator(eng, "tx_c1_timeout"), tx.WithIdempotentCompensate())
	if err != nil || rep1.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("expected COMPENSATION_UNCERTAIN on inverse timeout, got %+v err=%v", rep1, err)
	}
	compRun, err := st.GetRunByIdempotencyKey(context.Background(), "comp:tx_c1_timeout:A")
	if err != nil {
		t.Fatalf("lookup comp run: %v", err)
	}
	if _, err := eng.Reconcile(context.Background(), engine.ReconcileRequest{
		RunID: compRun.ID, Disposition: engine.DispositionSucceeded, Reason: "confirmed", Actor: "ops",
	}); err != nil {
		t.Fatalf("reconcile comp run: %v", err)
	}
	rep2, err := coord.FailStepAndCompensate(context.Background(), "tx_c1_timeout", "B", "resume", tx.EngineCompensator(eng, "tx_c1_timeout"), tx.WithIdempotentCompensate())
	if err != nil || rep2.FinalState != tx.StateCompensated {
		t.Fatalf("resume after COMPENSATION_UNCERTAIN failed: %+v err=%v", rep2, err)
	}

	// 5. M5: VerifyBundleWithKeys MUST reject bundle when key is NOT in trustedKeys (never self-trust embedded key).
	bundle, err := eng.BuildProof(context.Background(), compRun.ID)
	if err != nil {
		t.Fatalf("build proof: %v", err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := proof.VerifyBundleWithKeys(*bundle, map[string]ed25519.PublicKey{
		proof.KeyIDFor(otherPub): otherPub,
	}); err == nil {
		t.Fatalf("VerifyBundleWithKeys self-trusted embedded key instead of caller trustedKeys!")
	}
	if _, err := proof.VerifyBundleWithKeys(*bundle, map[string]ed25519.PublicKey{
		id.KeyID: id.PublicKey,
	}); err != nil {
		t.Fatalf("VerifyBundleWithKeys rejected valid trusted key: %v", err)
	}

	// 6. C1 CLI: `seigo tx compensate` loads seigo.yaml cleanly (no "is a directory" error).
	binPath := filepath.Join(t.TempDir(), "seigo-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, "../../cmd/seigo")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build seigo binary: %v\n%s", err, out)
	}
	cliDir := t.TempDir()
	yamlCfg := "version: 1\nactions:\n  do_a:\n    policy: { default: allow }\n    command: \"echo done\"\n  undo_a:\n    policy: { default: allow }\n    command: \"echo undone\"\n    verify_cmd: \"true\"\n"
	if err := os.WriteFile(filepath.Join(cliDir, config.DefaultConfigFile), []byte(yamlCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	runCLI := func(args ...string) string {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = cliDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("seigo %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}
	doOut := runCLI("run", "do_a", "--key", "k_do_a", "--state", filepath.Join(cliDir, ".seigo"))
	var doRunID string
	for _, line := range strings.Split(doOut, "\n") {
		if strings.HasPrefix(line, "Run ID:") {
			doRunID = strings.TrimSpace(strings.TrimPrefix(line, "Run ID:"))
		}
	}
	if doRunID == "" {
		t.Fatalf("failed to parse Run ID from seigo run output:\n%s", doOut)
	}
	runCLI("tx", "begin", "t1", "--state", filepath.Join(cliDir, ".seigo"))
	runCLI("tx", "step", "t1", "--step", "s1", "--action", "do_a", "--compensate", "undo_a", "--state", filepath.Join(cliDir, ".seigo"))
	runCLI("tx", "commit-step", "t1", "--step", "s1", "--run", doRunID, "--state", filepath.Join(cliDir, ".seigo"))
	out := runCLI("tx", "compensate", "t1", "--step", "s2", "--reason", "failed", "--state", filepath.Join(cliDir, ".seigo"))
	if !strings.Contains(out, "state=COMPENSATED") {
		t.Fatalf("seigo tx compensate unexpected output: %s", out)
	}
}
