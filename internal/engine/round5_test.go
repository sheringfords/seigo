package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Round 5 B1-C2: an agent-controlled input such as id="x/../101" must never
// steer the probe to a different resource than the effect wrote. Before the fix
// the effect (curl) normalised the path to /charges/101 while the probe asked
// for /charges/x/../101, got 404, concluded CONFIRMED_ABSENT and authorised a
// second POST.
func TestProbeSteeringCannotCauseDoubleExecution(t *testing.T) {
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			posts.Add(1)
			w.WriteHeader(http.StatusInternalServerError) // committed, ack lost
		case r.URL.Path == "/charges/101":
			_, _ = w.Write([]byte(`{"status":"committed"}`))
		default:
			w.WriteHeader(http.StatusNotFound) // naive probe target: "absent"
		}
	}))
	defer srv.Close()

	eng, _ := newTestEngine(t, map[string]config.Action{
		"charge.create": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			// --path-as-is is NOT passed: curl normalises x/../101 to /101.
			Command: `curl -fsS -X POST ` + srv.URL + `/charges/{{.id}}`,
			Timeout: "5s",
			Reconcile: &config.ReconcileConfig{
				Driver: "http", AbsentStatus: []int{404}, URL: srv.URL + "/charges/{{.id}}", ProbeInputs: []string{"id"},
				JSONField: "status", JSONEquals: "committed",
			},
		},
	})
	ctx := context.Background()
	steer := map[string]string{"id": "x/../101"}
	res1, err := eng.Run(ctx, engine.RunRequest{ActionName: "charge.create", IdempotencyKey: "steer-1", Inputs: steer})
	if err != nil || res1.Run.State != engine.StateUncertain || posts.Load() != 1 {
		t.Fatalf("first attempt: err=%v state=%v posts=%d", err, res1.Run.State, posts.Load())
	}
	res2, err := eng.Run(ctx, engine.RunRequest{ActionName: "charge.create", IdempotencyKey: "steer-1", Inputs: steer})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) {
		t.Fatalf("steered probe must be inconclusive and block replay, got err=%v", err)
	}
	if res2.RetriedAfterAbsent || posts.Load() != 1 {
		t.Fatalf("DOUBLE EXECUTION: posts=%d retried=%v", posts.Load(), res2.RetriedAfterAbsent)
	}
	if res2.ProbeResult == nil || !strings.Contains(res2.ProbeResult.Reason, "unsafe probe URL") {
		t.Fatalf("expected unsafe probe URL verdict, got %+v", res2.ProbeResult)
	}

	// An input the operator did not declare in probe_inputs is invisible.
	eng2, _ := newTestEngine(t, map[string]config.Action{
		"charge.create": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: `curl -fsS -X POST ` + srv.URL + `/charges/{{.id}}`, Timeout: "5s",
			Reconcile: &config.ReconcileConfig{Driver: "http", AbsentStatus: []int{404}, URL: srv.URL + "/charges/{{.id}}", JSONField: "status", JSONEquals: "committed"},
		},
	})
	posts.Store(0)
	_, _ = eng2.Run(ctx, engine.RunRequest{ActionName: "charge.create", IdempotencyKey: "steer-2", Inputs: map[string]string{"id": "7"}})
	_, err = eng2.Run(ctx, engine.RunRequest{ActionName: "charge.create", IdempotencyKey: "steer-2", Inputs: map[string]string{"id": "7"}})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) || posts.Load() != 1 {
		t.Fatalf("undeclared probe input must not resolve: err=%v posts=%d", err, posts.Load())
	}
}

// Round 5 B1-M4: an inline approval of a run that a require_approval_if rule
// (not require_approval) gated is recorded in the signed log.
func TestInlineApprovalRecordedForPolicyRule(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"db.migrate": {
			Command: "true", Timeout: "5s",
			Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: config.StringList{`env == "prod"`}},
		},
	})
	res, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName: "db.migrate", IdempotencyKey: "m1", Inputs: map[string]string{"env": "prod"}, Approve: true, Actor: "sre",
	})
	if err != nil || res.Run.State == engine.StateAwaitingApproval {
		t.Fatalf("inline approve: err=%v state=%v", err, res.Run.State)
	}
	if !hasEvent(t, eng, res.Run.ID, "approved") {
		t.Fatal("policy-triggered inline approval was not recorded")
	}
}

// Round 5 B1-C1: the CLI (engine.Run) path rejects reserved input keys.
func TestCLIRejectsReservedInputs(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{"a.b": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true", Timeout: "5s"}})
	if _, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "a.b", IdempotencyKey: "k", Inputs: map[string]string{"_http_url": "x"}}); err == nil {
		t.Fatal("reserved key accepted on the CLI path")
	}
}

// Round 5 B1-M1: a creator that crashed while its run was PENDING (nothing
// dispatched, no lease held) no longer bricks the idempotency key.
func TestCrashedPendingCreatorDoesNotBrickKey(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{"a.b": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true", Timeout: "5s"}})
	eng.PendingStaleAfter = time.Nanosecond
	inputs := map[string]string{"x": "1"}
	hash, _ := proof.HashInputs(inputs)
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	if _, _, err := eng.Store.CreateRunIfNotExists(context.Background(), store.RunRecord{
		ID: "run_crashed", ActionName: "a.b", IdempotencyKey: "pk-1", Inputs: inputs, InputHash: hash,
		State: engine.StatePending, CreatedAt: old, UpdatedAt: old,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "a.b", IdempotencyKey: "pk-1", Inputs: inputs})
	if err != nil || res.Run.ID != "run_crashed" || res.Run.State != engine.StateReported {
		t.Fatalf("stale PENDING key must be reclaimed and dispatched once: err=%v run=%+v", err, res)
	}
}

// TestCircuitLimitHoldsForSimultaneousRuns starts many runs at once under a
// breaker limit of one. A run in flight takes the place, so the actions never
// overlap, and a refused key works later.
func TestCircuitLimitHoldsForSimultaneousRuns(t *testing.T) {
	log := filepath.Join(t.TempDir(), "log")
	eng, _ := newTestEngine(t, map[string]config.Action{"slow.write": {
		Command: "echo start >> " + log + " && sleep 0.3 && echo end >> " + log, Timeout: "10s",
		Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 1},
	}})
	run := func(i int) error {
		_, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "slow.write", IdempotencyKey: fmt.Sprint("k", i)})
		return err
	}
	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { errs[i] = run(i) })
	}
	wg.Wait()
	refused := -1
	for i, err := range errs {
		if errors.Is(err, policy.ErrCircuitBreakerOpen) {
			refused = i
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if refused < 0 {
		t.Fatal("no run was refused")
	}
	if err := run(refused); err != nil {
		t.Fatalf("the refusal used the key up: %v", err)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Fields(string(raw)) {
		if want := []string{"start", "end"}[i%2]; line != want {
			t.Fatalf("two runs overlapped:\n%s", raw)
		}
	}
}

// TestCircuitRefusalCostsNoLeaseCall: one run is in flight and the breaker
// refuses another one again and again. The lease has calls for both.
func TestCircuitRefusalCostsNoLeaseCall(t *testing.T) {
	eng, dir := newTestEngine(t, map[string]config.Action{"wait": {
		Command: "touch started; while [ ! -e go ]; do sleep 0.02; done", Timeout: "20s", Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 1},
	}})
	l, err := lease.NewManagerWithBackend(eng.Identity, eng.Store).Issue(t.Context(), lease.Lease{AllowedActions: []string{"wait"}, MaxCalls: 2,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(l)
	run := func(key string) error {
		_, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "wait", IdempotencyKey: key, Guard: guard.Request{RawLease: string(raw)}})
		return err
	}
	first := make(chan error, 1)
	go func() { first <- run("k1") }()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal("the first run did not start")
		}
	}
	for range 4 {
		if err := run("k2"); !errors.Is(err, policy.ErrCircuitBreakerOpen) {
			t.Errorf("k2 beside k1: %v", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := run("k2"); err != nil {
		t.Fatalf("k2 after k1: %v", err)
	}
	if err := run("k3"); !errors.Is(err, guard.ErrLeaseDenied) {
		t.Fatalf("k3, a third call: %v", err)
	}
}
