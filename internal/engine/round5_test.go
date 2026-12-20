package engine_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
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
		"charge.create": {
			// --path-as-is is NOT passed: curl normalises x/../101 to /101.
			Command: `curl -fsS -X POST ` + srv.URL + `/charges/{{.id}}`,
			Timeout: "5s",
			Reconcile: &config.ReconcileConfig{
				Driver: "http", URL: srv.URL + "/charges/{{.id}}", ProbeInputs: []string{"id"},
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
		"charge.create": {
			Command: `curl -fsS -X POST ` + srv.URL + `/charges/{{.id}}`, Timeout: "5s",
			Reconcile: &config.ReconcileConfig{Driver: "http", URL: srv.URL + "/charges/{{.id}}", JSONField: "status", JSONEquals: "committed"},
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
			Policy: &config.PolicyConfig{RequireApprovalIf: config.StringList{`env == "prod"`}},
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
	eng, _ := newTestEngine(t, map[string]config.Action{"a.b": {Command: "true", Timeout: "5s"}})
	if _, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "a.b", IdempotencyKey: "k", Inputs: map[string]string{"_http_url": "x"}}); err == nil {
		t.Fatal("reserved key accepted on the CLI path")
	}
}

// Round 5 B1-M1: a creator that crashed while its run was PENDING (nothing
// dispatched, no lease held) no longer bricks the idempotency key.
func TestCrashedPendingCreatorDoesNotBrickKey(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{"a.b": {Command: "true", Timeout: "5s"}})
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
