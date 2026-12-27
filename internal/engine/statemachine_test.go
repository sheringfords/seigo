package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/store"
)

// TestEngineRunsSatisfyKernelInvariants drives the real engine through
// VERIFIED, UNCERTAIN -> RECONCILED and FAILED (policy) paths and asserts that
// every persisted run satisfies store.CheckRunInvariants and that terminal
// runs are immutable against every store CAS entry point (RFC-001).
func TestEngineRunsSatisfyKernelInvariants(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"ok.act":   {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true", VerifyCmd: "true", Timeout: "5s"},
		"bad.act":  {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "exit 7", Timeout: "5s"},
		"deny.act": {Command: "true", Timeout: "5s", Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 10"}}},
	})
	ctx := context.Background()

	okRes, err := eng.Run(ctx, engine.RunRequest{ActionName: "ok.act", IdempotencyKey: "k-ok"})
	if err != nil || okRes.Run.State != engine.StateVerified {
		t.Fatalf("ok.act: state=%v err=%v", okRes, err)
	}
	badRes, err := eng.Run(ctx, engine.RunRequest{ActionName: "bad.act", IdempotencyKey: "k-bad"})
	if err != nil || badRes.Run.State != engine.StateUncertain {
		t.Fatalf("bad.act: %+v err=%v", badRes, err)
	}
	eng.Now = func() time.Time { return time.Now().Add(time.Minute) }
	if _, err := eng.Reconcile(ctx, engine.ReconcileRequest{RunID: badRes.Run.ID, Disposition: "failed", Reason: "checked target"}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, engine.RunRequest{ActionName: "deny.act", IdempotencyKey: "k-deny", Inputs: map[string]string{"amount": "50"}}); err == nil {
		t.Fatal("expected policy denial")
	}

	runs, err := eng.Store.ListRuns(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 3 {
		t.Fatalf("expected 3 runs, got %d", len(runs))
	}
	for _, r := range runs {
		if err := store.CheckRunInvariants(r); err != nil {
			t.Errorf("run %s violates kernel invariant: %v", r.ID, err)
		}
		if !store.IsTerminal(r.State) {
			t.Errorf("run %s should be terminal, got %s", r.ID, r.State)
			continue
		}
		// Terminal immutability through every CAS entry point.
		if _, _, err := eng.Store.ClaimDispatchLease(ctx, r.ID, r.State, "zombie", "2099-01-01T00:00:00Z", "2026-01-01T00:00:00Z"); !errors.Is(err, store.ErrIllegalTransition) {
			t.Errorf("ClaimDispatchLease out of %s: %v", r.State, err)
		}
		if _, err := eng.Store.TransitionRunState(ctx, r.ID, r.State, engine.StateUncertain, "", "2026-01-01T00:00:00Z"); !errors.Is(err, store.ErrIllegalTransition) {
			t.Errorf("TransitionRunState out of %s: %v", r.State, err)
		}
		forged := r
		forged.State = engine.StateUncertain
		if err := eng.Store.UpdateRun(ctx, forged); !errors.Is(err, store.ErrIllegalTransition) {
			t.Errorf("UpdateRun reopening %s: %v", r.State, err)
		}
		if _, err := eng.Reconcile(ctx, engine.ReconcileRequest{RunID: r.ID, Disposition: "succeeded", Reason: "x"}); !errors.Is(err, engine.ErrNotReconcilable) {
			t.Errorf("Reconcile on terminal %s: %v", r.State, err)
		}
	}
}
