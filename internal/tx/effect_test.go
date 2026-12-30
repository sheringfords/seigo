package tx_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

func newCoord(t *testing.T) *tx.Coordinator {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tx.NewCoordinator(id, dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Round 5 B1-H6: nothing after a pivot step may need compensation, and a pivot
// step can never declare one.
func TestPivotStepOrderingRules(t *testing.T) {
	c := newCoord(t)
	c.SetEffectResolver(func(action string) string {
		return map[string]string{"wire.send": "pivot", "user.create": "compensatable", "email.send": "idempotent"}[action]
	})
	if _, err := c.Begin(t.Context(), "t1"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddStep(t.Context(), "t1", tx.Step{ID: "W", Action: "wire.send", CompensateAction: "wire.recall"}); !errors.Is(err, tx.ErrPivotOrdering) {
		t.Fatalf("pivot with compensate_action must be rejected, got %v", err)
	}
	mustAdd := func(st tx.Step) {
		t.Helper()
		if err := c.AddStep(t.Context(), "t1", st); err != nil {
			t.Fatalf("AddStep %s: %v", st.ID, err)
		}
	}
	mustAdd(tx.Step{ID: "A", Action: "user.create", CompensateAction: "user.delete"})
	mustAdd(tx.Step{ID: "W", Action: "wire.send", DependsOn: []string{"A"}})
	for _, bad := range []tx.Step{
		{ID: "B", Action: "user.create", CompensateAction: "user.delete"}, // compensatable after pivot
		{ID: "C", Action: "email.send", CompensateAction: "email.recall"}, // any compensation after pivot
		{ID: "D", Action: "other", Effect: "pivot"},                       // second pivot
	} {
		if err := c.AddStep(t.Context(), "t1", bad); !errors.Is(err, tx.ErrPivotOrdering) {
			t.Fatalf("step %s after pivot must be rejected, got %v", bad.ID, err)
		}
	}
	mustAdd(tx.Step{ID: "E", Action: "email.send", DependsOn: []string{"W"}}) // retriable: OK
	s, _ := c.Get(t.Context(), "t1")
	if s.Steps["W"].Effect != "pivot" || s.Steps["E"].Effect != "idempotent" {
		t.Fatalf("effects not resolved from config: W=%q E=%q", s.Steps["W"].Effect, s.Steps["E"].Effect)
	}
}

// Round 5 B1-H6: once a pivot commits, pre-pivot steps are never compensated.
func TestCommittedPivotForbidsBackwardCompensation(t *testing.T) {
	c := newCoord(t)
	if _, err := c.Begin(t.Context(), "t2"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []tx.Step{
		{ID: "A", Action: "user.create", CompensateAction: "user.delete", Effect: "compensatable"},
		{ID: "W", Action: "wire.send", DependsOn: []string{"A"}, Effect: "pivot"},
		{ID: "E", Action: "email.send", DependsOn: []string{"W"}, Effect: "idempotent"},
	} {
		if err := c.AddStep(t.Context(), "t2", st); err != nil {
			t.Fatal(err)
		}
	}
	// Before the pivot commits, backward compensation of A is still allowed.
	if err := c.CommitStep(t.Context(), "t2", "A", "run_a"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitStep(t.Context(), "t2", "W", "run_w"); err != nil {
		t.Fatal(err)
	}
	called := false
	_, err := c.FailStepAndCompensate(context.Background(), "t2", "E", "smtp down", func(context.Context, tx.Step) error {
		called = true
		return nil
	})
	if !errors.Is(err, tx.ErrPivotCommitted) || called {
		t.Fatalf("committed pivot must forbid compensation: err=%v called=%v", err, called)
	}
	if s, _ := c.Get(t.Context(), "t2"); s.State != tx.StateOpen || s.Steps["A"].State != tx.StepCommitted {
		t.Fatalf("saga must stay OPEN for forward recovery: %s / A=%s", s.State, s.Steps["A"].State)
	}
}

func newCompEngine(t *testing.T) (*engine.Engine, store.Backend) {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{
		"user.delete": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true", VerifyCmd: "true", Timeout: "5s"},
	}}
	return engine.New(cfg, st, id, dir), st
}

func seedRun(t *testing.T, st store.Backend, key, state, disposition string) {
	t.Helper()
	now := "2026-01-01T00:00:00Z"
	hash, err := proof.HashInputs(map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	rec := store.RunRecord{
		ID: "run_" + strings.ReplaceAll(key, ":", "_"), ActionName: "user.delete", IdempotencyKey: key,
		Inputs: map[string]string{}, InputHash: hash, State: state, ReconciliationDisposition: disposition,
		CreatedAt: now, UpdatedAt: now,
	}
	if _, _, err := st.CreateRunIfNotExists(context.Background(), rec); err != nil {
		t.Fatalf("seed %s: %v", key, err)
	}
}

// Round 5 B1-M2: a RETRYABLE_CONFLICT run on the BASE compensation key is
// reclaimed, never reported as a spurious "attempt limit exceeded".
func TestCompensatorReclaimsRetryableBaseKey(t *testing.T) {
	eng, st := newCompEngine(t)
	seedRun(t, st, "comp:tx9:A", engine.StateRetryableConflict, "")
	fn := tx.EngineCompensator(eng, "tx9")
	err := fn(context.Background(), tx.Step{ID: "A", CompensateAction: "user.delete"})
	if err != nil && strings.Contains(err.Error(), "attempt limit") {
		t.Fatalf("spurious attempt-limit error: %v", err)
	}
	if err != nil {
		t.Fatalf("reclaim of retryable base key failed: %v", err)
	}
	if _, gErr := st.GetRunByIdempotencyKey(context.Background(), "comp:tx9:A:2"); !errors.Is(gErr, store.ErrNotFound) {
		t.Fatal("compensator rotated to a new key instead of reclaiming the base key")
	}
}

// Round 5 B1-M3: an empty reconciliation disposition is never evidence of success.
func TestCompensatorFailsClosedOnEmptyDisposition(t *testing.T) {
	eng, st := newCompEngine(t)
	seedRun(t, st, "comp:tx8:A", engine.StateReconciled, "")
	fn := tx.EngineCompensator(eng, "tx8")
	err := fn(context.Background(), tx.Step{ID: "A", CompensateAction: "user.delete"})
	if !errors.Is(err, tx.ErrCompensationUncertain) {
		t.Fatalf("empty disposition must fail closed, got %v", err)
	}
}
