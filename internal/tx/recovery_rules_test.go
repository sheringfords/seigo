package tx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// ruleSaga is a saga in a real store, whose steps refer to rows of real runs.
type ruleSaga struct {
	t  *testing.T
	c  *Coordinator
	st *store.Store
	id *proof.Identity
}

func newRuleSaga(t *testing.T, steps ...Step) *ruleSaga {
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
	w := &ruleSaga{t, NewCoordinatorWithBackend(id, st), st, id}
	if _, err := w.c.Begin(context.Background(), "tx"); err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		w.add(s)
	}
	return w
}

func (w *ruleSaga) add(s Step) {
	w.t.Helper()
	if s.Action == "" {
		s.Action = s.ID
	}
	if err := w.c.AddStep(context.Background(), "tx", s); err != nil {
		w.t.Fatal(err)
	}
}

func (w *ruleSaga) run(id, state, disposition string) string {
	w.t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, _, err := w.st.CreateRunIfNotExists(context.Background(), store.RunRecord{ID: "run-" + id, ActionName: id, IdempotencyKey: "key-" + id,
		State: state, ReconciliationDisposition: disposition, CreatedAt: now, UpdatedAt: now}); err != nil {
		w.t.Fatal(err)
	}
	return "run-" + id
}

func (w *ruleSaga) commit(ids ...string) {
	w.t.Helper()
	for _, id := range ids {
		if err := w.c.CommitStep(context.Background(), "tx", id, w.run(id, store.StateVerified, "")); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *ruleSaga) saga() *Saga {
	w.t.Helper()
	s, err := w.c.Get(context.Background(), "tx")
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// both runs the two ways to recover from the failure of a step on the same
// saga. It wants both to refuse with want and to undo nothing.
func (w *ruleSaga) bothRefuse(failed string, want error) {
	w.t.Helper()
	never := func(_ context.Context, s Step) error {
		w.t.Errorf("step %s was undone", s.ID)
		return nil
	}
	if _, err := w.c.FailStepAndCompensate(context.Background(), "tx", failed, "x", never, WithIdempotentCompensate()); !errors.Is(err, want) {
		w.t.Errorf("compensate: %v, want %v", err, want)
	}
	if _, err := w.c.RepairStep(context.Background(), "tx", failed, "x", RepairOptions{Compensate: never, AcceptOrphans: true}); !errors.Is(err, want) {
		w.t.Errorf("repair: %v, want %v", err, want)
	}
	if s := w.saga(); s.State != StateOpen || s.Repair != nil {
		w.t.Errorf("a refusal changed the saga: %s %+v", s.State, s.Repair)
	}
}

// An inverse is sent again only after an error that says it was not applied.
func TestUnknownCompensationErrorIsUncertain(t *testing.T) {
	for _, c := range []struct {
		err   error
		state string
	}{
		{errors.New("502 bad gateway"), StepCompensationUncertain},
		{fmt.Errorf("%w: 422 already refunded", ErrCompensationRejected), StepCompensationFailed},
		{fmt.Errorf("%w: %w", ErrCompensationRejected, context.DeadlineExceeded), StepCompensationUncertain},
		{fmt.Errorf("%w: %w", ErrCompensationRejected, ErrCompensationUncertain), StepCompensationUncertain},
	} {
		for _, repair := range []bool{false, true} {
			w := newRuleSaga(t, Step{ID: "a", CompensateAction: "undo"})
			w.commit("a")
			sent := 0
			undo := func(context.Context, Step) error { sent++; return c.err }
			for range 2 {
				if repair {
					_, _ = w.c.RepairStep(context.Background(), "tx", "a", "x", RepairOptions{Compensate: undo})
				} else {
					_, _ = w.c.FailStepAndCompensate(context.Background(), "tx", "a", "x", undo)
				}
			}
			want := 1
			if c.state == StepCompensationFailed && repair {
				want = 2 // known as not applied, so the same plan tries it again
			}
			if got := w.saga().Steps["a"].State; got != c.state || c.state == StepCompensationUncertain && sent != 1 || sent > 2 || repair && sent != want {
				t.Errorf("%v (repair %v): %s after %d attempts, want %s", c.err, repair, got, sent, c.state)
			}
		}
	}
}

// The order of the steps around the pivot is part of the DAG, so nothing can
// commit in another one.
func TestPivotOrderIsEnforcedOnExecution(t *testing.T) {
	w := newRuleSaga(t, Step{ID: "book", CompensateAction: "cancel"}, Step{ID: "look", Effect: effectReadOnly},
		Step{ID: "pay", Effect: effectPivot}, Step{ID: "mail"}, Step{ID: "peek", Effect: effectReadOnly})
	s := w.saga()
	for id, want := range map[string][]string{"book": nil, "look": nil, "pay": {"book"}, "mail": {"pay"}, "peek": nil} {
		if got := s.Steps[id].DependsOn; !slices.Equal(got, want) {
			t.Errorf("%s depends on %v, want %v", id, got, want)
		}
	}
	for _, id := range []string{"pay", "mail"} {
		if err := w.c.CommitStep(t.Context(), "tx", id, w.run(id, store.StateVerified, "")); err == nil {
			t.Errorf("%s committed before what it was ordered after", id)
		}
	}
	w.commit("peek", "book")
	for _, id := range []string{"pay", "mail"} {
		if err := w.c.CommitStep(t.Context(), "tx", id, "run-"+id); err != nil {
			t.Error(err)
		}
	}

	w = newRuleSaga(t, Step{ID: "send"})
	if err := w.c.AddStep(t.Context(), "tx", Step{ID: "pay", Action: "pay", Effect: effectPivot}); !errors.Is(err, ErrPivotOrdering) {
		t.Errorf("a step without an inverse was put before a pivot: %v", err)
	}
}

// Both ways to recover ask the same question about the pivot, and a pivot whose
// run has no known outcome counts as committed.
func TestPivotBlocksBothRecoveries(t *testing.T) {
	steps := []Step{{ID: "a", CompensateAction: "undo"}, {ID: "p", Effect: effectPivot}, {ID: "z"}}
	w := newRuleSaga(t, steps...)
	w.commit("a", "p")
	w.bothRefuse("a", ErrPivotCommitted)

	for _, state := range []string{store.StateUncertain, store.StateDispatched, store.StatePending, store.StateAwaitingApproval, store.StateReported, store.StateVerified} {
		w := newRuleSaga(t, steps...)
		w.commit("a")
		if err := w.c.AttachRun(context.Background(), "tx", "p", w.run("p", state, "")); err != nil {
			t.Fatal(err)
		}
		w.bothRefuse("a", ErrPivotCommitted)
		w.bothRefuse("p", ErrPivotCommitted)
	}
	for _, r := range [][2]string{{store.StateFailed, ""}, {store.StateRetryableConflict, ""}, {store.StateReconciled, store.DispositionFailed}, {store.StateReconciled, store.DispositionRolledBack}} {
		w := newRuleSaga(t, steps...)
		w.commit("a")
		// Somebody says that the pivot failed, and no run shows it.
		w.bothRefuse("p", ErrStepRunUnknown)
		if err := w.c.AttachRun(context.Background(), "tx", "p", w.run("p", r[0], r[1])); err != nil {
			t.Fatal(err)
		}
		rep, err := w.c.FailStepAndCompensate(context.Background(), "tx", "p", "x", func(context.Context, Step) error { return nil })
		if err != nil || !slices.Equal(rep.CompensatedOrder, []string{"a"}) || !slices.Equal(rep.Unlinked, []string{"z"}) {
			t.Errorf("%v: %+v %v", r, rep, err)
		}
	}
}

// A step that was not reported as committed can still have a run that acts.
func TestStepInFlightHoldsCompensation(t *testing.T) {
	steps := []Step{{ID: "a", CompensateAction: "undo"}, {ID: "b", DependsOn: []string{"a"}, CompensateAction: "undo", OperationKey: "key-b"}}
	for state, want := range map[string]error{store.StateDispatched: ErrStepInFlight, store.StateUncertain: ErrStepInFlight,
		store.StatePending: ErrStepInFlight, store.StateVerified: ErrStepUnreported, store.StateReported: ErrStepUnreported} {
		w := newRuleSaga(t, steps...)
		w.commit("a")
		w.run("b", state, "") // found by the key: nobody told the saga about it
		w.bothRefuse("a", want)
		if s := w.saga(); s.Steps["a"].State != StepCommitted {
			t.Errorf("%s: %s", state, s.Steps["a"].State)
		}
	}
	w := newRuleSaga(t, steps...)
	w.commit("a")
	rep, err := w.c.RepairStep(context.Background(), "tx", "a", "x", RepairOptions{Compensate: func(context.Context, Step) error { return nil }})
	if err != nil || !rep.Complete || !slices.Equal(rep.Plan.Unlinked, []string{"b"}) {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestAttachRun(t *testing.T) {
	w := newRuleSaga(t, Step{ID: "a", CompensateAction: "undo"}, Step{ID: "b", CompensateAction: "undo", OperationKey: "key-b"})
	ctx := context.Background()
	if err := w.c.AddStep(ctx, "tx", Step{ID: "c", Action: "c", OperationKey: "key-b"}); !errors.Is(err, ErrRunAlreadyBound) {
		t.Errorf("two steps with one operation key: %v", err)
	}
	if err := w.c.AttachRun(ctx, "tx", "a", w.run("b", store.StateDispatched, "")); err == nil {
		t.Error("a run of another action was attached")
	}
	open := w.run("a", store.StateUncertain, "")
	for range 2 {
		if err := w.c.AttachRun(ctx, "tx", "a", open); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, _, err := w.st.CreateRunIfNotExists(ctx, store.RunRecord{ID: "run-a2", ActionName: "a", IdempotencyKey: "key-a2", State: store.StateVerified, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := w.c.AttachRun(ctx, "tx", "a", "run-a2"); !errors.Is(err, ErrRunAlreadyBound) {
		t.Errorf("a second run hid one without an outcome: %v", err)
	}
	if err := w.c.CommitStep(ctx, "tx", "a", "run-a2"); err == nil {
		t.Error("a second run committed the step of one without an outcome")
	}
	s := w.saga()
	if n := len(slices.DeleteFunc(slices.Clone(s.Events), func(e proof.Event) bool { return e.EventType != "saga_step_run_attached" })); s.Steps["a"].RunID != open || n != 1 {
		t.Errorf("%+v, %d events", s.Steps["a"], n)
	}
}

// A step that keeps its effect is not left without what it was built on unless
// somebody accepts that.
func TestRetainedDependentHoldsRepair(t *testing.T) {
	w := newRuleSaga(t, Step{ID: "a", CompensateAction: "undo"}, Step{ID: "b", DependsOn: []string{"a"}, CompensateAction: "undo"},
		Step{ID: "keep", DependsOn: []string{"b"}, Policy: &StepPolicy{Compensate: CompensateRetain}})
	w.commit("a", "b", "keep")
	ok := func(context.Context, Step) error { return nil }
	if _, err := w.c.RepairStep(context.Background(), "tx", "a", "x", RepairOptions{Compensate: ok}); !errors.Is(err, ErrRetainedDependent) {
		t.Fatalf("%v", err)
	}
	if s := w.saga(); s.Repair != nil || s.Steps["b"].State != StepCommitted {
		t.Fatalf("%+v", s)
	}
	rep, err := w.c.RepairStep(context.Background(), "tx", "a", "x", RepairOptions{Compensate: ok, AcceptOrphans: true})
	if err != nil || !rep.Complete || !slices.Equal(rep.Plan.Orphans, []string{"keep"}) {
		t.Fatalf("%+v %v", rep, err)
	}
}

// engineSaga has one committed step whose inverse is a real command that ends
// without a known outcome, and the engine that runs it.
func engineSaga(t *testing.T) (*ruleSaga, *engine.Engine, func() (*RepairReport, error)) {
	t.Helper()
	w := newRuleSaga(t, Step{ID: "a", CompensateAction: "refund"})
	w.commit("a")
	dir := t.TempDir()
	log := filepath.Join(dir, "sent")
	eng := engine.New(&config.Config{Version: 1, Actions: map[string]config.Action{
		"refund": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo x >> " + log + "; test -e " + filepath.Join(dir, "up"), VerifyCmd: "true", Timeout: "1s"}}}, w.st, w.id, dir)
	repair := func() (*RepairReport, error) {
		return w.c.RepairStep(context.Background(), "tx", "a", "x", RepairOptions{Compensate: EngineCompensator(eng, "tx"), IdempotentCompensate: true})
	}
	t.Cleanup(func() {
		if raw, _ := os.ReadFile(log); strings.Count(string(raw), "x") > 2 {
			t.Errorf("the inverse was sent %d times", strings.Count(string(raw), "x"))
		}
	})
	if rep, err := repair(); err != nil || !slices.Equal(rep.Uncertain, []string{"a"}) {
		t.Fatalf("%+v %v", rep, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "up"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return w, eng, repair
}

// Between "the inverse was not applied" and a new key there must be the time in
// which the old request can still arrive.
func TestNoNewKeyInsideTheSettlingWindow(t *testing.T) {
	w, eng, repair := engineSaga(t)
	ctx := context.Background()
	run, err := w.st.GetRunByIdempotencyKey(ctx, compensationKey("tx", "a", 1))
	if err != nil {
		t.Fatal(err)
	}
	// Reconciled past the engine, as versions before v1.2 did at once.
	run.State, run.ReconciliationDisposition, run.ReconciledAt = store.StateReconciled, store.DispositionFailed, time.Now().UTC().Format(time.RFC3339Nano)
	if err := w.st.Reconcile(ctx, w.id, *run, run.UpdatedAt, proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventReconciled, TimestampUTC: run.ReconciledAt}); err != nil {
		t.Fatal(err)
	}
	if rep, err := repair(); err != nil || !slices.Equal(rep.Uncertain, []string{"a"}) {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := w.st.GetRunByIdempotencyKey(ctx, compensationKey("tx", "a", 2)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a second key was used: %v", err)
	}
	eng.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if rep, err := repair(); err != nil || !rep.Complete {
		t.Fatalf("%+v %v", rep, err)
	}
}

// The intent of a resolution is on record before the run is settled, so a crash
// between the two cannot leave them apart.
func TestResolutionSurvivesCrashBetweenRunAndSaga(t *testing.T) {
	w, eng, repair := engineSaga(t)
	ctx := context.Background()
	settle := EngineSettler(eng, "tx")
	crash := errors.New("the process died")
	resolve := func(outcome string, settle SettleFunc) error {
		_, err := w.c.ResolveStep(ctx, "tx", "a", ResolveRequest{Outcome: outcome, Reason: "looked", Actor: "ana", Settle: settle})
		return err
	}
	if err := resolve(ResolveApplied, func(ctx context.Context, step Step, applied bool, reason, actor string) ([]RunEvidence, error) {
		if _, err := settle(ctx, step, applied, reason, actor); err != nil {
			t.Fatal(err)
		}
		return nil, crash
	}); !errors.Is(err, crash) {
		t.Fatal(err)
	}
	run, err := w.st.GetRunByIdempotencyKey(ctx, compensationKey("tx", "a", 1))
	if err != nil || run.ReconciliationDisposition != store.DispositionSucceeded {
		t.Fatalf("%+v %v", run, err)
	}
	if st := w.saga().Steps["a"]; st.State != StepCompensationUncertain || st.Resolving == nil || st.Resolving.Outcome != ResolveApplied {
		t.Fatalf("%+v", st)
	}
	// Meanwhile nothing else may decide about the step.
	if err := resolve(ResolveNotApplied, settle); !errors.Is(err, ErrResolutionConflict) {
		t.Errorf("the opposite resolution: %v", err)
	}
	if _, err := repair(); !errors.Is(err, ErrResolutionConflict) {
		t.Errorf("repair: %v", err)
	}
	if err := resolve(ResolveApplied, settle); err != nil {
		t.Fatal(err)
	}
	if st := w.saga().Steps["a"]; st.State != StepCompensated || st.Resolving != nil {
		t.Fatalf("%+v", st)
	}
}

// Only the run of the last attempt is settled, and a run whose outcome is known
// is contradicted in neither direction.
func TestSettleIsSymmetric(t *testing.T) {
	step := Step{ID: "a"}
	for _, c := range []struct {
		states  [][2]string
		applied bool
		ok      bool
	}{
		{[][2]string{{store.StateVerified, ""}}, true, true},
		{[][2]string{{store.StateVerified, ""}}, false, false},
		{[][2]string{{store.StateFailed, ""}}, true, false},
		{[][2]string{{store.StateFailed, ""}}, false, true},
		{[][2]string{{store.StateReconciled, store.DispositionFailed}}, true, false},
		{[][2]string{{store.StateReconciled, store.DispositionSucceeded}}, false, false},
		{[][2]string{{store.StateUncertain, ""}, {store.StateUncertain, ""}}, true, false},
		{[][2]string{{store.StateFailed, ""}, {store.StateUncertain, ""}}, true, true},
		{[][2]string{{store.StateAwaitingApproval, ""}}, false, false},
	} {
		w := newRuleSaga(t)
		now := time.Now().UTC().Format(time.RFC3339Nano)
		for i, s := range c.states {
			if _, _, err := w.st.CreateRunIfNotExists(context.Background(), store.RunRecord{ID: fmt.Sprint("r", i), ActionName: "undo", IdempotencyKey: compensationKey("tx", "a", i+1),
				State: s[0], ReconciliationDisposition: s[1], CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
		}
		_, err := EngineSettler(engine.New(&config.Config{}, w.st, w.id, t.TempDir()), "tx")(context.Background(), step, c.applied, "r", "ana")
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrSettleRefused) {
			t.Errorf("%v applied=%v: %v", c.states, c.applied, err)
		}
		if !c.ok {
			for i, s := range c.states {
				if run, _ := w.st.GetRunByID(context.Background(), fmt.Sprint("r", i)); run.State != s[0] {
					t.Errorf("%v: a refusal changed run %d to %s", c.states, i, run.State)
				}
			}
		}
	}
}
