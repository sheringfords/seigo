package tx

// Stale completions and late commits. Evidence class: implementation, over
// the real Coordinator (in-memory saga state; the same mutation closures run
// inside the store transaction with a backend).

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func casSaga(t *testing.T) *Coordinator {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(id, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Begin(t.Context(), "tx"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []Step{
		{ID: "a", Action: "a", CompensateAction: "undo-a"},
		{ID: "b", Action: "b", CompensateAction: "undo-b", DependsOn: []string{"a"}},
	} {
		if err := c.AddStep(t.Context(), "tx", st); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.CommitStep(t.Context(), "tx", "a", "run-a"); err != nil {
		t.Fatal(err)
	}
	return c
}

// While attempt 1 of an inverse is still running, a newer attempt takes over
// and its outcome is recorded. Attempt 1's late outcome, success or failure,
// is refused and changes nothing.
func TestStaleRepairCompletionRefused(t *testing.T) {
	for name, late := range map[string]error{"success": nil, "failure": errors.New("late failure"), "uncertain": ErrCompensationUncertain} {
		t.Run(name, func(t *testing.T) {
			c := casSaga(t)
			ctx := context.Background()
			slow := func(context.Context, Step) error {
				rep, err := c.RepairStep(ctx, "tx", "a", "bad", RepairOptions{Owner: "o", IdempotentCompensate: true,
					Compensate: func(context.Context, Step) error { return fmt.Errorf("%w: newer attempt", ErrCompensationRejected) }})
				if err != nil || len(rep.Failed) != 1 {
					t.Fatalf("takeover: %v %+v", err, rep)
				}
				return late
			}
			_, err := c.RepairStep(ctx, "tx", "a", "bad", RepairOptions{Owner: "o", Compensate: slow})
			if !errors.Is(err, ErrStaleCompletion) {
				t.Fatalf("late completion: %v, want ErrStaleCompletion", err)
			}
			s, _ := c.Get(ctx, "tx")
			if st := s.Steps["a"]; st.State != StepCompensationFailed || st.CompAttempt != 2 {
				t.Fatalf("late completion changed the step: %+v", st)
			}
		})
	}
}

func TestStaleSagaCompensationCompletionRefused(t *testing.T) {
	for name, late := range map[string]error{"success": nil, "failure": errors.New("late failure")} {
		t.Run(name, func(t *testing.T) {
			c := casSaga(t)
			ctx := context.Background()
			slow := func(context.Context, Step) error {
				// The lease of the slow owner expires and another takes over.
				if _, err := c.mutateSaga(ctx, "tx", false, func(s *Saga) error {
					s.CompLeaseExpiresAt = time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				rep, err := c.FailStepAndCompensate(ctx, "tx", "b", "x", func(context.Context, Step) error {
					return fmt.Errorf("%w: newer attempt", ErrCompensationRejected)
				}, WithIdempotentCompensate())
				if err != nil || rep.FinalState != StateAborted {
					t.Fatalf("takeover: %v %+v", err, rep)
				}
				return late
			}
			if _, err := c.FailStepAndCompensate(ctx, "tx", "b", "x", slow); !errors.Is(err, ErrStaleCompletion) {
				t.Fatalf("late completion: %v, want ErrStaleCompletion", err)
			}
			s, _ := c.Get(ctx, "tx")
			if s.State != StateAborted || s.Steps["a"].State != StepCompensationFailed {
				t.Fatalf("late completion changed the saga: %s %+v", s.State, s.Steps["a"])
			}
		})
	}
}

// A step whose effect is absent, being undone or undone cannot commit.
func TestCommitStepOnlyFromPending(t *testing.T) {
	c := casSaga(t)
	for _, state := range []string{StepFailed, StepCompensating, StepCompensated, StepCompensationUncertain, StepCompensationFailed} {
		c.sagas["tx"].Steps["b"].State = state
		if err := c.CommitStep(t.Context(), "tx", "b", "run-b"); !errors.Is(err, ErrIllegalSagaTransition) {
			t.Fatalf("commit from %s: %v", state, err)
		}
		if got := c.sagas["tx"].Steps["b"]; got.State != state || got.RunID != "" {
			t.Fatalf("refused commit changed the step: %+v", got)
		}
	}
	c.sagas["tx"].Steps["b"].State = StepPending
	if err := c.CommitStep(t.Context(), "tx", "b", "run-b"); err != nil {
		t.Fatalf("control: commit from PENDING: %v", err)
	}
}

// Whole-saga compensation does not start under a live repair lease.
func TestCompensationRefusedDuringRepair(t *testing.T) {
	c := casSaga(t)
	ctx := context.Background()
	_, err := c.RepairStep(ctx, "tx", "a", "bad", RepairOptions{Owner: "o", Compensate: func(context.Context, Step) error {
		_, err := c.FailStepAndCompensate(ctx, "tx", "b", "x", func(context.Context, Step) error {
			t.Error("second compensation ran beside the repair")
			return nil
		})
		if !errors.Is(err, ErrRepairInProgress) {
			t.Errorf("compensation during repair: %v", err)
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
}

// An inverse whose earlier attempt has no known outcome is not started again
// unless the executor is declared idempotent.
func TestSagaCompensationNotRepeatedAfterUnknownOutcome(t *testing.T) {
	for _, state := range []string{StepCompensating, StepCompensationUncertain} {
		c := casSaga(t)
		c.sagas["tx"].Steps["a"].State = state
		calls := 0
		undo := func(context.Context, Step) error { calls++; return nil }
		rep, err := c.FailStepAndCompensate(context.Background(), "tx", "b", "x", undo)
		if calls != 0 || (rep != nil && len(rep.CompensatedOrder) != 0) {
			t.Fatalf("from %s: calls=%d err=%v report=%+v", state, calls, err, rep)
		}
		if s, _ := c.Get(t.Context(), "tx"); s.Steps["a"].State != StepCompensationUncertain {
			t.Fatalf("from %s: step is %s", state, s.Steps["a"].State)
		}
		// Control: the same saga proceeds with an idempotent executor.
		if _, err := c.FailStepAndCompensate(context.Background(), "tx", "b", "x", undo, WithIdempotentCompensate()); err != nil || calls != 1 {
			t.Fatalf("control from %s: calls=%d err=%v", state, calls, err)
		}
	}
}

// A caller declares a step; it cannot supply the coordinator's own state.
func TestAddStepIgnoresExecutionState(t *testing.T) {
	c := casSaga(t)
	policy := &StepPolicy{}
	in := Step{ID: "c", Action: "c", DependsOn: []string{"a"}, CompensateAction: "undo-c", CompensateInputs: map[string]string{"k": "v"}, Policy: policy,
		RunID: "forged", State: StepCommitted, CommitSeq: 9, CompAttempt: 9, CompAttemptID: "forged", ErrorSummary: "forged", Attempts: 9, Repaired: true}
	if err := c.AddStep(t.Context(), "tx", in); err != nil {
		t.Fatal(err)
	}
	s, _ := c.Get(t.Context(), "tx")
	want := Step{ID: "c", Action: "c", DependsOn: []string{"a"}, CompensateAction: "undo-c", CompensateInputs: map[string]string{"k": "v"}, Policy: policy, State: StepPending}
	if got := *s.Steps["c"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("stored step %+v, want %+v", got, want)
	}
}
