package tx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/store"
)

// Resolution of a held compensation step.
//
// A step stays COMPENSATION_UNCERTAIN when its inverse may or may not have
// been applied and must not be sent again. Nothing automatic leaves that
// state: an operator who has checked the target says which of the two it is,
// and why. The answer is a signed saga event, and the engine run behind the
// attempt is reconciled the same way, so the two records cannot disagree.

// Outcomes of ResolveStep.
const (
	// ResolveApplied: the inverse took effect. The step is COMPENSATED.
	ResolveApplied = "applied"
	// ResolveNotApplied: the inverse did not take effect. The step is
	// COMPENSATION_FAILED, from which a repair or compensation may send the
	// inverse again as a new attempt.
	ResolveNotApplied = "not_applied"
)

var (
	// ErrInvalidResolution: the request itself is incomplete or malformed.
	ErrInvalidResolution = errors.New("invalid step resolution")
	// ErrStepNotHeld: only a COMPENSATION_UNCERTAIN step can be resolved.
	ErrStepNotHeld = errors.New("step is not held in COMPENSATION_UNCERTAIN")
	// ErrResolutionConflict: the resolution contradicts what is recorded, or
	// the step changed since the operator looked at it.
	ErrResolutionConflict = errors.New("resolution conflicts with the recorded compensation")
)

// RunEvidence is an engine run behind a compensation step.
type RunEvidence struct {
	RunID       string `json:"run_id"`
	State       string `json:"state"`
	Disposition string `json:"disposition,omitempty"`
}

// SettleFunc brings the records behind step's inverse in line with an
// operator's resolution, or refuses it. It must be safe to repeat.
type SettleFunc func(ctx context.Context, step Step, applied bool, reason, actor string) ([]RunEvidence, error)

// ResolveRequest is an operator's resolution of a held step.
type ResolveRequest struct {
	Outcome string
	Reason  string
	Actor   string
	// AttemptID, when set, must name the attempt being resolved
	// (comp_attempt_id of the step).
	AttemptID string
	Settle    SettleFunc
}

// ResolveReport is the result of ResolveStep.
type ResolveReport struct {
	TxID      string        `json:"tx_id"`
	StepID    string        `json:"step_id"`
	AttemptID string        `json:"attempt_id"`
	Outcome   string        `json:"outcome"`
	StepState string        `json:"step_state"`
	SagaState string        `json:"saga_state"`
	Runs      []RunEvidence `json:"runs,omitempty"`
	// RepairStep is the failed step of a repair that is still open: calling
	// repair for it again continues the persisted plan.
	RepairStep string `json:"repair_step,omitempty"`
}

// ResolveStep records an operator's decision about a step whose inverse has
// no known outcome. It sends nothing: continuing the repair or compensation
// is a separate call.
func (c *Coordinator) ResolveStep(ctx context.Context, txID, stepID string, req ResolveRequest) (*ResolveReport, error) {
	reason, actor := strings.TrimSpace(req.Reason), strings.TrimSpace(req.Actor)
	if req.Outcome != ResolveApplied && req.Outcome != ResolveNotApplied {
		return nil, fmt.Errorf("%w: outcome %q (want %q or %q)", ErrInvalidResolution, req.Outcome, ResolveApplied, ResolveNotApplied)
	}
	if reason == "" || actor == "" {
		return nil, fmt.Errorf("%w: a reason and an actor are required", ErrInvalidResolution)
	}
	applied := req.Outcome == ResolveApplied
	check := func(s *Saga, attempt string) (*Step, error) {
		st, ok := s.Steps[stepID]
		if !ok {
			return nil, fmt.Errorf("%w: %s", ErrStepNotFound, stepID)
		}
		now := time.Now().UTC()
		if s.Repair != nil && s.Repair.leaseHeld(now) {
			return nil, fmt.Errorf("%w: held by %s", ErrRepairInProgress, s.Repair.Owner)
		}
		if s.compensationLeaseHeld(now) {
			return nil, fmt.Errorf("%w: held by %s", ErrCompensationInProgress, s.CompOwner)
		}
		if st.State != StepCompensationUncertain {
			return nil, fmt.Errorf("%w: step %q is %s", ErrStepNotHeld, stepID, st.State)
		}
		if attempt != "" && attempt != st.CompAttemptID {
			return nil, fmt.Errorf("%w: attempt %q is not the current one (%q)", ErrResolutionConflict, attempt, st.CompAttemptID)
		}
		return st, nil
	}
	s, err := c.Get(txID)
	if err != nil {
		return nil, err
	}
	st, err := check(s, strings.TrimSpace(req.AttemptID))
	if err != nil {
		return nil, err
	}
	attempt := st.CompAttemptID
	var runs []RunEvidence
	if req.Settle != nil {
		if runs, err = req.Settle(ctx, *st, applied, reason, actor); err != nil {
			return nil, err
		}
	}
	rep := &ResolveReport{TxID: txID, StepID: stepID, AttemptID: attempt, Outcome: req.Outcome, Runs: runs}
	_, err = c.mutateSaga(txID, false, func(s *Saga) error {
		st, err := check(s, attempt)
		if err != nil {
			return err
		}
		if applied {
			st.State, st.ErrorSummary = StepCompensated, ""
		} else {
			st.State, st.ErrorSummary = StepCompensationFailed, "resolved as not applied: "+reason
		}
		s.UpdatedAt = nowUTC()
		rep.StepState, rep.SagaState = st.State, s.State
		if s.Repair != nil {
			rep.RepairStep = s.Repair.FailedStep
		}
		return c.appendSigned(s, "saga_step_resolved", actor,
			fmt.Sprintf("Compensation of step %s resolved as %s by %s: %s", st.ID, req.Outcome, actor, reason),
			map[string]any{"step_id": st.ID, "attempt_id": attempt, "compensate_action": st.CompensateAction,
				"outcome": req.Outcome, "reason": reason, "actor": actor, "runs": evidenceDetails(runs)})
	})
	if err != nil {
		return nil, err
	}
	return rep, nil
}

func (s *Saga) compensationLeaseHeld(now time.Time) bool {
	exp, err := time.Parse(time.RFC3339Nano, s.CompLeaseExpiresAt)
	return s.CompOwner != "" && err == nil && now.Before(exp)
}

func evidenceDetails(runs []RunEvidence) []any {
	out := make([]any, 0, len(runs))
	for _, r := range runs {
		out = append(out, map[string]any{"run_id": r.RunID, "state": r.State, "disposition": r.Disposition})
	}
	return out
}

// compensationKey is the operation key of the nth attempt (from 1) of a
// step's inverse.
func compensationKey(txID, stepID string, n int) string {
	if n <= 1 {
		return fmt.Sprintf("comp:%s:%s", txID, stepID)
	}
	return fmt.Sprintf("comp:%s:%s:%d", txID, stepID, n)
}

// EngineSettler reconciles the engine run behind an EngineCompensator
// attempt with an operator's resolution. It refuses a resolution while the
// run may still act, and one that denies a success on record.
func EngineSettler(eng *engine.Engine, txID string) SettleFunc {
	return func(ctx context.Context, step Step, applied bool, reason, actor string) ([]RunEvidence, error) {
		if eng == nil || eng.Store == nil {
			return nil, errors.New("compensation engine is nil")
		}
		var uncertain []*store.RunRecord
		var out []RunEvidence
		for n := 1; n <= maxCompensationAttempts; n++ {
			run, err := eng.Store.GetRunByIdempotencyKey(ctx, compensationKey(txID, step.ID, n))
			if errors.Is(err, store.ErrNotFound) {
				break
			}
			if err != nil {
				return nil, err
			}
			// Turns the run of a dead dispatcher into UNCERTAIN.
			if run, err = eng.GetRun(ctx, run.ID); err != nil {
				return nil, err
			}
			if _, err := store.RecoverStalePending(ctx, eng.Store, run, store.DefaultPendingStaleAfter, time.Now().UTC()); err != nil {
				return nil, err
			}
			switch run.State {
			case engine.StateUncertain:
				uncertain = append(uncertain, run)
				continue
			case engine.StateDispatched, engine.StatePending:
				return nil, fmt.Errorf("%w: run %s of the inverse is %s", ErrCompensationInProgress, run.ID, run.State)
			case engine.StateAwaitingApproval:
				return nil, fmt.Errorf("%w: run %s of the inverse awaits approval and was not sent; approve or deny it", ErrResolutionConflict, run.ID)
			case engine.StateVerified, engine.StateReported:
				if !applied {
					return nil, fmt.Errorf("%w: run %s of the inverse is %s", ErrResolutionConflict, run.ID, run.State)
				}
			case engine.StateReconciled:
				if !applied && run.ReconciliationDisposition == engine.DispositionSucceeded {
					return nil, fmt.Errorf("%w: run %s of the inverse was reconciled as succeeded", ErrResolutionConflict, run.ID)
				}
			}
			out = append(out, RunEvidence{RunID: run.ID, State: run.State, Disposition: run.ReconciliationDisposition})
		}
		disposition := engine.DispositionFailed
		if applied {
			disposition = engine.DispositionSucceeded
		}
		for _, u := range uncertain {
			run, err := eng.Reconcile(ctx, engine.ReconcileRequest{RunID: u.ID, Disposition: disposition, Actor: actor,
				Reason: fmt.Sprintf("saga %s step %s resolved: %s", txID, step.ID, reason)})
			if err != nil {
				return nil, err
			}
			out = append(out, RunEvidence{RunID: run.ID, State: run.State, Disposition: run.ReconciliationDisposition})
		}
		return out, nil
	}
}
