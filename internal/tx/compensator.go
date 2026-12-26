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

// maxCompensationAttempts bounds the engine runs of one step's inverse.
const maxCompensationAttempts = 64

// PendingInverses lists the steps of s whose inverse FailStepAndCompensate
// would still run, in its order.
func PendingInverses(s *Saga) ([]string, error) { return reverseTopoCommitted(s) }

// EngineCompensator returns a CompensateFunc that executes each step's inverse
// CompensateAction through Seigo's durable Engine with a deterministic operation key.
// By default it requires independent verification (verify_cmd or reconcile driver)
// so unverified REPORTED_SUCCESS is not blindly certified as compensated.
func EngineCompensator(eng *engine.Engine, txID string) CompensateFunc {
	return EngineCompensatorWithOptions(eng, txID, false)
}

// EngineCompensatorWithOptions allows opting in to allowUnverified=true when an
// operator explicitly accepts REPORTED_SUCCESS without verify_cmd/reconcile.
func EngineCompensatorWithOptions(eng *engine.Engine, txID string, allowUnverified bool) CompensateFunc {
	return func(ctx context.Context, step Step) error {
		if eng == nil {
			return fmt.Errorf("%w: compensation engine is nil", ErrCompensationRejected)
		}
		actionName := strings.TrimSpace(step.CompensateAction)
		if actionName == "" {
			return fmt.Errorf("%w: %w: step %q", ErrCompensationRejected, ErrMissingCompensateAction, step.ID)
		}
		if eng.Config == nil {
			return fmt.Errorf("%w: compensation action %q not configured (no seigo.yaml loaded)", ErrCompensationRejected, actionName)
		}
		act, exists := eng.Config.Actions[actionName]
		if !exists {
			return fmt.Errorf("%w: compensation action %q is not configured in seigo.yaml", ErrCompensationRejected, actionName)
		}
		if !allowUnverified && strings.TrimSpace(act.VerifyCmd) == "" && act.Reconcile == nil {
			return fmt.Errorf("%w: %w: action %q has neither verify_cmd nor reconcile driver (pass allow_unverified to override)", ErrCompensationRejected, ErrUnverifiedCompensation, actionName)
		}

		// N-2: Walk ALL existing compensation attempt keys (comp:<tx>:<step>, :2, :3, ...)
		// before choosing a key:
		//  - If ANY existing attempt is UNCERTAIN/DISPATCHED/AWAITING_APPROVAL -> fail closed
		//    with ErrCompensationUncertain and NEVER rotate to a new key (prevents double refund).
		//  - If ANY existing attempt already succeeded (VERIFIED, RECONCILED succeeded, or
		//    REPORTED_SUCCESS when allowUnverified) -> treat as already compensated.
		//  - Only rotate to :<n+1> when all existing attempts are confirmed FAILED / non-succeeded.
		idemKey := compensationKey(txID, step.ID, 1)
		if eng.Store != nil {
			chosen := false
		scan:
			for attempt := 1; attempt <= maxCompensationAttempts; attempt++ {
				cand := compensationKey(txID, step.ID, attempt)
				prev, gErr := eng.Store.GetRunByIdempotencyKey(ctx, cand)
				if errors.Is(gErr, store.ErrNotFound) {
					idemKey, chosen = cand, true
					break scan
				}
				if gErr != nil {
					return fmt.Errorf("inspect compensation attempt %q: %w", cand, gErr)
				}
				switch prev.State {
				case engine.StateUncertain, engine.StateDispatched, engine.StateAwaitingApproval, engine.StatePending:
					return fmt.Errorf("%w: prior compensation attempt %q is in state %s (reconcile before resuming)", ErrCompensationUncertain, cand, prev.State)
				case engine.StateVerified:
					return nil
				case engine.StateReconciled:
					switch prev.ReconciliationDisposition {
					case engine.DispositionSucceeded:
						return nil
					case engine.DispositionFailed, engine.DispositionRolledBack:
						// Reconciled as not applied. The next key is safe only when
						// the old request can no longer arrive.
						if err := eng.Quiescent(ctx, prev); err != nil {
							return fmt.Errorf("%w: prior compensation attempt %q: %w", ErrCompensationUncertain, cand, err)
						}
					default:
						// Fail closed: an empty/unknown disposition proves nothing.
						return fmt.Errorf("%w: prior compensation attempt %q reconciled without a valid disposition (%q)", ErrCompensationUncertain, cand, prev.ReconciliationDisposition)
					}
				case engine.StateReported:
					if allowUnverified {
						return nil
					}
					return fmt.Errorf("%w: prior compensation attempt %q only reached REPORTED_SUCCESS", ErrUnverifiedCompensation, cand)
				case engine.StateFailed:
					// Confirmed failed -> safe to check next attempt slot.
				case engine.StateRetryableConflict:
					// Reuse this attempt key so it can be cleanly reclaimed.
					idemKey, chosen = cand, true
					break scan
				default:
					return fmt.Errorf("%w: prior compensation attempt %q in unexpected state %s", ErrCompensationUncertain, cand, prev.State)
				}
			}
			if !chosen {
				return fmt.Errorf("%w: compensation attempt limit (%d) exceeded for step %q", ErrCompensationRejected, maxCompensationAttempts, step.ID)
			}
		}

		res, err := eng.Run(ctx, engine.RunRequest{
			ActionName:     actionName,
			IdempotencyKey: idemKey,
			Inputs:         step.CompensateInputs,
			Actor:          "seigo-tx-compensator",
		})
		if err != nil {
			// Only the run can say that nothing was sent.
			outcome := ErrCompensationUncertain
			if eng.Store != nil && !errors.Is(err, engine.ErrBlindReplayBlocked) {
				readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				run, gErr := eng.Store.GetRunByIdempotencyKey(readCtx, idemKey)
				cancel()
				if errors.Is(gErr, store.ErrNotFound) || gErr == nil && neverApplied(run) {
					outcome = ErrCompensationRejected
				}
			}
			return fmt.Errorf("%w: execute compensation %q for step %q: %w", outcome, actionName, step.ID, err)
		}
		if res == nil {
			return fmt.Errorf("%w: compensation %q for step %q returned nil result", ErrCompensationUncertain, actionName, step.ID)
		}
		switch res.Run.State {
		case engine.StateUncertain, engine.StateDispatched, engine.StateAwaitingApproval:
			return fmt.Errorf("%w: compensation %q for step %q ended in %s", ErrCompensationUncertain, actionName, step.ID, res.Run.State)
		case engine.StateVerified:
			return nil
		case engine.StateReconciled:
			switch res.Run.ReconciliationDisposition {
			case engine.DispositionSucceeded:
				return nil
			case engine.DispositionFailed, engine.DispositionRolledBack:
				return fmt.Errorf("%w: compensation %q for step %q reconciled as %s", ErrCompensationRejected, actionName, step.ID, res.Run.ReconciliationDisposition)
			default:
				return fmt.Errorf("%w: compensation %q for step %q reconciled without a valid disposition (%q)", ErrCompensationUncertain, actionName, step.ID, res.Run.ReconciliationDisposition)
			}
		case engine.StateReported:
			if allowUnverified {
				return nil
			}
			return fmt.Errorf("%w: compensation %q for step %q only reached REPORTED_SUCCESS (not VERIFIED/RECONCILED)", ErrUnverifiedCompensation, actionName, step.ID)
		case engine.StateFailed, engine.StateRetryableConflict:
			return fmt.Errorf("%w: compensation %q for step %q did not succeed (state=%s)", ErrCompensationRejected, actionName, step.ID, res.Run.State)
		default:
			return fmt.Errorf("%w: compensation %q for step %q did not succeed (state=%s)", ErrCompensationUncertain, actionName, step.ID, res.Run.State)
		}
	}
}
