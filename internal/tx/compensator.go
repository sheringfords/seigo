package tx

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/engine"
)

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
			return errors.New("compensation engine is nil")
		}
		actionName := strings.TrimSpace(step.CompensateAction)
		if actionName == "" {
			return fmt.Errorf("%w: step %q", ErrMissingCompensateAction, step.ID)
		}
		if eng.Config == nil {
			return fmt.Errorf("compensation action %q not configured (no seigo.yaml loaded)", actionName)
		}
		act, exists := eng.Config.Actions[actionName]
		if !exists {
			return fmt.Errorf("compensation action %q is not configured in seigo.yaml", actionName)
		}
		if !allowUnverified && strings.TrimSpace(act.VerifyCmd) == "" && act.Reconcile == nil {
			return fmt.Errorf("%w: action %q has neither verify_cmd nor reconcile driver (pass allow_unverified to override)", ErrUnverifiedCompensation, actionName)
		}

		idemKey := fmt.Sprintf("comp:%s:%s", txID, step.ID)
		// If a prior compensation attempt cleanly FAILED (never UNCERTAIN), allow a fresh attempt key
		// on subsequent retries so a transient failure does not permanently burn comp:<tx>:<step>.
		if eng.Store != nil && step.CompAttempt > 1 {
			if prev, gErr := eng.Store.GetRunByIdempotencyKey(ctx, idemKey); gErr == nil && prev.State == engine.StateFailed {
				idemKey = fmt.Sprintf("comp:%s:%s:%d", txID, step.ID, step.CompAttempt)
			}
		}

		res, err := eng.Run(ctx, engine.RunRequest{
			ActionName:     actionName,
			IdempotencyKey: idemKey,
			Inputs:         step.CompensateInputs,
			Actor:          "seigo-tx-compensator",
		})
		if err != nil {
			if errors.Is(err, engine.ErrBlindReplayBlocked) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				return fmt.Errorf("%w: execute compensation %q for step %q: %v", ErrCompensationUncertain, actionName, step.ID, err)
			}
			return fmt.Errorf("execute compensation %q for step %q: %w", actionName, step.ID, err)
		}
		if res == nil {
			return fmt.Errorf("%w: compensation %q for step %q returned nil result", ErrCompensationUncertain, actionName, step.ID)
		}
		switch res.Run.State {
		case engine.StateUncertain, engine.StateDispatched, engine.StateAwaitingApproval:
			return fmt.Errorf("%w: compensation %q for step %q ended in %s", ErrCompensationUncertain, actionName, step.ID, res.Run.State)
		case engine.StateVerified, engine.StateReconciled:
			return nil
		case engine.StateReported:
			if allowUnverified {
				return nil
			}
			return fmt.Errorf("%w: compensation %q for step %q only reached REPORTED_SUCCESS (not VERIFIED/RECONCILED)", ErrUnverifiedCompensation, actionName, step.ID)
		default:
			return fmt.Errorf("compensation %q for step %q did not succeed (state=%s)", actionName, step.ID, res.Run.State)
		}
	}
}
