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
// Unconfigured actions, failed executions, or uncertain outcomes fail closed.
func EngineCompensator(eng *engine.Engine, txID string) CompensateFunc {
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
		if _, exists := eng.Config.Actions[actionName]; !exists {
			return fmt.Errorf("compensation action %q is not configured in seigo.yaml", actionName)
		}

		res, err := eng.Run(ctx, engine.RunRequest{
			ActionName:     actionName,
			IdempotencyKey: fmt.Sprintf("comp:%s:%s", txID, step.ID),
			Inputs:         step.CompensateInputs,
			Actor:          "seigo-tx-compensator",
		})
		if err != nil {
			return fmt.Errorf("execute compensation %q for step %q: %w", actionName, step.ID, err)
		}
		if res == nil || !res.Succeeded() {
			state := "UNKNOWN"
			if res != nil {
				state = res.Run.State
			}
			return fmt.Errorf("compensation %q for step %q did not succeed (state=%s)", actionName, step.ID, state)
		}
		return nil
	}
}
