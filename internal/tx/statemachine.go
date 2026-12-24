package tx

import (
	"errors"
	"fmt"
	"sort"
)

// ErrIllegalSagaTransition is returned (fail-closed) when a saga or step
// mutation would make a state jump outside the RFC-001 compensation lifecycle.
var ErrIllegalSagaTransition = errors.New("illegal saga state transition")

// SagaTransitions is the legal saga-level lifecycle ("" = not yet created).
var SagaTransitions = map[string][]string{
	"":                         {StateOpen},
	StateOpen:                  {StateCommitted, StateCompensating},
	StateCompensating:          {StateCompensated, StateCompensationUncertain, StateAborted},
	StateCompensationUncertain: {StateCompensating},
	StateAborted:               {StateCompensating},
	StateCommitted:             {},
	StateCompensated:           {},
}

// StepTransitions is the legal step-level lifecycle ("" = not yet registered).
// The compensation sub-lifecycle (COMMITTED ~ NONE, COMPENSATING,
// COMPENSATION_UNCERTAIN, COMPENSATED) must agree with CompTransitions in
// spec/SeigoKernel.tla (TestCompTransitionsMatchTLASpec). COMPENSATION_FAILED
// is not in the model; COMPENSATION_UNCERTAIN reaches it only when an
// operator resolves the step as not applied (ResolveStep).
var StepTransitions = map[string][]string{
	"":                        {StepPending},
	StepPending:               {StepCommitted, StepFailed},
	StepCommitted:             {StepCompensating},
	StepCompensating:          {StepCompensated, StepCompensationUncertain, StepCompensationFailed},
	StepCompensationUncertain: {StepCompensating, StepCompensated, StepCompensationFailed},
	StepCompensationFailed:    {StepCompensating},
	StepFailed:                {},
	StepCompensated:           {},
}

func legal(table map[string][]string, from, to string) bool {
	if from == to {
		// Field-only updates (e.g. a resumed COMPENSATING attempt bumping its
		// attempt counter) are not state transitions.
		_, known := table[from]
		return known
	}
	for _, t := range table[from] {
		if t == to {
			return true
		}
	}
	return false
}

// ValidateSagaTransition fails closed unless from -> to is legal for a saga.
func ValidateSagaTransition(from, to string) error {
	if !legal(SagaTransitions, from, to) {
		return fmt.Errorf("%w: saga %q -> %q", ErrIllegalSagaTransition, from, to)
	}
	return nil
}

// ValidateStepTransition fails closed unless from -> to is legal for a step.
func ValidateStepTransition(from, to string) error {
	if !legal(StepTransitions, from, to) {
		return fmt.Errorf("%w: step %q -> %q", ErrIllegalSagaTransition, from, to)
	}
	return nil
}

// validateSagaMutation compares a saga snapshot before and after a mutation and
// rejects any illegal saga or step state change, or any step removal.
// before may be nil when the saga is being created.
func validateSagaMutation(before, after *Saga) error {
	prevState := ""
	prevSteps := map[string]*Step{}
	if before != nil {
		prevState = before.State
		prevSteps = before.Steps
	}
	if err := ValidateSagaTransition(prevState, after.State); err != nil {
		return fmt.Errorf("%s: %w", after.TxID, err)
	}
	ids := make([]string, 0, len(after.Steps))
	for id := range after.Steps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		from := ""
		if ps, ok := prevSteps[id]; ok && ps != nil {
			from = ps.State
		}
		if err := ValidateStepTransition(from, after.Steps[id].State); err != nil {
			return fmt.Errorf("%s/%s: %w", after.TxID, id, err)
		}
	}
	for id := range prevSteps {
		if _, ok := after.Steps[id]; !ok {
			return fmt.Errorf("%w: step %q removed from saga %s", ErrIllegalSagaTransition, id, after.TxID)
		}
	}
	return nil
}
