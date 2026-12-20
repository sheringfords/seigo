package store

import (
	"errors"
	"fmt"
	"sort"
)

// Run states of the Seigo effect kernel (RFC-001, spec/SeigoKernel.tla).
const (
	StatePending           = "PENDING"
	StateRetryableConflict = "RETRYABLE_CONFLICT"
	StateAwaitingApproval  = "AWAITING_APPROVAL"
	StateDispatched        = "DISPATCHED"
	StateUncertain         = "UNCERTAIN"
	StateReported          = "REPORTED_SUCCESS"
	StateVerified          = "VERIFIED" // a.k.a. CONFIRMED in RFC-001
	StateFailed            = "FAILED"
	StateReconciled        = "RECONCILED"
)

// Reconciliation dispositions valid on a RECONCILED run.
const (
	DispositionSucceeded  = "succeeded"
	DispositionFailed     = "failed"
	DispositionRolledBack = "rolled_back"
)

// ErrIllegalTransition is returned (fail-closed) whenever a caller attempts a
// state jump that is not in LegalRunTransitions, or tries to mutate a terminal run.
var ErrIllegalTransition = errors.New("illegal run state transition")

// ErrInvariantViolation is returned when a run record about to be persisted
// violates a structural kernel invariant (RFC-001 §6.3).
var ErrInvariantViolation = errors.New("run invariant violation")

// LegalRunTransitions is the executable form of LegalTransitions in
// spec/SeigoKernel.tla. TestTransitionTableMatchesTLASpec fails on any drift.
var LegalRunTransitions = map[string][]string{
	StatePending:           {StateAwaitingApproval, StateRetryableConflict, StateDispatched, StateFailed},
	StateRetryableConflict: {StateAwaitingApproval, StateDispatched, StateFailed},
	StateAwaitingApproval:  {StateDispatched, StateFailed},
	StateDispatched:        {StateReported, StateVerified, StateFailed, StateUncertain},
	StateUncertain:         {StateDispatched, StateReconciled},
	StateReported:          {},
	StateVerified:          {},
	StateFailed:            {},
	StateReconciled:        {},
}

// AllRunStates returns every kernel run state in deterministic order.
func AllRunStates() []string {
	out := make([]string, 0, len(LegalRunTransitions))
	for s := range LegalRunTransitions {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// IsKnownState reports whether s is a kernel run state.
func IsKnownState(s string) bool {
	_, ok := LegalRunTransitions[s]
	return ok
}

// IsTerminal reports whether s is a terminal (immutable) run state.
func IsTerminal(s string) bool {
	switch s {
	case StateReported, StateVerified, StateFailed, StateReconciled:
		return true
	}
	return false
}

// IsLegalTransition reports whether from -> to is in the transition relation.
func IsLegalTransition(from, to string) bool {
	for _, t := range LegalRunTransitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// ValidateRunTransition fails closed with ErrIllegalTransition unless
// from -> to is a legal kernel transition.
func ValidateRunTransition(from, to string) error {
	if !IsKnownState(from) {
		return fmt.Errorf("%w: unknown source state %q", ErrIllegalTransition, from)
	}
	if !IsKnownState(to) {
		return fmt.Errorf("%w: unknown target state %q", ErrIllegalTransition, to)
	}
	if IsTerminal(from) {
		return fmt.Errorf("%w: %s is terminal and immutable (attempted -> %s)", ErrIllegalTransition, from, to)
	}
	if !IsLegalTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrIllegalTransition, from, to)
	}
	return nil
}

// statesAllowedBefore returns the states a row may currently be in for an
// unconditional-looking write of `to` to be legal: every legal predecessor of
// `to`, plus `to` itself when it is non-terminal (a field-only update).
func statesAllowedBefore(to string) []string {
	var out []string
	for _, from := range AllRunStates() {
		if IsLegalTransition(from, to) {
			out = append(out, from)
		}
	}
	if IsKnownState(to) && !IsTerminal(to) {
		out = append(out, to)
	}
	return out
}

// CheckRunInvariants asserts structural kernel invariants on a run record
// before it is persisted by a completion path (RFC-001 §6.3).
// MaxAbsentRetries bounds controlled retries of one run (TLA MaxRetries,
// BoundedRetry). Every transport passes it to ClaimAbsentRetryLease.
const MaxAbsentRetries = 1

func CheckRunInvariants(r RunRecord) error {
	if !IsKnownState(r.State) {
		return fmt.Errorf("%w: run %s has unknown state %q", ErrInvariantViolation, r.ID, r.State)
	}
	if r.RetryCount < 0 || r.RetryCount > MaxAbsentRetries {
		return fmt.Errorf("%w: run %s has retry_count %d outside [0, %d] (BoundedRetry)", ErrInvariantViolation, r.ID, r.RetryCount, MaxAbsentRetries)
	}
	if r.DispatchGeneration < 0 {
		return fmt.Errorf("%w: run %s has negative dispatch_generation", ErrInvariantViolation, r.ID)
	}
	switch r.State {
	case StateReconciled:
		switch r.ReconciliationDisposition {
		case DispositionSucceeded, DispositionFailed, DispositionRolledBack:
		default:
			return fmt.Errorf("%w: RECONCILED run %s requires a disposition (got %q)", ErrInvariantViolation, r.ID, r.ReconciliationDisposition)
		}
	case StateDispatched:
		if r.DispatchOwner == "" && r.DispatchPID <= 0 {
			return fmt.Errorf("%w: DISPATCHED run %s has neither dispatch owner nor pid", ErrInvariantViolation, r.ID)
		}
	default:
		if r.ReconciliationDisposition != "" && IsTerminal(r.State) {
			return fmt.Errorf("%w: non-RECONCILED terminal run %s carries disposition %q", ErrInvariantViolation, r.ID, r.ReconciliationDisposition)
		}
	}
	return nil
}
