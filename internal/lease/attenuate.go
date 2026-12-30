package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/store"
)

// A child lease never allows more than its parent. That is checked when it is made
// and again whenever it is used: a row in the store can be changed, and whoever has
// the signing key can sign a child that this package would not have made.

// validateTotals checks the limits that a new lease states, and writes its currency
// in capitals.
func validateTotals(l *Lease) error {
	if l.MaxAmount.Sign() < 0 || l.MaxTotalAmount.Sign() < 0 {
		return errors.New("max_amount and max_total_amount must be zero (no limit) or a positive number")
	}
	if l.MaxTotalTokens < 0 {
		return errors.New("max_total_tokens must be zero (no limit) or a positive number")
	}
	if l.Currency == "" {
		if !l.MaxTotalAmount.IsZero() {
			return errors.New("max_total_amount needs a currency: amounts in different ones cannot be added")
		}
		return nil
	}
	code, err := model.ParseCurrency(l.Currency)
	if err != nil {
		return err
	}
	l.Currency = code
	return nil
}

// totals are the limits of l for all its calls together.
func (l Lease) totals() store.LeaseSpend {
	return store.LeaseSpend{Amount: l.MaxTotalAmount, Tokens: l.MaxTotalTokens}
}

// spend is what the call takes from the totals.
func (a AuthContext) spend() (s store.LeaseSpend) {
	if a.Amount != nil {
		s.Amount = *a.Amount
	}
	if a.Tokens != nil {
		s.Tokens = *a.Tokens
	}
	return s
}

// checkAttenuation refuses a child that allows something that its parent does not.
func checkAttenuation(child, parent Lease) error {
	wider := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrPrivilegeEscalation}, args...)...)
	}
	parentExp, err := time.Parse(time.RFC3339Nano, parent.ExpiresAt)
	if err != nil {
		return ErrLeaseExpired
	}
	childExp, err := time.Parse(time.RFC3339Nano, child.ExpiresAt)
	if err != nil {
		return ErrLeaseExpired
	}
	if childExp.After(parentExp) {
		return wider("child expires_at (%s) exceeds parent (%s)", child.ExpiresAt, parent.ExpiresAt)
	}
	if len(child.AllowedActions) == 0 {
		return wider("child allowed_actions cannot be empty")
	}
	for _, act := range child.AllowedActions {
		if !slices.Contains(parent.AllowedActions, act) {
			return wider("action %q not allowed by parent lease", act)
		}
	}
	if child.MaxCalls <= 0 || child.MaxCalls > parent.MaxCalls {
		return wider("child max_calls=%d exceeds parent max_calls=%d", child.MaxCalls, parent.MaxCalls)
	}
	if parent.ResourcePrefix != "" && !MatchResourcePrefix(child.ResourcePrefix, parent.ResourcePrefix) {
		return wider("child resource_prefix %q widens parent %q", child.ResourcePrefix, parent.ResourcePrefix)
	}
	if !amountWithin(child.MaxAmount, parent.MaxAmount) {
		return wider("child max_amount=%v widens parent max_amount=%v", child.MaxAmount, parent.MaxAmount)
	}
	if !amountWithin(child.MaxTotalAmount, parent.MaxTotalAmount) {
		return wider("child max_total_amount=%v widens parent max_total_amount=%v", child.MaxTotalAmount, parent.MaxTotalAmount)
	}
	if parent.MaxTotalTokens != 0 && (child.MaxTotalTokens <= 0 || child.MaxTotalTokens > parent.MaxTotalTokens) {
		return wider("child max_total_tokens=%d widens parent max_total_tokens=%d", child.MaxTotalTokens, parent.MaxTotalTokens)
	}
	if parent.Currency != "" && child.Currency != parent.Currency {
		return wider("child currency %q is not the %q of the parent", child.Currency, parent.Currency)
	}
	if parent.BoundWorkload != "" && (child.BoundWorkload == "" || !MatchWorkloadPrefix(child.BoundWorkload, parent.BoundWorkload)) {
		return wider("child bound_workload %q widens parent %q", child.BoundWorkload, parent.BoundWorkload)
	}
	if !caveatsSuperset(child.Caveats, parent.Caveats) {
		return wider("child caveats must include every parent caveat verbatim")
	}
	if child.AllowFineGrainedIFC && !parent.AllowFineGrainedIFC {
		return wider("child cannot enable allow_fine_grained_ifc when parent disables it")
	}
	return nil
}

// amountWithin reports whether a child with the limit child stays below parent. Zero
// is no limit.
func amountWithin(child, parent model.Decimal) bool {
	return parent.IsZero() || child.Sign() > 0 && child.Cmp(parent) <= 0
}

// checkRemaining refuses a child whose totals are more than what its parent has left.
func checkRemaining(child, parent Lease, used store.LeaseSpend) error {
	if !child.totals().Limited(parent.totals()).Within(used, parent.totals()) {
		return fmt.Errorf("%w: child max_total_amount=%v, max_total_tokens=%d are more than the parent has left", ErrPrivilegeEscalation, child.MaxTotalAmount, child.MaxTotalTokens)
	}
	return nil
}

// checkChain verifies what the store has about leaf and about its ancestors, from
// the parent up to the root. Each row has to say what its signed lease says, each
// lease has to be the parent that the one below it was signed with, and none may
// allow more than its own parent. It returns the totals by lease.
func (m *Manager) checkChain(leaf Lease, own store.LeaseRow, ancestors []store.LeaseRow) (map[string]store.LeaseSpend, error) {
	if own.Revoked {
		return nil, ErrLeaseRevoked
	}
	if err := checkRow(leaf, own); err != nil {
		return nil, err
	}
	totals := map[string]store.LeaseSpend{leaf.ID: leaf.totals()}
	child := leaf
	for _, row := range ancestors {
		if row.Revoked {
			return nil, ErrLeaseRevoked
		}
		var parent Lease
		if err := json.Unmarshal([]byte(row.LeaseJSON), &parent); err != nil {
			return nil, fmt.Errorf("%w: lease %q", ErrLeaseCorrupt, row.LeaseID)
		}
		if err := m.VerifySignature(parent); err != nil {
			return nil, fmt.Errorf("%w (%w): lease %q", ErrLeaseCorrupt, err, row.LeaseID)
		}
		if child.ParentLeaseID != parent.ID {
			return nil, fmt.Errorf("%w: lease %q was signed with the parent %q", ErrLeaseCorrupt, child.ID, child.ParentLeaseID)
		}
		if err := checkRow(parent, row); err != nil {
			return nil, err
		}
		if err := checkAttenuation(child, parent); err != nil {
			return nil, err
		}
		totals[parent.ID] = parent.totals()
		child = parent
	}
	if child.ParentLeaseID != "" {
		return nil, fmt.Errorf("%w: lease %q", ErrAncestorMissing, child.ParentLeaseID)
	}
	return totals, nil
}

// checkRow compares the columns of a row, which are not signed, with the lease.
func checkRow(l Lease, row store.LeaseRow) error {
	signed, err := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if err != nil {
		return ErrLeaseExpired
	}
	stored, err := time.Parse(time.RFC3339Nano, row.ExpiresAt)
	if err != nil || !stored.Equal(signed) || row.LeaseID != l.ID || row.ParentID != l.ParentLeaseID || row.MaxCalls != l.MaxCalls {
		return fmt.Errorf("%w: lease %q", ErrLeaseCorrupt, l.ID)
	}
	return nil
}
