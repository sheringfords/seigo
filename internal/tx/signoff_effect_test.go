package tx

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

// Item 3 (MEDIUM): Caller-supplied step.Effect cannot downgrade a configured pivot action.
func TestSignoffItem3_ConfiguredPivotOverridesCallerEffect(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	coord, err := NewCoordinator(id, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	coord.SetEffectResolver(func(action string) string {
		if action == "wire_transfer" {
			return "pivot"
		}
		return "compensatable"
	})

	if _, err := coord.Begin(t.Context(), "tx-pivot-1"); err != nil {
		t.Fatal(err)
	}

	// Caller tries to downgrade configured pivot to idempotent + attach compensation -> rejected!
	err = coord.AddStep(t.Context(), "tx-pivot-1", Step{
		ID:               "s1",
		Action:           "wire_transfer",
		Effect:           "idempotent",
		CompensateAction: "undo_wire",
	})
	if !errors.Is(err, ErrPivotOrdering) {
		t.Fatalf("expected ErrPivotOrdering when caller downgrades configured pivot, got %v", err)
	}

	// Matching configured pivot without compensation succeeds.
	if err := coord.AddStep(t.Context(), "tx-pivot-1", Step{
		ID:     "s1",
		Action: "wire_transfer",
	}); err != nil {
		t.Fatalf("expected valid pivot step to succeed, got %v", err)
	}
}
