package tx_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/tx"
)

func TestDependencyClosedCompensationReverseTopologicalOrderAndSignedProof(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	coord, err := tx.NewCoordinator(id, dir)
	if err != nil {
		t.Fatal(err)
	}

	// Diamond DAG:
	//   A (reserve)
	//   ├── B (charge) depends_on [A]
	//   └── C (allocate) depends_on [A]
	//         └── D (ship) depends_on [B, C]
	//   E (notify) depends_on [D] -> FAILS!
	if _, err := coord.Begin("tx_order_42"); err != nil {
		t.Fatal(err)
	}
	steps := []tx.Step{
		{ID: "A", Action: "inventory.reserve", CompensateAction: "inventory.release"},
		{ID: "B", Action: "card.charge", DependsOn: []string{"A"}, CompensateAction: "card.refund"},
		{ID: "C", Action: "warehouse.allocate", DependsOn: []string{"A"}, CompensateAction: "warehouse.deallocate"},
		{ID: "D", Action: "carrier.ship", DependsOn: []string{"B", "C"}, CompensateAction: "carrier.cancel"},
		{ID: "E", Action: "email.notify", DependsOn: []string{"D"}, CompensateAction: "noop"},
	}
	for _, st := range steps {
		if err := coord.AddStep("tx_order_42", st); err != nil {
			t.Fatalf("AddStep %s: %v", st.ID, err)
		}
	}

	// Enforces dependency ordering on commit (cannot commit D before B/C).
	if err := coord.CommitStep("tx_order_42", "D", "run_d"); !errors.Is(err, tx.ErrDependencyUnmet) {
		t.Fatalf("expected ErrDependencyUnmet committing D early, got %v", err)
	}

	for _, id := range []string{"A", "B", "C", "D"} {
		if err := coord.CommitStep("tx_order_42", id, "run_"+id); err != nil {
			t.Fatalf("CommitStep %s: %v", id, err)
		}
	}

	// Step E fails -> DCC must compensate D BEFORE B & C, and B & C BEFORE A!
	var executed []string
	rep, err := coord.FailStepAndCompensate(context.Background(), "tx_order_42", "E", "SMTP 503", func(_ context.Context, st tx.Step) error {
		executed = append(executed, st.ID)
		return nil
	})
	if err != nil {
		t.Fatalf("FailStepAndCompensate: %v", err)
	}
	if rep.FinalState != tx.StateCompensated || rep.OrphanedDependents != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if len(executed) != 4 || executed[0] != "D" || executed[3] != "A" {
		t.Fatalf("invalid reverse topological compensation order: %v (want D first, A last)", executed)
	}

	// Verify Ed25519 hash-chained compensation proof offline.
	vr, err := coord.VerifyProof("tx_order_42")
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyProof failed: vr=%+v err=%v", vr, err)
	}
}
