package airlock_test

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/airlock"
)

func TestSurgicalFenceThenPrunePreservesHealthyBranches(t *testing.T) {
	al, err := airlock.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// Branch 1 (tainted): run_bad_root (agent-bad) -> run_bad_child (agent-sub-bad) -> run_bad_leaf (agent-leaf-bad)
	_ = al.RecordProvenance(t.Context(), "run_bad_root", "agent-bad", "", "tx_1")
	_ = al.RecordProvenance(t.Context(), "run_bad_child", "agent-sub-bad", "run_bad_root", "tx_1")
	_ = al.RecordProvenance(t.Context(), "run_bad_leaf", "agent-leaf-bad", "run_bad_child", "tx_1")

	// Branch 2 (healthy, completely unrelated): run_ok_root (agent-ok) -> run_ok_child (agent-sub-ok)
	_ = al.RecordProvenance(t.Context(), "run_ok_root", "agent-ok", "", "tx_2")
	_ = al.RecordProvenance(t.Context(), "run_ok_child", "agent-sub-ok", "run_ok_root", "tx_2")

	rep, err := al.Quarantine(t.Context(), "agent-bad", "anomalous refund loop")
	if err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if len(rep.QuarantinedRuns) != 3 || len(rep.QuarantinedAgents) != 3 {
		t.Fatalf("expected 3 quarantined runs and 3 agents, got %+v", rep)
	}

	// Tainted worker and all downstream descendants MUST be blocked.
	for _, tc := range [][3]string{
		{"agent-bad", "", "run_new_1"},
		{"agent-sub-bad", "", "run_new_2"},
		{"agent-leaf-bad", "", "run_new_3"},
		{"agent-fresh", "run_bad_leaf", "run_new_4"}, // transitive child of tainted leaf!
	} {
		if err := al.CheckAllowed(t.Context(), tc[0], tc[1], tc[2]); !errors.Is(err, airlock.ErrQuarantined) {
			t.Fatalf("expected ErrQuarantined for %v, got %v", tc, err)
		}
	}

	// Healthy unrelated branches MUST continue uninterrupted (zero collateral kills!).
	for _, tc := range [][3]string{
		{"agent-ok", "", "run_ok_next"},
		{"agent-sub-ok", "run_ok_root", "run_ok_next_2"},
		{"agent-unrelated", "", "run_ok_next_3"},
	} {
		if err := al.CheckAllowed(t.Context(), tc[0], tc[1], tc[2]); err != nil {
			t.Fatalf("collateral kill on healthy branch %v: %v", tc, err)
		}
	}
}
