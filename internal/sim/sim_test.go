package sim_test

import (
	"context"
	"testing"

	"github.com/sheringfords/seigo/internal/sim"
)

func TestDeterministicCrashSimulation5000Schedules(t *testing.T) {
	rep, err := sim.Run(context.Background(), sim.Options{
		Seed:      sim.DefaultSeed,
		Schedules: 5000,
	})
	if err != nil {
		t.Fatalf("sim.Run failed: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("simulation invariants violated:\n%s", rep.FormatTable())
	}
	if rep.SagasCompensated == 0 || rep.ConflictsBlocked == 0 || rep.SubgraphsQuarantined == 0 ||
		rep.EscalationsBlocked == 0 || rep.StaleEpochsRejected == 0 {
		t.Fatalf("expected all 5 foundational primitives to be exercised:\n%s", rep.FormatTable())
	}
}
