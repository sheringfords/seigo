package sim_test

import (
	"context"
	"os"
	"testing"

	"github.com/sheringfords/seigo/internal/sim"
)

func TestDeterministicCrashSimulation(t *testing.T) {
	schedules := 400
	if os.Getenv("SEIGO_SIM_FULL") == "1" {
		schedules = 5000
	}
	rep, err := sim.Run(context.Background(), sim.Options{
		Seed:      sim.DefaultSeed,
		Schedules: schedules,
	})
	if err != nil {
		t.Fatalf("sim.Run failed: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("simulation invariants violated:\n%s", rep.FormatTable())
	}
	if rep.SagasCompensated == 0 || rep.ConflictsBlocked == 0 || rep.SubgraphsQuarantined == 0 ||
		rep.EscalationsBlocked == 0 || rep.StaleEpochsRejected == 0 || rep.DBReopens == 0 || rep.QueuedWritersServed == 0 || rep.ZombieCommitsRefused == 0 {
		t.Fatalf("expected all 5 foundational primitives and DB reopens to be exercised:\n%s", rep.FormatTable())
	}
}
