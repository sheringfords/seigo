package sim_test

import (
	"context"
	"testing"

	"github.com/sheringfords/seigo/internal/sim"
)

func TestDeterministicCrashSimulation1000Schedules(t *testing.T) {
	rep, err := sim.Run(context.Background(), sim.Options{
		Seed:      sim.DefaultSeed,
		Schedules: 1000,
	})
	if err != nil {
		t.Fatalf("sim.Run failed: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("simulation invariants violated:\n%s", rep.FormatTable())
	}
	if rep.DuplicateWrites != 0 || rep.SilentFalseSuccess != 0 || rep.UnreconciledBlindReplay != 0 || rep.TamperEscapes != 0 {
		t.Fatalf("non-zero invariant violations:\n%s", rep.FormatTable())
	}
	if rep.AutoReconciledCommitted == 0 || rep.AutoReconciledAbsentRetry == 0 || rep.EscalatedInconclusive == 0 || rep.TamperDetected == 0 {
		t.Fatalf("expected all fault paths to be exercised:\n%s", rep.FormatTable())
	}
}
