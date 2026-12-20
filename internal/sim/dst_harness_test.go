package sim

import (
	"context"
	"testing"
)

func TestRunDSTZeroViolations(t *testing.T) {
	for _, seed := range []uint64{20260301, 42, 99999} {
		rep, err := RunDST(context.Background(), DSTOptions{
			Seed:  seed,
			Steps: 80,
		})
		if err != nil {
			t.Fatalf("seed %d: RunDST error: %v", seed, err)
		}
		if !rep.OK() {
			t.Fatalf("seed %d: DST violations:\n%s", seed, rep.FormatTable())
		}
	}
}

func TestRunDSTReproducibilityBitForBit(t *testing.T) {
	const seed uint64 = 20260301
	const steps = 60

	rep1, err := RunDST(context.Background(), DSTOptions{Seed: seed, Steps: steps})
	if err != nil {
		t.Fatalf("run 1: %v", err)
	}
	rep2, err := RunDST(context.Background(), DSTOptions{Seed: seed, Steps: steps})
	if err != nil {
		t.Fatalf("run 2: %v", err)
	}
	if !rep1.OK() || !rep2.OK() {
		t.Fatalf("expected zero violations:\n%s\n%s", rep1.FormatTable(), rep2.FormatTable())
	}
	if rep1.TraceHash != rep2.TraceHash {
		t.Fatalf("reproducibility violated: trace hash 1 = %s != trace hash 2 = %s", rep1.TraceHash, rep2.TraceHash)
	}
	if rep1.Applied != rep2.Applied || rep1.Restarts != rep2.Restarts || rep1.Probes != rep2.Probes || rep1.Approvals != rep2.Approvals {
		t.Fatalf("reproducibility counters diverged: %+v vs %+v", rep1, rep2)
	}
}
