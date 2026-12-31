package sim

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
)

// badTargets is a target that often applies a write and answers with an error, with
// bytes that nobody can read, or with an invitation to send it again.
func badTargets() dst.FaultConfig {
	return dst.FaultConfig{NetworkDropRate: 0.05, NetworkTimeoutRate: 0.08, Network5xxRate: 0.05, NetworkDelayRate: 0.05,
		StorageBusyRate: 0.01, StorageKillRate: 0.01, TargetFailureRate: 0.60}
}

func runSeeds(t *testing.T, seeds uint64, run func(seed uint64) *DSTReport, see func(*DSTReport)) {
	t.Helper()
	if testing.Short() || raceEnabled {
		seeds /= 10
	}
	const shards = 8
	var mu sync.Mutex
	t.Run("seeds", func(t *testing.T) {
		for shard := range uint64(shards) {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				for seed := shard + 1; seed <= seeds; seed += shards {
					rep := run(seed)
					if !rep.OK() {
						t.Errorf("seed %d:\n%s", seed, strings.Join(rep.Violations, "\n"))
					}
					mu.Lock()
					see(rep)
					mu.Unlock()
				}
			})
		}
	})
}

func simulate(t *testing.T, opts DSTOptions) *DSTReport {
	t.Helper()
	opts.Unsynced = true
	rep, err := RunDST(context.Background(), opts)
	if err != nil {
		t.Fatalf("seed %d: %v", opts.Seed, err)
	}
	return rep
}

// A target that applies a write and then fails gets it once, and no run says FAILED
// for a write that is there. Modelled: every kind of dst.TargetFailures, lost and late
// answers, and a process that is killed at a commit. Assumed: a probe tells the truth.
func TestTargetsThatFailAfterTheEffect(t *testing.T) {
	how := map[string]int{}
	runSeeds(t, 500, func(seed uint64) *DSTReport {
		faults := badTargets()
		return simulate(t, DSTOptions{Seed: seed, Steps: 24, HealRounds: 2, HoldAbsent: true, Faults: &faults})
	}, func(rep *DSTReport) {
		for k, n := range rep.TargetFailures {
			how[k] += n
		}
	})
	t.Logf("%v", how)
	for _, kind := range dst.TargetFailures {
		if how[kind] == 0 {
			t.Errorf("no target failed with %s: this proves nothing about it", kind)
		}
	}
}

// violated runs seeds until one has a violation that contains what.
func violated(t *testing.T, seeds uint64, what string, opts DSTOptions) bool {
	t.Helper()
	for opts.Seed = 1; opts.Seed <= seeds; opts.Seed++ {
		if strings.Contains(strings.Join(simulate(t, opts).Violations, "\n"), what) {
			return true
		}
	}
	return false
}

// atomic_errors is a promise of the operator. For a target that does not keep it, runs
// say FAILED and the write is there: the oracle sees it.
func TestAFalsePromiseOfAtomicErrorsIsSeen(t *testing.T) {
	faults := badTargets()
	if !violated(t, 60, "honest_outcome", DSTOptions{Steps: 24, HoldAbsent: true, Faults: &faults, Mutant: "trusts_errors"}) {
		t.Error("nobody noticed a run that is FAILED and was applied: the oracle is blind")
	}
}

// A probe that says the opposite of the truth. Without allow_timed_absent_retry such an
// answer never sends anything again, so the write stays single, and the record of the
// run can be wrong. With it a false "absent" sends the write again: that the probe tells
// the truth is an assumption, and the second half shows that it is needed.
func TestProbesThatAreFalse(t *testing.T) {
	faults := badTargets()
	faults.FalseProbeRate = 0.5
	runSeeds(t, 500, func(seed uint64) *DSTReport {
		return simulate(t, DSTOptions{Seed: seed, Steps: 24, HealRounds: 2, HoldAbsent: true, Faults: &faults})
	}, func(*DSTReport) {})
	if !violated(t, 100, string(dst.ViolationDuplicateEffect), DSTOptions{Steps: 24, HealRounds: 2, Faults: &faults}) {
		t.Error("a false probe never caused a second write in 100 seeds, also where it is trusted to send again")
	}
}

func TestTargetFailuresReplay(t *testing.T) {
	faults := badTargets()
	faults.FalseProbeRate = 0.3
	opts := DSTOptions{Seed: 11, Steps: 24, HealRounds: 2, HoldAbsent: true, Faults: &faults}
	if a, b := simulate(t, opts), simulate(t, opts); a.TraceHash != b.TraceHash || a.FaultTraceHash != b.FaultTraceHash {
		t.Error("the same seed gave two different runs")
	}
}
