package sim

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/reconcile"
)

func probeRun(t *testing.T, seed uint64, mutant string) *DSTReport {
	t.Helper()
	rep, err := RunDST(context.Background(), DSTOptions{Seed: seed, Steps: 16, HealRounds: 2, ProbePack: true, Unsynced: true, Mutant: mutant,
		Faults: &dst.FaultConfig{NetworkDropRate: 0.05, NetworkTimeoutRate: 0.30, Network5xxRate: 0.05, ProbeLieRate: 0.60}})
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	return rep
}

// SoundDisposition under a target that lies to its probes: over 1,000 seeds no
// run is found absent that had an effect, none present that had none, and no
// effect happens twice. A run has one goroutine at a time, so the race detector,
// which makes it ten times slower, sees 100 of them; make sim runs all.
func TestProbePackDSTSoundDisposition(t *testing.T) {
	const shards = 8
	seeds := uint64(1000)
	if testing.Short() || raceEnabled {
		seeds = 100
	}
	var mu sync.Mutex
	verdicts, lies := map[reconcile.Verdict]int{}, map[string]int{}
	t.Run("seeds", func(t *testing.T) {
		for shard := range uint64(shards) {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				for seed := shard + 1; seed <= seeds; seed += shards {
					rep := probeRun(t, seed, "")
					if !rep.OK() {
						t.Errorf("seed %d:\n%s", seed, strings.Join(rep.Violations, "\n"))
					}
					mu.Lock()
					for k, n := range rep.Verdicts {
						verdicts[k] += n
					}
					for k, n := range rep.ProbeLies {
						lies[k] += n
					}
					mu.Unlock()
				}
			})
		}
	})
	t.Logf("%d seeds: verdicts %v, lies %v", seeds, verdicts, lies)
	for _, v := range []reconcile.Verdict{reconcile.VerdictConfirmedAbsent, reconcile.VerdictConfirmedCommitted, reconcile.VerdictInconclusive} {
		if verdicts[v] == 0 {
			t.Errorf("no probe said %s: this proves nothing about it", v)
		}
	}
	for _, lie := range dst.ProbeLies {
		if lies[lie] == 0 {
			t.Errorf("nobody told the lie %s", lie)
		}
	}
}

// The oracle sees a probe that believes a 404, and the same seed gives the same
// run.
func TestProbePackDSTNegativeControlAndReplay(t *testing.T) {
	caught := false
	for seed := uint64(1); seed <= 60 && !caught; seed++ {
		caught = strings.Contains(strings.Join(probeRun(t, seed, "status_probe").Violations, "\n"), "sound_disposition")
	}
	if !caught {
		t.Error("the http driver believed no lie in 60 seeds: the oracle is blind")
	}
	a, b := probeRun(t, 7, ""), probeRun(t, 7, "")
	if a.TraceHash != b.TraceHash || a.FaultTraceHash != b.FaultTraceHash {
		t.Error("the same seed gave two different runs")
	}
}
