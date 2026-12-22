package sim

// T15 — storage faults, deterministic replay, minimization and healing on
// the real compiled kernel (server, engine, reconcile, guard, SQLite store)
// under the DST environment.
//
// Invariants: I1 (one durable identity per operation), I2 (no fault alone
// authorizes another send), I3 (state CAS / dispatch generation), plus proof
// chain integrity, legal transitions and terminal immutability checked by
// the harness on every step.
//
// Evidence class: implementation, modeled faults. Storage faults here are
// MODELED at the store.Backend boundary by dst.FaultyBackend: SQLITE_BUSY,
// crash before a write is durable, SIGKILL before a durable op, and SIGKILL
// after it is durable but before the caller learns (lost commit ack).
// Physical corruption, torn writes, disk full and real process death are
// exercised against real files and processes elsewhere
// (internal/store/t15_*_test.go, internal/server/t15_*_test.go,
// internal/server/chaos_sigkill_test.go). See docs/conformance/
// evidence-v1.0.md for the simulator's blind spots.

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
)

var t15Faults = dst.FaultConfig{
	NetworkDropRate:    0.08,
	NetworkTimeoutRate: 0.08,
	Network5xxRate:     0.04,
	StorageBusyRate:    0.03,
	StorageCrashRate:   0.03,
	StorageKillRate:    0.02, // half before, half after the durable op
}

func runT15(t *testing.T, opts DSTOptions) *DSTReport {
	t.Helper()
	rep, err := RunDST(context.Background(), opts)
	if err != nil {
		t.Fatalf("RunDST seed %d: %v", opts.Seed, err)
	}
	return rep
}

func hasDuplicate(rep *DSTReport) bool {
	for _, v := range rep.Violations {
		if strings.Contains(v, string(dst.ViolationDuplicateEffect)) {
			return true
		}
	}
	return false
}

// Healthy kernel under network + storage faults: zero oracle violations, and
// after faults stop every run settles or is explicitly uncertain within
// three logical recovery rounds.
func TestT15_StorageFaultsThenHealSettles(t *testing.T) {
	seeds := []uint64{1, 2, 3, 4}
	if testing.Short() {
		seeds = seeds[:1]
	}
	for _, seed := range seeds {
		f := t15Faults
		rep := runT15(t, DSTOptions{Seed: seed, Steps: 80, Faults: &f, HealRounds: 3})
		if !rep.OK() {
			t.Fatalf("seed %d: %d violations:\n%s", seed, len(rep.Violations), strings.Join(rep.Violations, "\n"))
		}
		if len(rep.Faults) == 0 {
			t.Fatalf("seed %d injected no faults", seed)
		}
		t.Logf("seed %d: %d faults, restarts=%d reopens=%d applied=%d final=%v", seed, len(rep.Faults), rep.Restarts, rep.DBReopens, rep.Applied, rep.FinalStates)
	}
}

// A deliberately broken kernel (reconciliation that reports ABSENT without
// looking) must fail the oracle; the failing schedule replays identically
// twice, shrinks to a 1-minimal fault set that still fails, and the same
// minimal schedule passes on the real kernel.
func TestT15_ReplayTwiceAndMinimizeFailingSchedule(t *testing.T) {
	const mutant = "probe_always_absent"
	const steps = 60
	var seed uint64
	var failing *DSTReport
	for s := uint64(1); s <= 40; s++ {
		f := t15Faults
		rep := runT15(t, DSTOptions{Seed: s, Steps: steps, Faults: &f, Mutant: mutant, HealRounds: 2})
		if hasDuplicate(rep) {
			seed, failing = s, rep
			break
		}
	}
	if failing == nil {
		t.Fatal("the probe_always_absent mutant never failed the oracle in 40 seeds: the oracle is not credible for I2")
	}
	// Replay the failing schedule twice: identical step trace, fault trace
	// and oracle verdict.
	for i := 0; i < 2; i++ {
		f := t15Faults
		again := runT15(t, DSTOptions{Seed: seed, Steps: steps, Faults: &f, Mutant: mutant, HealRounds: 2})
		if again.TraceHash != failing.TraceHash || again.FaultTraceHash != failing.FaultTraceHash || !slices.Equal(again.Violations, failing.Violations) {
			t.Fatalf("replay %d diverged: trace %s vs %s, faults %s vs %s", i+1, again.TraceHash, failing.TraceHash, again.FaultTraceHash, failing.FaultTraceHash)
		}
	}
	reproduces := func(allowed []uint64) bool {
		f := t15Faults
		return hasDuplicate(runT15(t, DSTOptions{Seed: seed, Steps: steps, Faults: &f, Mutant: mutant, HealRounds: 2, AllowFaults: append([]uint64{}, allowed...)}))
	}
	minimal := dst.Shrink(failing.Faults, reproduces)
	if len(minimal) > len(failing.Faults) || !reproduces(minimal) || !reproduces(minimal) {
		t.Fatalf("minimized schedule %v does not retain the failure", minimal)
	}
	if !testing.Short() {
		for i := range minimal {
			if reproduces(slices.Delete(slices.Clone(minimal), i, i+1)) {
				t.Fatalf("minimized set %v is not 1-minimal (fault %d removable)", minimal, minimal[i])
			}
		}
	}
	// Control: the real kernel on the same minimal schedule passes.
	f := t15Faults
	if rep := runT15(t, DSTOptions{Seed: seed, Steps: steps, Faults: &f, AllowFaults: minimal, HealRounds: 3}); !rep.OK() {
		t.Fatalf("real kernel fails the minimal schedule: %v", rep.Violations)
	}
	t.Logf("seed %d: mutant failed with %d faults; minimized to %v; first violation: %s", seed, len(failing.Faults), minimal, failing.Violations[0])
}
