package sim

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/dst"
)

// A schedule with its faults is the whole run: it fails again in the same way without the
// seed that found it.
func TestScheduleReplaysARun(t *testing.T) {
	late := dst.WirelessProfile()
	faults, lies := badTargets(), dst.FaultConfig{NetworkDropRate: 0.05, NetworkTimeoutRate: 0.30, Network5xxRate: 0.05, ProbeLieRate: 0.60}
	faults.FalseProbeRate = 0.3
	seeds := uint64(10)
	if testing.Short() || raceEnabled {
		seeds = 5
	}
	failed := 0
	for name, opts := range map[string]DSTOptions{
		"storage":       {Steps: 40, Faults: &t15Faults, HealRounds: 2, Mutant: "probe_always_absent"},
		"bad targets":   {Steps: 24, Faults: &faults, HealRounds: 2},
		"late requests": {Steps: 60, Faults: &late, HealRounds: 3},
		"lying probes":  {Steps: 16, Faults: &lies, HealRounds: 2, ProbePack: true, Mutant: "status_probe"},
	} {
		for seed := uint64(1); seed <= seeds; seed++ {
			opts.Seed = seed
			rep := simulate(t, opts)
			failed += len(rep.Violations)
			again := opts
			var err error
			if again.Schedule, err = ParseSchedule(rep.Schedule.String()); err != nil {
				t.Fatal(err)
			}
			again.Faults, again.Steps = nil, 0
			got := simulate(t, again)
			if !slices.Equal(got.Violations, rep.Violations) || got.Applied != rep.Applied || got.Schedule.String() != rep.Schedule.String() {
				t.Errorf("%s, seed %d: %d violations and %d effects, want %d and %d\n%s\n%s\n%q\n%q", name, seed, len(got.Violations), got.Applied, len(rep.Violations), rep.Applied, rep.Schedule, got.Schedule, rep.Violations, got.Violations)
			}
		}
	}
	if failed == 0 {
		t.Error("no run failed: this proves nothing about a failure")
	}
}

// The negative control: a kernel with a deliberate bug fails after many steps, and the
// shrinker finds the few that are needed. Then the schedule is the proof of the bug: the
// real kernel passes it.
func TestShrinkFindsTheSmallestSchedule(t *testing.T) {
	opts := DSTOptions{Steps: 60, Faults: &t15Faults, HealRounds: 2, Mutant: "probe_always_absent", Unsynced: true}
	var failing *DSTReport
	for opts.Seed = 1; opts.Seed <= 40; opts.Seed++ {
		if failing = simulate(t, opts); hasDuplicate(failing) && strings.Contains(failing.Violations[0], "duplicate") {
			break
		}
	}
	if failing.OK() {
		t.Fatal("the mutant never failed")
	}
	start := time.Now()
	small, err := ShrinkDST(t.Context(), opts, failing)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("seed %d: %d steps with %d faults became %s in %s", opts.Seed, len(failing.Schedule), failing.Schedule.faults(), small.Schedule, time.Since(start))
	if len(failing.Schedule) < 60 || failing.Schedule.faults() < 3 || len(small.Schedule) > 3 || small.Schedule.faults() > 1 || !hasDuplicate(small) {
		t.Fatalf("not small: %s", small.FormatTable())
	}
	if again, err := ShrinkDST(t.Context(), opts, failing); err != nil || again.Schedule.String() != small.Schedule.String() {
		t.Fatalf("not deterministic: %v %v", again, err)
	}
	run := func(s Schedule, mutant string) *DSTReport {
		return simulate(t, DSTOptions{Seed: small.Seed, Schedule: s, HealRounds: small.opts.HealRounds, Mutant: mutant})
	}
	for i := range small.Schedule {
		if hasDuplicate(run(slices.Delete(slices.Clone(small.Schedule), i, i+1), opts.Mutant)) {
			t.Errorf("step %d of %s is not needed", i+1, small.Schedule)
		}
		for j := range small.Schedule[i].Faults {
			less := slices.Clone(small.Schedule)
			less[i].Faults = slices.Delete(slices.Clone(less[i].Faults), j, j+1)
			if hasDuplicate(run(less, opts.Mutant)) {
				t.Errorf("fault %d of step %d of %s is not needed", j+1, i+1, small.Schedule)
			}
		}
	}
	start = time.Now()
	if !hasDuplicate(run(small.Schedule, opts.Mutant)) {
		t.Error("the schedule does not fail again")
	}
	if took := time.Since(start); took > time.Second && !raceEnabled {
		t.Errorf("the replay took %s", took)
	}
	if real := run(small.Schedule, ""); !real.OK() {
		t.Errorf("the real kernel fails: %v", real.Violations)
	}
	if out := failing.Explain(t.Context()); !strings.Contains(out, "\nThe smallest schedule, 1 of 60 steps and 1 of ") || !strings.HasSuffix(out, "\nReplay: "+small.Replay()) {
		t.Errorf("a failing test does not say how to replay it:\n%s", out)
	}
	if out := small.FormatTable(); !strings.Contains(out, "\nReplay:      go run ./cmd/seigo-sim --dst --seed ") || !strings.Contains(out, " --mutant probe_always_absent") || !strings.Contains(out, " --replay "+small.Schedule.String()+"\n") {
		t.Errorf("no command to replay it:\n%s", out)
	}
}

// What did not fail is not shrunk, and a schedule that fails in another way is no
// smaller version of it.
func TestShrinkKeepsTheKindOfFailure(t *testing.T) {
	if _, err := ShrinkDST(t.Context(), DSTOptions{}, &DSTReport{}); err == nil {
		t.Error("shrank a run without a violation")
	}
	if _, err := ShrinkDST(t.Context(), DSTOptions{Unsynced: true}, &DSTReport{Seed: 1, Schedule: Schedule{{Op: opPay, Key: 1}}, Violations: []string{"honest_outcome: x"}}); err == nil {
		t.Error("shrank a run that does not fail again")
	}
	two := DSTOptions{Seed: 1, Unsynced: true, HealRounds: 2, Mutant: "probe_always_absent"}
	var err error
	if two.Schedule, err = ParseSchedule("pay1+storage_crash@12"); err != nil {
		t.Fatal(err)
	}
	bad := simulate(t, two)
	if !hasDuplicate(bad) {
		t.Fatalf("the schedule does not fail: %v", bad.Violations)
	}
	bad.Violations = []string{"honest_outcome: this run fails, and not like this"}
	if small, err := ShrinkDST(t.Context(), two, bad); !errors.Is(err, ErrNotReproduced) {
		t.Errorf("another failure counts as this one: %v %v", small, err)
	}
	for v, want := range map[string]string{
		"effect_oracle: duplicate_effect (key dst-key-0001 2 times)":         "effect_oracle: duplicate_effect",
		"step 12: illegal transition path run=run_1 A->B":                    "illegal transition path",
		"heal round 2: sweep failed with faults off: x":                      "sweep failed with faults off",
		"sound_disposition: key k was reconciled as x":                       "sound_disposition",
		"build proof key=dst-key-0001 state=FAILED: x":                       "build proof",
		"proof chain invalid for key=dst-key-0001: err=x":                    "proof chain invalid",
		"run key=dst-key-0001 state=FAILED: first signed event is a, want b": "run",
		"unsettled after heal: dst-key-0001=PENDING":                         "unsettled after heal",
		"step 3: run invariant violated run=run_1: x":                        "run invariant violated",
		"step 3: terminal immutability violated run=run_1 (A/ -> B/)":        "terminal immutability violated",
	} {
		if got := violationKind(v); got != want {
			t.Errorf("%q is of the kind %q, want %q", v, got, want)
		}
	}
}

// The command has every option that the run depends on.
func TestReplayCommand(t *testing.T) {
	got := replayCommand(DSTOptions{Seed: 9, Mutant: "status_probe", ProbePack: true, TargetKnowsKeys: true, HoldAbsent: true, HealRounds: 2}, Schedule{{Op: opPay, Key: 1}, {Op: opKill}})
	if want := "go run ./cmd/seigo-sim --dst --seed 9 --mutant status_probe --probe-pack --target-knows-keys --hold-absent --heal 2 --replay pay1,kill"; got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
}

func TestScheduleText(t *testing.T) {
	const text = "pay1+net_timeout@1:30s+process_kill@3:after,wire2+net_5xx@1:502,again1+net_delayed_delivery@2:1m12.5s,approve,probe+probe_lie@1:empty_200,clock45s,kill,reopen+storage_busy@4"
	s, err := ParseSchedule(text)
	if err != nil {
		t.Fatal(err)
	}
	if s.String() != text || len(s) != 8 || s.faults() != 6 || s[5].Wait != 45*time.Second {
		t.Errorf("%s: %+v", s, s)
	}
	for _, bad := range []string{"", "pay", "pay0", "pay1s", "clock45", "clock", "kill1", "again", "approve3s", "sell1", "pay1,", "pay1+", "pay1+net_timeout", "pay1+net_timeout@0:30s", "pay1+net_timeout@1",
		"pay1+net_5xx@1:200", "pay1+process_kill@1:during", "pay1+storage_busy@1:5s", "pay1+none@1", "probe+probe_lie@1:truth", "pay1+target_failure@1:x"} {
		if s, err := ParseSchedule(bad); err == nil {
			t.Errorf("%q is read as %+v", bad, s)
		}
	}
}

// One schedule of a run does the same alone as among all the others.
func TestSimulationShrinksToOneSchedule(t *testing.T) {
	opts := Options{Seed: 7, Schedules: 160, Mutant: mutantBlindRetry}
	all, err := Run(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if all.OK() || len(all.Failed) < 2 {
		t.Fatalf("the mutant broke %v", all.Failed)
	}
	one, err := ShrinkRun(t.Context(), opts, all)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(one.Only, all.Failed[:1]) || one.OK() || len(one.Violations) == 0 || one.Violations[0] != all.Violations[0] {
		t.Errorf("shrunk to %v: %q, want %q", one.Only, one.Violations, all.Violations)
	}
	if want := "--schedules 160 --mutant blind_retry --schedule "; !strings.Contains(one.FormatTable(), want) {
		t.Errorf("no command to replay it:\n%s", one.FormatTable())
	}
	opts.Mutant, opts.Only = "", one.Only
	if real, err := Run(t.Context(), opts); err != nil || !real.OK() {
		t.Errorf("the real kernel: %+v %v", real, err)
	}
	for _, bad := range []Options{{Schedules: 5, Only: []int{5}}, {Schedules: 5, Only: []int{-1}}, {Schedules: 5, Mutant: "nobody"}} {
		if _, err := Run(t.Context(), bad); err == nil {
			t.Errorf("%+v ran", bad)
		}
	}
}

func TestMultiAgentShrinksToItsFirstSteps(t *testing.T) {
	opts := MultiAgentOptions{Seed: 1, Steps: 160, Agents: 4, Mutant: mutantHidesPolicy}
	all, err := RunMultiAgentDST(t.Context(), opts)
	if err != nil || all.AnomalyFree() {
		t.Fatalf("the mutant broke nothing: %v", err)
	}
	small, err := ShrinkMultiAgent(t.Context(), opts, all)
	if err != nil || small.AnomalyFree() || small.Steps >= all.Steps || small.Details[0] != all.Details[0] {
		t.Fatalf("%v: %+v", err, small)
	}
	if out := all.Explain(t.Context()); !strings.HasSuffix(out, "\nReplay: "+small.Replay()) {
		t.Errorf("a failing test does not say how to replay it:\n%s", out)
	}
	opts.Steps = small.Steps - 1
	if less, err := RunMultiAgentDST(t.Context(), opts); err != nil || !less.AnomalyFree() {
		t.Errorf("%d steps are enough too: %v", opts.Steps, err)
	}
	if !strings.HasSuffix(small.Replay(), "--shrink=false --seed 1 --steps "+fmt.Sprint(small.Steps)+" --agents 4 --mutant hides_policy") {
		t.Errorf("%s", small.Replay())
	}
}

// A fault that does not matter is taken out, and its step stays.
func TestShrinkTakesOutFaults(t *testing.T) {
	s, err := ParseSchedule("pay1+net_drop@1+storage_busy@2,approve+storage_crash@1,kill")
	if err != nil {
		t.Fatal(err)
	}
	got := withoutFaults(s, func(s Schedule) bool { return strings.Contains(s.String(), "storage_busy@2") })
	if got.String() != "pay1+storage_busy@2,approve,kill" || s.faults() != 3 {
		t.Errorf("%s, from %s", got, s)
	}
}
