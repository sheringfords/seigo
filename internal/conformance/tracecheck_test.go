package conformance

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/sim"
)

// v0.8 C3 trace validation. Evidence class: implementation trace against a
// spec. The traces come from the real compiled kernel (HTTP handlers,
// engine, reconcile, SQLite store) driven by the seeded DSTs in internal/sim;
// the checks read the spec files themselves. With SEIGO_TLA_TRACE_DIR set,
// the traces are also written as TLA+ modules for TLC (scripts/check_tlc.sh).

var maTraceSeeds = []int64{1, 2, 3, 4, 5, 6}

func maTrace(t *testing.T, seed int64) sim.MultiAgentTrace {
	t.Helper()
	rep, err := sim.RunMultiAgentDST(context.Background(), sim.MultiAgentOptions{Seed: seed, Steps: 160, Agents: 4})
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	return sim.MultiAgentTrace{Source: "internal/sim RunMultiAgentDST", StrictEpochGuard: true, Seed: seed, Steps: 160, Actions: rep.Actions}
}

func TestMultiAgentDSTTracesConformToSpec(t *testing.T) {
	counts := map[string]int{}
	for _, seed := range maTraceSeeds {
		tr := maTrace(t, seed)
		if bad := ValidateMultiAgentTrace(tr); len(bad) > 0 {
			t.Fatalf("seed %d: %s", seed, strings.Join(bad, "; "))
		}
		for _, a := range tr.Actions {
			counts[a.Act]++
		}
		for res, acts := range ProjectByResource(tr.Actions) {
			acts := acts
			exportTraceFiles(t, fmt.Sprintf("MultiAgentTrace_%d_%s", seed, strings.ReplaceAll(res, "-", "")), acts,
				func(name string) (string, string) { return MultiAgentTraceModule(name, acts, tr.StrictEpochGuard) })
		}
	}
	// The deployed server never takes Refuse: a gate refusal leaves the run
	// AWAITING_APPROVAL (RefuseRetain); runs end refused only through
	// FailCancelled (rollback) or TargetFail. Found by this validation.
	if counts["Refuse"] != 0 {
		t.Fatalf("unexpected terminal Refuse steps: %d", counts["Refuse"])
	}
	for _, act := range []string{"Admit", "Dispatch", "Apply", "RefuseRetain", "FailCancelled", "Advance", "Rollback", "Redefine", "Repolicy"} {
		if counts[act] == 0 {
			t.Fatalf("no %s step in any trace: %v", act, counts)
		}
	}
	t.Logf("action counts over %d seeds: %v", len(maTraceSeeds), counts)
}

func TestMultiAgentTraceValidatorRejectsDivergence(t *testing.T) {
	adm := func(r string, ep uint64) sim.MAAction {
		return sim.MAAction{Act: "Admit", Run: r, Resource: "x", Epoch: ep}
	}
	run := func(act, r string) sim.MAAction { return sim.MAAction{Act: act, Run: r, Resource: "x"} }
	bad := [][]sim.MAAction{
		// dispatch of an intent whose epoch was abandoned (causal cascade)
		{adm("a", 1), {Act: "Rollback", From: 1}, run("Dispatch", "a")},
		// refusing a run the gate admits
		{adm("a", 1), run("Refuse", "a")},
		// older-epoch effect after a newer one on the resource (reordering)
		{adm("a", 1), {Act: "Advance"}, adm("b", 2), run("Dispatch", "b"), run("Apply", "b"), run("Dispatch", "a")},
		// tool redefined between admission and dispatch (phantom tool)
		{{Act: "Admit", Run: "a", Resource: "x", Epoch: 1, Tool: true, Contract: 1}, {Act: "Redefine", Contract: 2}, run("Dispatch", "a")},
		// second apply (stale generation)
		{adm("a", 1), run("Dispatch", "a"), run("Apply", "a"), run("Apply", "a")},
		// admission in a stale epoch
		{{Act: "Advance"}, adm("a", 1)},
	}
	for i, acts := range bad {
		if len(ValidateMultiAgentTrace(sim.MultiAgentTrace{Actions: acts})) == 0 {
			t.Fatalf("bad trace %d accepted", i)
		}
	}
	if err := ValidateMultiAgentTrace(sim.MultiAgentTrace{Actions: []sim.MAAction{adm("a", 1), run("Dispatch", "a"), run("Apply", "a")}}); len(err) != 0 {
		t.Fatalf("good trace rejected: %v", err)
	}
}

// TestExportNegativeTLATraces writes the multi-agent negative control for
// scripts/check_tlc.sh; the Go validator must reject it too.
func TestExportNegativeTLATraces(t *testing.T) {
	badMA := []sim.MAAction{
		{Act: "Admit", Run: "a", Resource: "x", Epoch: 1},
		{Act: "Rollback", From: 1},
		{Act: "Dispatch", Run: "a", Resource: "x"},
		{Act: "Apply", Run: "a", Resource: "x"},
	}
	if len(ValidateMultiAgentTrace(sim.MultiAgentTrace{Actions: badMA, StrictEpochGuard: true})) == 0 {
		t.Fatal("negative multi-agent trace accepted")
	}
	exportTraceFiles(t, "NegMultiAgentTrace", badMA, func(name string) (string, string) { return MultiAgentTraceModule(name, badMA, true) })
}
