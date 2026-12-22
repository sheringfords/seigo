package conformance

// v0.8 C3 trace validation. Evidence class: implementation trace against a
// spec. The traces come from the real compiled kernel (HTTP handlers,
// engine, reconcile, SQLite store) driven by the seeded DSTs in internal/sim;
// the checks read the spec files themselves. With SEIGO_TLA_TRACE_DIR set,
// the traces are also written as TLA+ modules for TLC (scripts/check_tlc.sh).

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/sim"
)

var traceFaults = dst.FaultConfig{
	NetworkDropRate:    0.08,
	NetworkTimeoutRate: 0.08,
	Network5xxRate:     0.04,
	StorageBusyRate:    0.03,
	StorageCrashRate:   0.03,
	StorageKillRate:    0.02,
}

var kernelTraceSeeds = []uint64{20260301, 42, 99999, 7, 1234}
var maTraceSeeds = []int64{1, 2, 3, 4, 5, 6}

func specPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "spec", name)
}

func kernelTrace(t *testing.T, seed uint64) sim.KernelTrace {
	t.Helper()
	rec := sim.NewTransitionRecorder()
	f := traceFaults
	rep, err := sim.RunDST(context.Background(), sim.DSTOptions{Seed: seed, Steps: 120, Faults: &f, HealRounds: 3, Recorder: rec})
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	if !rep.OK() {
		t.Fatalf("seed %d: DST violations:\n%s", seed, rep.FormatTable())
	}
	if err := rec.Err(); err != nil {
		t.Fatalf("seed %d: incomplete trace: %v", seed, err)
	}
	return sim.KernelTrace{Source: "internal/sim RunDST (faults: network, storage busy/crash, SIGKILL)", Seed: seed, Steps: 120, Transitions: rec.Transitions()}
}

func maTrace(t *testing.T, seed int64) sim.MultiAgentTrace {
	t.Helper()
	rep, err := sim.RunMultiAgentDST(context.Background(), sim.MultiAgentOptions{Seed: seed, Steps: 160, Agents: 4})
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	return sim.MultiAgentTrace{Source: "internal/sim RunMultiAgentDST", StrictEpochGuard: true, Seed: seed, Steps: 160, Actions: rep.Actions}
}

func TestKernelDSTTracesConformToSpec(t *testing.T) {
	ks, err := ParseKernelSpec(specPath(t, "SeigoKernel.tla"))
	if err != nil {
		t.Fatal(err)
	}
	covered := map[[2]string]bool{}
	total := 0
	for _, seed := range kernelTraceSeeds {
		tr := kernelTrace(t, seed)
		if bad := ValidateKernelTrace(ks, tr); len(bad) > 0 {
			t.Fatalf("seed %d: %d divergences, first: %s", seed, len(bad), bad[0])
		}
		for _, x := range tr.Transitions {
			if x.From != "" {
				covered[[2]string{x.From, x.To}] = true
			}
		}
		total += len(tr.Transitions)
		exportTraceFiles(t, fmt.Sprintf("KernelTrace_%d", seed), tr, func(name string) (string, string) { return KernelTraceModule(name, tr) })
	}
	if total < 100 || len(covered) < 6 {
		t.Fatalf("traces too weak: %d transitions, %d distinct legal pairs", total, len(covered))
	}
	var pairs []string
	for p := range covered {
		pairs = append(pairs, p[0]+"->"+p[1])
	}
	t.Logf("%d transitions over %d seeds; %d of %d LegalTransitions pairs exercised: %s", total, len(kernelTraceSeeds), len(covered), len(ks.Legal), strings.Join(sortStrings(pairs), ", "))
}

func TestKernelTraceValidatorRejectsDivergence(t *testing.T) {
	ks, err := ParseKernelSpec(specPath(t, "SeigoKernel.tla"))
	if err != nil {
		t.Fatal(err)
	}
	bad := []sim.KernelTrace{
		{Transitions: []sim.RunTransition{{Run: "r1", To: "DISPATCHED"}}},
		{Transitions: []sim.RunTransition{{Run: "r1", To: "PENDING"}, {Run: "r1", From: "PENDING", To: "VERIFIED"}}},
		{Transitions: []sim.RunTransition{{Run: "r1", To: "PENDING"}, {Run: "r1", From: "PENDING", To: "FAILED"}, {Run: "r1", From: "FAILED", To: "DISPATCHED"}}},
		{Transitions: []sim.RunTransition{{Run: "r1", To: "PENDING"}, {Run: "r1", From: "DISPATCHED", To: "VERIFIED"}}},
	}
	for i, tr := range bad {
		if len(ValidateKernelTrace(ks, tr)) == 0 {
			t.Fatalf("bad trace %d accepted", i)
		}
	}
	// Non-vacuity against the spec: dropping one legal pair the real kernel
	// uses from the parsed spec makes the real trace fail.
	tr := kernelTrace(t, kernelTraceSeeds[0])
	weak := KernelSpec{Initial: ks.Initial, Terminal: ks.Terminal, Legal: map[[2]string]bool{}}
	for p := range ks.Legal {
		weak.Legal[p] = p != [2]string{"PENDING", "AWAITING_APPROVAL"}
	}
	if len(ValidateKernelTrace(weak, tr)) == 0 {
		t.Fatal("real trace still valid against a spec without PENDING->AWAITING_APPROVAL")
	}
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

// exportTraceFiles writes <name>.json, <name>.tla and <name>.cfg into
// SEIGO_TLA_TRACE_DIR when it is set.
func exportTraceFiles(t *testing.T, name string, v any, render func(string) (string, string)) {
	t.Helper()
	dir := os.Getenv("SEIGO_TLA_TRACE_DIR")
	if dir == "" {
		return
	}
	raw, _ := json.MarshalIndent(v, "", " ")
	tla, cfg := render(name)
	for ext, body := range map[string]string{".json": string(raw), ".tla": tla, ".cfg": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name+ext), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func sortStrings(s []string) []string {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
	return s
}

// TestExportNegativeTLATraces writes the two trace negative controls for
// scripts/check_tlc.sh; the Go validator must reject them too.
func TestExportNegativeTLATraces(t *testing.T) {
	ks, err := ParseKernelSpec(specPath(t, "SeigoKernel.tla"))
	if err != nil {
		t.Fatal(err)
	}
	badKernel := sim.KernelTrace{Source: "negative control", Transitions: []sim.RunTransition{
		{Run: "r1", To: "PENDING"}, {Run: "r1", From: "PENDING", To: "DISPATCHED"},
		{Run: "r1", From: "DISPATCHED", To: "FAILED"}, {Run: "r1", From: "FAILED", To: "DISPATCHED"},
	}}
	if len(ValidateKernelTrace(ks, badKernel)) == 0 {
		t.Fatal("negative kernel trace accepted")
	}
	badMA := []sim.MAAction{
		{Act: "Admit", Run: "a", Resource: "x", Epoch: 1},
		{Act: "Rollback", From: 1},
		{Act: "Dispatch", Run: "a", Resource: "x"},
		{Act: "Apply", Run: "a", Resource: "x"},
	}
	if len(ValidateMultiAgentTrace(sim.MultiAgentTrace{Actions: badMA, StrictEpochGuard: true})) == 0 {
		t.Fatal("negative multi-agent trace accepted")
	}
	exportTraceFiles(t, "NegKernelTrace", badKernel, func(name string) (string, string) { return KernelTraceModule(name, badKernel) })
	exportTraceFiles(t, "NegMultiAgentTrace", badMA, func(name string) (string, string) { return MultiAgentTraceModule(name, badMA, true) })
}
