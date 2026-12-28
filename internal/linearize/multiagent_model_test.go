package linearize

// Explicit-state, breadth-first exploration of the bounded model in
// spec/SeigoMultiAgent.cfg (Runs = 3 of which ToolRuns = 2, MaxEpoch = 3,
// MaxContract = 2, MaxPolicy = 1, StrictEpochGuard = FALSE).
// Every action mirrors the TLA+ action of the same name. The four anomaly
// invariants are checked in every reachable state, and each gate condition
// is removed in turn (negative controls): the matching invariant must then
// fail, so the zero is not vacuous.
//
// Evidence class: model. This checks the gate composition as specified,
// not the Go implementation (see the server Phase B tests, the real-store
// histories in anomalies_test.go and the internal/sim multi-agent DST).

import (
	"os"
	"testing"
)

// maBound is the run bound of one exploration: runs 0..runs-1 exist and
// runs 0..toolRuns-1 call the MCP tool.
type maBound struct{ runs, toolRuns int }

// The default bound (2 runs: one tool run, one REST run) reaches every
// negative control; SEIGO_MODEL_FULL=1 explores the spec/SeigoMultiAgent.cfg
// bound (3 runs, 2 tool runs), about 10.4M states (minutes).
func maDefaultBound() maBound {
	if os.Getenv("SEIGO_MODEL_FULL") == "1" {
		return maBound{3, 2}
	}
	return maBound{2, 1}
}

const (
	maRuns        = 3
	maMaxEpoch    = 3
	maMaxContract = 2
	maMaxPolicy   = 1
	noFence       = -1
)

const (
	phIdle = iota
	phAdmitted
	phInflight
	phApplied
	phRefused
)

type maState struct {
	epoch       int8
	abandoned   [maMaxEpoch + 1]bool
	contract    int8
	policy      int8
	runPolicy   [maRuns]int8
	phase       [maRuns]int8
	runEpoch    [maRuns]int8
	runContract [maRuns]int8
	frontier    int8
	fence       int8
	applied     [maRuns]int8
	lastEpoch   int8
	staleGen    bool
	phantom     bool
	cascade     bool
	reordered   bool
}

type maGates struct {
	snapshot, egress, frontier, phaseDiscipline bool
	byVersion                                   bool // compares what a contract announces, not what it is
	b                                           maBound
}

// maAnnounced is Announced(c): the version that contract c tells its clients.
// Contracts 1 and 2 are two contents under one version.
func maAnnounced(c int8) int8 { return min(c, 1) }

func (g maGates) sameContract(a, b int8) bool {
	return a == b || g.byVersion && maAnnounced(a) == maAnnounced(b)
}

func (g maGates) ok(s maState, r int) bool {
	return (!g.snapshot || ((r >= g.b.toolRuns || g.sameContract(s.runContract[r], s.contract)) && s.runPolicy[r] == s.policy)) &&
		(!g.egress || !s.abandoned[s.runEpoch[r]]) &&
		(!g.frontier || s.runEpoch[r] >= s.frontier)
}

func maNext(s maState, g maGates) []maState {
	var out []maState
	for r := 0; r < g.b.runs; r++ {
		// Admit(r)
		if s.phase[r] == phIdle && !s.abandoned[s.epoch] {
			n := s
			n.phase[r], n.runEpoch[r], n.runContract[r], n.runPolicy[r] = phAdmitted, s.epoch, s.contract, s.policy
			out = append(out, n)
		}
		// Dispatch(r). Without phase discipline a zombie may resend an
		// already applied run (the negative control for stale-generation).
		dispatchable := s.phase[r] == phAdmitted || (!g.phaseDiscipline && s.phase[r] == phApplied)
		if dispatchable && s.fence == noFence && g.ok(s, r) {
			n := s
			n.phase[r], n.fence, n.frontier = phInflight, int8(r), s.runEpoch[r]
			n.phantom = s.phantom || (r < g.b.toolRuns && s.runContract[r] != s.contract) || s.runPolicy[r] != s.policy
			n.cascade = s.cascade || s.abandoned[s.runEpoch[r]]
			out = append(out, n)
		}
		// Refuse(r)
		if s.phase[r] == phAdmitted && s.fence == noFence && !g.ok(s, r) {
			n := s
			n.phase[r] = phRefused
			out = append(out, n)
		}
		// Apply(r)
		if s.phase[r] == phInflight && s.fence == int8(r) {
			n := s
			n.phase[r] = phApplied
			if s.applied[r] < 2 {
				n.applied[r]++
			}
			n.staleGen = s.staleGen || s.applied[r] >= 1
			n.reordered = s.reordered || s.runEpoch[r] < s.lastEpoch
			n.lastEpoch, n.fence = s.runEpoch[r], noFence
			out = append(out, n)
		}
		// TargetFail(r)
		if s.phase[r] == phInflight && s.fence == int8(r) {
			n := s
			n.phase[r], n.fence = phRefused, noFence
			out = append(out, n)
		}
		// FailCancelled(r)
		if s.phase[r] == phAdmitted && s.abandoned[s.runEpoch[r]] {
			n := s
			n.phase[r] = phRefused
			out = append(out, n)
		}
	}
	// Advance
	if s.epoch < maMaxEpoch {
		n := s
		n.epoch++
		out = append(out, n)
		// Rollback(from)
		for from := int8(1); from <= s.epoch; from++ {
			a := s
			for e := from; e <= s.epoch; e++ {
				a.abandoned[e] = true
			}
			a.epoch++
			out = append(out, a)
		}
	}
	// Redefine
	for c := int8(0); c <= maMaxContract; c++ {
		if c != s.contract {
			n := s
			n.contract = c
			out = append(out, n)
		}
	}
	// Repolicy
	for p := int8(0); p <= maMaxPolicy; p++ {
		if p != s.policy {
			n := s
			n.policy = p
			out = append(out, n)
		}
	}
	// RefuseRetain is a stutter and adds no state.
	// Done (stutter) needs no successor; Redefine is always enabled, so no
	// state deadlocks.
	return out
}

type maResult struct {
	states                                   int
	staleGen, phantom, cascade, reordered    bool
	appliedOnce, sawRefusal, sawAbandonedRun bool
}

func exploreMA(g maGates) maResult {
	init := maState{epoch: 1, contract: 1, fence: noFence}
	seen := map[maState]bool{init: true}
	queue := []maState{init}
	var res maResult
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		res.states++
		res.staleGen = res.staleGen || s.staleGen || s.applied[0] > 1 || s.applied[1] > 1 || s.applied[2] > 1
		res.phantom = res.phantom || s.phantom
		res.cascade = res.cascade || s.cascade
		res.reordered = res.reordered || s.reordered
		for r := 0; r < g.b.runs; r++ {
			res.appliedOnce = res.appliedOnce || s.applied[r] == 1
			res.sawRefusal = res.sawRefusal || s.phase[r] == phRefused
			res.sawAbandonedRun = res.sawAbandonedRun || (s.phase[r] == phAdmitted && s.abandoned[s.runEpoch[r]])
		}
		for _, n := range maNext(s, g) {
			if !seen[n] {
				seen[n] = true
				queue = append(queue, n)
			}
		}
	}
	return res
}

func TestMultiAgentModelExhaustive(t *testing.T) {
	b := maDefaultBound()
	all := maGates{snapshot: true, egress: true, frontier: true, phaseDiscipline: true, b: b}
	res := exploreMA(all)
	if res.staleGen || res.phantom || res.cascade || res.reordered {
		t.Fatalf("invariant violated with every gate: %+v", res)
	}
	// Non-vacuity: effects happen, refusals happen, and the crash window
	// (an admitted run in an abandoned epoch) is reachable.
	if !res.appliedOnce || !res.sawRefusal || !res.sawAbandonedRun {
		t.Fatalf("model too weak: %+v", res)
	}
	t.Logf("%d reachable states (runs=%d, tool runs=%d), 4 anomaly invariants hold", res.states, b.runs, b.toolRuns)

	controls := []struct {
		name  string
		g     maGates
		check func(maResult) bool
	}{
		{"without snapshot check: phantom-tool", maGates{egress: true, frontier: true, phaseDiscipline: true, b: b}, func(r maResult) bool { return r.phantom }},
		{"contracts compared by version: phantom-tool", maGates{snapshot: true, byVersion: true, egress: true, frontier: true, phaseDiscipline: true, b: b}, func(r maResult) bool { return r.phantom }},
		{"without egress admission: causal-cascade", maGates{snapshot: true, frontier: true, phaseDiscipline: true, b: b}, func(r maResult) bool { return r.cascade }},
		{"without resource frontier: reordering", maGates{snapshot: true, egress: true, phaseDiscipline: true, b: b}, func(r maResult) bool { return r.reordered }},
		{"without lease phase discipline: stale-generation", maGates{snapshot: true, egress: true, frontier: true, b: b}, func(r maResult) bool { return r.staleGen }},
	}
	for _, c := range controls {
		if r := exploreMA(c.g); !c.check(r) {
			t.Errorf("negative control %q: violation not reachable (%+v)", c.name, r)
		}
	}
}
