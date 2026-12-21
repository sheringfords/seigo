package linearize

// Explicit-state, breadth-first exploration of the bounded model in
// spec/SeigoMultiAgent.cfg (Runs = 3, MaxEpoch = 3, MaxContract = 2).
// Every action mirrors the TLA+ action of the same name. The four anomaly
// invariants are checked in every reachable state, and each gate condition
// is removed in turn (negative controls): the matching invariant must then
// fail, so the zero is not vacuous.
//
// Evidence class: model. This checks the gate composition as specified,
// not the Go implementation (see the server Phase B tests, the real-store
// histories in anomalies_test.go and the internal/sim multi-agent DST).

import "testing"

const (
	maRuns        = 3
	maMaxEpoch    = 3
	maMaxContract = 2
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
	epoch       int
	abandoned   [maMaxEpoch + 1]bool
	contract    int
	phase       [maRuns]int
	runEpoch    [maRuns]int
	runContract [maRuns]int
	frontier    int
	fence       int
	applied     [maRuns]int
	lastEpoch   int
	staleGen    bool
	phantom     bool
	cascade     bool
	reordered   bool
}

type maGates struct {
	snapshot, egress, frontier, phaseDiscipline bool
}

func (g maGates) ok(s maState, r int) bool {
	return (!g.snapshot || s.runContract[r] == s.contract) &&
		(!g.egress || !s.abandoned[s.runEpoch[r]]) &&
		(!g.frontier || s.runEpoch[r] >= s.frontier)
}

func maNext(s maState, g maGates) []maState {
	var out []maState
	for r := 0; r < maRuns; r++ {
		// Admit(r)
		if s.phase[r] == phIdle && !s.abandoned[s.epoch] {
			n := s
			n.phase[r], n.runEpoch[r], n.runContract[r] = phAdmitted, s.epoch, s.contract
			out = append(out, n)
		}
		// Dispatch(r). Without phase discipline a zombie may resend an
		// already applied run (the negative control for stale-generation).
		dispatchable := s.phase[r] == phAdmitted || (!g.phaseDiscipline && s.phase[r] == phApplied)
		if dispatchable && s.fence == noFence && g.ok(s, r) {
			n := s
			n.phase[r], n.fence, n.frontier = phInflight, r, s.runEpoch[r]
			n.phantom = s.phantom || s.runContract[r] != s.contract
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
		if s.phase[r] == phInflight && s.fence == r {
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
		// Abandon
		a := s
		a.abandoned[s.epoch] = true
		a.epoch++
		out = append(out, a)
	}
	// Redefine
	for c := 0; c <= maMaxContract; c++ {
		if c != s.contract {
			n := s
			n.contract = c
			out = append(out, n)
		}
	}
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
		for r := 0; r < maRuns; r++ {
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
	all := maGates{snapshot: true, egress: true, frontier: true, phaseDiscipline: true}
	res := exploreMA(all)
	if res.staleGen || res.phantom || res.cascade || res.reordered {
		t.Fatalf("invariant violated with every gate: %+v", res)
	}
	// Non-vacuity: effects happen, refusals happen, and the crash window
	// (an admitted run in an abandoned epoch) is reachable.
	if !res.appliedOnce || !res.sawRefusal || !res.sawAbandonedRun {
		t.Fatalf("model too weak: %+v", res)
	}
	t.Logf("%d reachable states, 4 anomaly invariants hold", res.states)

	controls := []struct {
		name  string
		g     maGates
		check func(maResult) bool
	}{
		{"without snapshot check: phantom-tool", maGates{egress: true, frontier: true, phaseDiscipline: true}, func(r maResult) bool { return r.phantom }},
		{"without egress admission: causal-cascade", maGates{snapshot: true, frontier: true, phaseDiscipline: true}, func(r maResult) bool { return r.cascade }},
		{"without resource frontier: reordering", maGates{snapshot: true, egress: true, phaseDiscipline: true}, func(r maResult) bool { return r.reordered }},
		{"without lease phase discipline: stale-generation", maGates{snapshot: true, egress: true, frontier: true}, func(r maResult) bool { return r.staleGen }},
	}
	for _, c := range controls {
		if r := exploreMA(c.g); !c.check(r) {
			t.Errorf("negative control %q: violation not reachable (%+v)", c.name, r)
		}
	}
}
