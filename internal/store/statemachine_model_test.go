package store

import (
	"fmt"
	"testing"
)

// This file is an explicit-state, breadth-first model checker for the bounded
// model in spec/SeigoKernel.cfg. Every action mirrors the TLA+ action of the
// same name, and every run-state CAS is guarded by the PRODUCTION
// ValidateRunTransition, so the Go transition table itself is model-checked
// against the RFC-001 safety invariants without requiring a JVM/TLC.

const (
	mRuns    = 2
	mWorkers = 2
	noneIdx  = -1
	noTerm   = 255
)

var mStates = []string{
	StatePending, StateRetryableConflict, StateAwaitingApproval, StateDispatched,
	StateUncertain, StateReported, StateVerified, StateFailed, StateReconciled,
}

func mIdx(name string) uint8 {
	for i, s := range mStates {
		if s == name {
			return uint8(i)
		}
	}
	panic("unknown state " + name)
}

var (
	sPending   = mIdx(StatePending)
	sRetryable = mIdx(StateRetryableConflict)
	sAwaiting  = mIdx(StateAwaitingApproval)
	sDisp      = mIdx(StateDispatched)
	sUnc       = mIdx(StateUncertain)
	sReported  = mIdx(StateReported)
	sVerified  = mIdx(StateVerified)
	sFailed    = mIdx(StateFailed)
	sRecon     = mIdx(StateReconciled)
)

// Outcomes.
const (
	oNone uint8 = iota
	oApplied
	oRejected
	oLost
)

// Compensation states.
const (
	cNone uint8 = iota
	cCompensating
	cUncertain
	cCompensated
)

var mCompLegal = map[[2]uint8]bool{
	{cNone, cCompensating}:        true,
	{cCompensating, cCompensated}: true,
	{cCompensating, cUncertain}:   true,
	{cUncertain, cCompensating}:   true,
	{cUncertain, cCompensated}:    true,
}

type kstate struct {
	st, gen, sent, inflight, outcome, applied, retries, firstTerm [mRuns]uint8
	comp, compApplied                                             [mRuns]uint8
	owner                                                         [mRuns]int8
	held                                                          [mWorkers][mRuns]uint8
	policyOK, needsApproval, approved, admitted, everDispatched   [mRuns]bool
	compSent, compInflight                                        [mRuns]bool
	fence                                                         int8
}

type kparams struct {
	maxRetries, rateLimit, maxGen uint8
}

func (s *kstate) cas(r int, from, to uint8) bool {
	if s.st[r] != from {
		return false
	}
	if ValidateRunTransition(mStates[from], mStates[to]) != nil {
		return false
	}
	s.st[r] = to
	if IsTerminal(mStates[to]) && s.firstTerm[r] == noTerm {
		s.firstTerm[r] = to
	}
	return true
}

func (s *kstate) admittedCount() uint8 {
	var n uint8
	for r := 0; r < mRuns; r++ {
		if s.admitted[r] {
			n++
		}
	}
	return n
}

func (s *kstate) passedGates(r int) bool {
	return s.policyOK[r] && s.admitted[r] && (!s.needsApproval[r] || s.approved[r])
}

func (s *kstate) fenceFree(r int) bool { return s.fence == noneIdx || s.fence == int8(r) }

func (s *kstate) releaseFence(r int) {
	if s.fence == int8(r) {
		s.fence = noneIdx
	}
}

func (s *kstate) compStep(r int, from, to uint8) bool {
	if s.comp[r] != from || !mCompLegal[[2]uint8{from, to}] {
		return false
	}
	s.comp[r] = to
	return true
}

func isSucceeded(st uint8) bool { return st == sReported || st == sVerified || st == sRecon }

// successors enumerates every enabled action (mirrors SeigoKernel!Next).
func successors(s kstate, p kparams) []kstate {
	var out []kstate
	try := func(f func(n *kstate) bool) {
		n := s
		if f(&n) {
			out = append(out, n)
		}
	}
	for r := 0; r < mRuns; r++ {
		r := r
		try(func(n *kstate) bool { return !n.policyOK[r] && n.cas(r, sPending, sFailed) }) // PolicyDeny
		try(func(n *kstate) bool {                                                         // Admit
			if n.st[r] != sPending || !n.policyOK[r] || n.admitted[r] || n.admittedCount() >= p.rateLimit {
				return false
			}
			n.admitted[r] = true
			return true
		})
		try(func(n *kstate) bool { // RateLimited
			return n.policyOK[r] && !n.admitted[r] && n.admittedCount() >= p.rateLimit && n.cas(r, sPending, sFailed)
		})
		for _, from := range []uint8{sPending, sRetryable} { // RequestApproval
			from := from
			try(func(n *kstate) bool {
				return n.admitted[r] && n.needsApproval[r] && !n.approved[r] && n.cas(r, from, sAwaiting)
			})
		}
		try(func(n *kstate) bool { // Approve
			if n.st[r] != sAwaiting || n.approved[r] {
				return false
			}
			n.approved[r] = true
			return true
		})
		try(func(n *kstate) bool { return !n.approved[r] && n.cas(r, sAwaiting, sFailed) }) // RejectApproval
		try(func(n *kstate) bool {                                                          // FenceConflict
			return n.admitted[r] && !n.fenceFree(r) && n.cas(r, sPending, sRetryable)
		})
		try(func(n *kstate) bool { return n.cas(r, sRetryable, sFailed) }) // ConflictAbandon
		for _, oc := range []uint8{oApplied, oRejected, oLost} {           // Deliver / Reject / Lose
			oc := oc
			try(func(n *kstate) bool {
				if n.inflight[r] == 0 {
					return false
				}
				if oc == oApplied {
					n.applied[r]++
				}
				n.inflight[r] = 0
				n.outcome[r] = oc
				return true
			})
		}
		try(func(n *kstate) bool { // LeaseExpire
			if n.inflight[r] != 0 || !n.cas(r, sDisp, sUnc) {
				return false
			}
			n.owner[r] = noneIdx
			return true
		})
		try(func(n *kstate) bool { // ProbeCommitted
			if n.applied[r] == 0 || !n.cas(r, sUnc, sRecon) {
				return false
			}
			n.releaseFence(r)
			return true
		})
		try(func(n *kstate) bool { // ProbeAbsentDispose
			if n.applied[r] != 0 || n.inflight[r] != 0 || !n.cas(r, sUnc, sRecon) {
				return false
			}
			n.releaseFence(r)
			return true
		})
		try(func(n *kstate) bool { // HumanReconcile
			if n.inflight[r] != 0 || !n.cas(r, sUnc, sRecon) {
				return false
			}
			n.releaseFence(r)
			return true
		})
		// Compensation lifecycle.
		try(func(n *kstate) bool { // BeginComp
			if !isSucceeded(n.st[r]) || !n.compStep(r, cNone, cCompensating) {
				return false
			}
			n.compSent[r] = false
			return true
		})
		try(func(n *kstate) bool { // CompSend
			if n.comp[r] != cCompensating || n.compSent[r] || n.compInflight[r] {
				return false
			}
			n.compSent[r], n.compInflight[r] = true, true
			return true
		})
		try(func(n *kstate) bool { // CompDeliver
			if !n.compInflight[r] {
				return false
			}
			n.compApplied[r]++
			n.compInflight[r] = false
			return true
		})
		try(func(n *kstate) bool { // CompLose
			if !n.compInflight[r] {
				return false
			}
			n.compInflight[r] = false
			return true
		})
		try(func(n *kstate) bool { // CompAck
			return n.compSent[r] && !n.compInflight[r] && n.compApplied[r] > 0 && n.compStep(r, cCompensating, cCompensated)
		})
		try(func(n *kstate) bool { // CompTimeout
			return n.compSent[r] && !n.compInflight[r] && n.compStep(r, cCompensating, cUncertain)
		})
		try(func(n *kstate) bool { // CompReconcile
			if n.compInflight[r] {
				return false
			}
			if n.compApplied[r] > 0 {
				return n.compStep(r, cUncertain, cCompensated)
			}
			if !n.compStep(r, cUncertain, cCompensating) {
				return false
			}
			n.compSent[r] = false
			return true
		})

		for w := 0; w < mWorkers; w++ {
			w := w
			for _, from := range []uint8{sPending, sRetryable, sAwaiting} { // Claim
				from := from
				try(func(n *kstate) bool {
					if !n.passedGates(r) || !n.fenceFree(r) || n.gen[r] >= p.maxGen || !n.cas(r, from, sDisp) {
						return false
					}
					n.gen[r]++
					n.owner[r] = int8(w)
					n.held[w][r] = n.gen[r]
					n.outcome[r] = oNone
					n.fence = int8(r)
					n.everDispatched[r] = true
					return true
				})
			}
			try(func(n *kstate) bool { // Send
				if n.st[r] != sDisp || n.owner[r] != int8(w) || n.held[w][r] != n.gen[r] || n.sent[r] >= n.gen[r] || n.inflight[r] != 0 {
					return false
				}
				n.sent[r] = n.gen[r]
				n.inflight[r] = n.gen[r]
				return true
			})
			fenced := func(n *kstate) bool {
				return n.st[r] == sDisp && n.owner[r] == int8(w) && n.held[w][r] == n.gen[r] && n.sent[r] == n.gen[r] && n.inflight[r] == 0
			}
			for _, to := range []uint8{sReported, sVerified} { // ReportSuccess
				to := to
				try(func(n *kstate) bool {
					if !fenced(n) || n.outcome[r] != oApplied || !n.cas(r, sDisp, to) {
						return false
					}
					n.owner[r] = noneIdx
					n.releaseFence(r)
					return true
				})
			}
			try(func(n *kstate) bool { // ReportFailure
				if !fenced(n) || n.outcome[r] != oRejected || !n.cas(r, sDisp, sFailed) {
					return false
				}
				n.owner[r] = noneIdx
				n.releaseFence(r)
				return true
			})
			try(func(n *kstate) bool { // ReportUncertain
				if !fenced(n) || !n.cas(r, sDisp, sUnc) {
					return false
				}
				n.owner[r] = noneIdx
				return true
			})
			try(func(n *kstate) bool { // ProbeAbsentRetry
				if n.applied[r] != 0 || n.inflight[r] != 0 || n.retries[r] >= p.maxRetries || !n.passedGates(r) ||
					!n.fenceFree(r) || n.gen[r] >= p.maxGen || !n.cas(r, sUnc, sDisp) {
					return false
				}
				n.gen[r]++
				n.owner[r] = int8(w)
				n.held[w][r] = n.gen[r]
				n.outcome[r] = oNone
				n.retries[r]++
				n.fence = int8(r)
				n.everDispatched[r] = true
				return true
			})
		}
	}
	return out
}

func checkInvariants(s kstate, p kparams) error {
	if s.admittedCount() > p.rateLimit {
		return fmt.Errorf("RateLimitAdmission violated")
	}
	for r := 0; r < mRuns; r++ {
		if s.applied[r] > 1 {
			return fmt.Errorf("NoDoubleExecution violated for run %d", r)
		}
		if s.everDispatched[r] && !s.passedGates(r) {
			return fmt.Errorf("NoPolicyBypass violated for run %d", r)
		}
		if s.compApplied[r] > 1 {
			return fmt.Errorf("NoUnreconciledCompensationReplay violated for run %d", r)
		}
		if s.firstTerm[r] != noTerm && s.st[r] != s.firstTerm[r] {
			return fmt.Errorf("TerminalImmutability violated for run %d", r)
		}
		if s.retries[r] > p.maxRetries {
			return fmt.Errorf("BoundedRetry violated for run %d", r)
		}
		for w := 0; w < mWorkers; w++ {
			if s.held[w][r] > s.gen[r] {
				return fmt.Errorf("MonotonicLeaseOwnership: worker %d holds future generation of run %d", w, r)
			}
			for w2 := 0; w2 < mWorkers; w2++ {
				if w != w2 && s.held[w][r] > 0 && s.held[w][r] == s.held[w2][r] {
					return fmt.Errorf("MonotonicLeaseOwnership: workers %d,%d share generation of run %d", w, w2, r)
				}
			}
		}
		if s.owner[r] != noneIdx && s.held[s.owner[r]][r] != s.gen[r] {
			return fmt.Errorf("MonotonicLeaseOwnership: owner of run %d does not hold current generation", r)
		}
		if s.st[r] == sDisp && s.owner[r] == noneIdx {
			return fmt.Errorf("MonotonicLeaseOwnership: DISPATCHED run %d has no owner", r)
		}
	}
	return nil
}

func checkStep(a, b kstate) error {
	for r := 0; r < mRuns; r++ {
		if b.gen[r] < a.gen[r] {
			return fmt.Errorf("LeaseMonotonic violated for run %d", r)
		}
		if a.st[r] != b.st[r] {
			if IsTerminal(mStates[a.st[r]]) {
				return fmt.Errorf("TerminalStutters violated for run %d", r)
			}
			if !IsLegalTransition(mStates[a.st[r]], mStates[b.st[r]]) {
				return fmt.Errorf("OnlyLegalTransitions violated: %s -> %s", mStates[a.st[r]], mStates[b.st[r]])
			}
		}
	}
	return nil
}

func exploreKernelModel(t *testing.T, p kparams) (int, map[string]bool) {
	t.Helper()
	var inits []kstate
	for mask := 0; mask < 1<<(2*mRuns); mask++ {
		var s kstate
		s.fence = noneIdx
		for r := 0; r < mRuns; r++ {
			s.owner[r] = noneIdx
			s.firstTerm[r] = noTerm
			s.st[r] = sPending
			s.policyOK[r] = mask&(1<<(2*r)) != 0
			s.needsApproval[r] = mask&(1<<(2*r+1)) != 0
		}
		inits = append(inits, s)
	}
	seen := make(map[kstate]struct{}, 1<<16)
	queue := make([]kstate, 0, 1<<12)
	for _, s := range inits {
		if err := checkInvariants(s, p); err != nil {
			t.Fatalf("initial state violates invariant: %v", err)
		}
		seen[s] = struct{}{}
		queue = append(queue, s)
	}
	reachedStates := map[string]bool{}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for r := 0; r < mRuns; r++ {
			reachedStates[mStates[cur.st[r]]] = true
		}
		for _, nxt := range successors(cur, p) {
			if err := checkStep(cur, nxt); err != nil {
				t.Fatalf("action property violated: %v\nfrom %+v\nto   %+v", err, cur, nxt)
			}
			if _, ok := seen[nxt]; ok {
				continue
			}
			if err := checkInvariants(nxt, p); err != nil {
				t.Fatalf("invariant violated: %v\nstate %+v", err, nxt)
			}
			seen[nxt] = struct{}{}
			queue = append(queue, nxt)
		}
	}
	return len(seen), reachedStates
}

// TestKernelModelExhaustive model-checks the RFC-001 kernel (SeigoKernel.cfg bounds)
// using the production transition table as the CAS guard.
func TestKernelModelExhaustive(t *testing.T) {
	cases := []struct {
		p        kparams
		allReach bool // every kernel state must be reachable (non-vacuity)
	}{
		{kparams{maxRetries: 1, rateLimit: 2, maxGen: 3}, true},  // SeigoKernel.cfg
		{kparams{maxRetries: 1, rateLimit: 1, maxGen: 3}, false}, // saturated rate limiter: no fence contention
	}
	for _, tc := range cases {
		p := tc.p
		t.Run(fmt.Sprintf("retries=%d_rate=%d_gen=%d", p.maxRetries, p.rateLimit, p.maxGen), func(t *testing.T) {
			n, reached := exploreKernelModel(t, p)
			t.Logf("explored %d distinct reachable states with 0 invariant violations", n)
			for _, s := range mStates {
				if tc.allReach && !reached[s] {
					t.Errorf("model never reaches state %s (vacuous spec?)", s)
				}
			}
			if n < 1000 {
				t.Errorf("suspiciously small state space: %d", n)
			}
		})
	}
}

// TestKernelModelDetectsUnsafeTable proves the model checker is not vacuous:
// widening the production table with a blind-replay edge (UNCERTAIN -> DISPATCHED
// without a probe) must be caught as a NoDoubleExecution violation.
func TestKernelModelDetectsUnsafeTable(t *testing.T) {
	p := kparams{maxRetries: 1, rateLimit: 2, maxGen: 3}
	var s kstate
	s.fence = noneIdx
	for r := 0; r < mRuns; r++ {
		s.owner[r] = noneIdx
		s.firstTerm[r] = noTerm
		s.st[r] = sPending
		s.policyOK[r] = true
	}
	// Drive run 0: admit, claim, send, deliver, lease expiry -> UNCERTAIN with applied=1.
	s.admitted[0] = true
	if !s.cas(0, sPending, sDisp) {
		t.Fatal("claim failed")
	}
	s.gen[0], s.owner[0], s.held[0][0], s.fence, s.everDispatched[0] = 1, 0, 1, 0, true
	s.sent[0], s.applied[0], s.outcome[0] = 1, 1, oApplied
	if !s.cas(0, sDisp, sUnc) {
		t.Fatal("expire failed")
	}
	s.owner[0] = noneIdx
	// A blind replay (ignoring the applied[r]=0 probe precondition) re-dispatches.
	blind := s
	if !blind.cas(0, sUnc, sDisp) {
		t.Fatal("UNCERTAIN -> DISPATCHED must be legal (probe-gated retry)")
	}
	blind.gen[0]++
	blind.owner[0] = 1
	blind.held[1][0] = blind.gen[0]
	blind.applied[0]++ // the replayed effect lands
	if err := checkInvariants(blind, p); err == nil {
		t.Fatal("model checker failed to flag a blind replay double execution")
	}
	// And the real action set never enables that successor.
	for _, n := range successors(s, p) {
		if n.st[0] == sDisp {
			t.Fatalf("ProbeAbsentRetry enabled although the effect was applied: %+v", n)
		}
	}
}
