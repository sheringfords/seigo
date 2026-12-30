package store

import (
	"fmt"
	"os"
	"slices"
	"strings"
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
	mSteps   = 2
	mIntents = 2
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

// Reconciliation dispositions (TLA Dispositions).
const (
	dNone uint8 = iota
	dPresent
	dAbsent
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
	late, disp, gatedGen                                          [mRuns]uint8
	comp, compApplied                                             [mSteps]uint8
	stepRun                                                       [mSteps]int8
	owner                                                         [mRuns]int8
	held                                                          [mWorkers][mRuns]uint8
	policyOK, needsApproval, approved, admitted                   [mRuns]bool
	lag, keyGone                                                  [mRuns]bool // keyGone is the negation of TLA keyLive
	over                                                          [mRuns]bool // only the database knows it
	compSent, compInflight, compLate                              [mSteps]bool
	fence                                                         int8

	// Of the intents. Without any they stay as they are.
	runOf   [mIntents]int8
	told    [mIntents]uint8
	opened  [mIntents]bool
	current int8
}

// What the caller of an intent was told (TLA Told).
const (
	tNothing uint8 = iota
	tAnswer
	tDuplicate
)

type kparams struct {
	maxRetries, rateLimit, maxGen uint8
	workers                       int         // how many of the mWorkers there are; 0: all
	steps                         int         // how many of the mSteps can be bound to a run
	dedupe                        [mRuns]bool // TLA DedupeRuns
	atomic                        [mRuns]bool // TLA AtomicRuns
	intents                       int         // how many of the mIntents there are; 0: every run is wanted
	derived                       [mIntents]bool

	// Mutations (non-vacuity tests only): each re-introduces one bug the
	// Round 5 TLC review found, and the checker must report it.
	mutAbsentRetryIgnoresLate bool // MayRepeat without Quiescent
	mutAbsentRetryIgnoresLag  bool // Quiet without the lag of the target's reads
	mutRetryIgnoresRetention  bool // MayRepeat when the target forgot the key
	mutUndoIgnoresLate        bool // CompReconcile while a lost request may land
	mutReconciledIsSuccess    bool // BeginComp on any RECONCILED run
	mutRetrySkipsPolicy       bool // RetryUncertain without re-evaluating policy
	mutRunBacksTwoSteps       bool // BindStep without the global run binding (B3-1)
	// ProbeAbsentDispose while the request of a silent worker is in flight.
	mutHeartbeatEndsQuiescence bool
	mutSendAfterExpiry         bool // Send on the clock of the worker
	mutUnusedIgnoresSent       bool // ClaimUnused without looking at sent
	mutLateSuccessIsAnyAnswer  bool // LateSuccess for a request without a success
	mutErrorMeansNothing       bool // ReportFailure for a target that is not atomic
	mutErrorOfTheRetry         bool // ReportFailure although nobody asked about the attempt before
	mutSilentReplay            bool // Answer tells a duplicate the answer as its own
	mutOpenScopeEnds           bool // ScopeEnds while the run is open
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

// succeeded mirrors TLA Succeeded(r): RECONCILED counts only as CONFIRMED_PRESENT.
func (s *kstate) succeeded(r int, p kparams) bool {
	if s.st[r] == sReported || s.st[r] == sVerified {
		return true
	}
	return s.st[r] == sRecon && (s.disp[r] == dPresent || p.mutReconciledIsSuccess)
}

func (s *kstate) quiescent(r int) bool { return s.inflight[r] == 0 && s.late[r] == 0 }

// quietFor is quiet for a kernel that may have a mutation.
func (s *kstate) quietFor(r int, p kparams) bool {
	return s.quiet(r) || p.mutHeartbeatEndsQuiescence && s.late[r] == 0 && !s.lag[r]
}

// shown and quiet mirror TLA Shown(r) and Quiet(r).
func (s *kstate) shown(r int) bool { return s.applied[r] > 0 && !s.lag[r] }

func (s *kstate) quiet(r int) bool { return s.quiescent(r) && !s.lag[r] }

// land mirrors TLA Land(r): a deduping target applies a key at most once while it
// remembers it, and shows an effect only after a while.
func (s *kstate) land(r int, p kparams) {
	if p.dedupe[r] && !s.keyGone[r] && s.applied[r] > 0 {
		return
	}
	s.applied[r]++
	s.lag[r] = true
}

// mayRepeat mirrors TLA MayRepeat(r).
func (s *kstate) mayRepeat(r int, p kparams) bool {
	if p.dedupe[r] {
		return !s.keyGone[r] || p.mutRetryIgnoresRetention
	}
	if p.mutAbsentRetryIgnoresLate && s.inflight[r] == 0 || p.mutAbsentRetryIgnoresLag && s.quiescent(r) {
		return !s.shown(r)
	}
	return !s.shown(r) && s.quiet(r)
}

// wanted mirrors TLA Wanted(r).
func (s *kstate) wanted(r int, p kparams) bool {
	return p.intents == 0 || slices.Contains(s.runOf[:p.intents], int8(r))
}

// settled mirrors TLA Settled(r) (the Terminated stutter step's guard).
func (s *kstate) settled(r int, p kparams) bool {
	return IsTerminal(mStates[s.st[r]]) && s.quiescent(r) || !s.wanted(r, p)
}

// stepSettled mirrors TLA StepSettled(s).
func (s *kstate) stepSettled(i int) bool {
	return !s.compInflight[i] && !s.compLate[i] && (s.comp[i] == cNone || s.comp[i] == cCompensated)
}

// sortSteps picks one of the states that differ only in which step is which.
// The steps are interchangeable, so exploring one of them is enough.
func (s *kstate) sortSteps() {
	key := func(i int) [6]int {
		b := func(v bool) int {
			if v {
				return 1
			}
			return 0
		}
		return [6]int{int(s.stepRun[i]), int(s.comp[i]), int(s.compApplied[i]), b(s.compSent[i]), b(s.compInflight[i]), b(s.compLate[i])}
	}
	a, b := key(0), key(1)
	if slices.Compare(a[:], b[:]) > 0 {
		s.stepRun[0], s.stepRun[1] = s.stepRun[1], s.stepRun[0]
		s.comp[0], s.comp[1] = s.comp[1], s.comp[0]
		s.compApplied[0], s.compApplied[1] = s.compApplied[1], s.compApplied[0]
		s.compSent[0], s.compSent[1] = s.compSent[1], s.compSent[0]
		s.compInflight[0], s.compInflight[1] = s.compInflight[1], s.compInflight[0]
		s.compLate[0], s.compLate[1] = s.compLate[1], s.compLate[0]
	}
}

// successors enumerates every enabled action (mirrors SeigoKernel!Next).
func successors(s kstate, p kparams) []kstate {
	var out []kstate
	try := func(f func(n *kstate) bool) {
		n := s
		if f(&n) {
			n.sortSteps()
			out = append(out, n)
		}
	}
	for r := 0; r < mRuns; r++ {
		r := r
		try(func(n *kstate) bool { return n.wanted(r, p) && !n.policyOK[r] && n.cas(r, sPending, sFailed) }) // PolicyDeny
		try(func(n *kstate) bool {                                                                           // Admit
			if !n.wanted(r, p) || n.st[r] != sPending || !n.policyOK[r] || n.admitted[r] || n.admittedCount() >= p.rateLimit {
				return false
			}
			n.admitted[r] = true
			return true
		})
		try(func(n *kstate) bool { // RateLimited
			return n.wanted(r, p) && n.policyOK[r] && !n.admitted[r] && n.admittedCount() >= p.rateLimit && n.cas(r, sPending, sFailed)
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
		try(func(n *kstate) bool { return n.cas(r, sAwaiting, sFailed) })                   // ApprovalDeadlineExpire
		try(func(n *kstate) bool {                                                          // PolicyRevoke
			if !n.policyOK[r] || IsTerminal(mStates[n.st[r]]) {
				return false
			}
			n.policyOK[r] = false
			return true
		})
		try(func(n *kstate) bool { // ApprovalDispatchDenied
			return n.approved[r] && !n.policyOK[r] && n.cas(r, sAwaiting, sFailed)
		})
		try(func(n *kstate) bool { // FenceConflict
			return n.admitted[r] && !n.fenceFree(r) && n.cas(r, sPending, sRetryable)
		})
		try(func(n *kstate) bool { return n.cas(r, sRetryable, sFailed) }) // ConflictAbandon
		for _, oc := range []uint8{oApplied, oRejected, oLost} {           // Deliver / Reject / Timeout
			oc := oc
			try(func(n *kstate) bool {
				if n.inflight[r] == 0 {
					return false
				}
				switch oc {
				case oApplied:
					n.land(r, p)
				case oLost:
					n.late[r] = n.inflight[r] // the request may still land
				}
				n.inflight[r] = 0
				n.outcome[r] = oc
				return true
			})
		}
		if !p.atomic[r] {
			try(func(n *kstate) bool { // Reject by a target that did the effect all the same
				if n.inflight[r] == 0 {
					return false
				}
				n.land(r, p)
				n.inflight[r], n.outcome[r] = 0, oRejected
				return true
			})
		}
		try(func(n *kstate) bool { // LateDeliver
			if n.late[r] == 0 {
				return false
			}
			n.land(r, p)
			n.late[r] = 0
			return true
		})
		try(func(n *kstate) bool { // LateDrop
			if n.late[r] == 0 {
				return false
			}
			n.late[r] = 0
			return true
		})
		try(func(n *kstate) bool { // ShowEffect
			if !n.lag[r] {
				return false
			}
			n.lag[r] = false
			return true
		})
		try(func(n *kstate) bool { // KeyExpires
			if !p.dedupe[r] || n.keyGone[r] || n.st[r] != sUnc || !n.quiescent(r) {
				return false
			}
			n.keyGone[r] = true
			return true
		})
		try(func(n *kstate) bool { // LeaseRunsOut
			if n.st[r] != sDisp || n.over[r] {
				return false
			}
			n.over[r] = true
			return true
		})
		try(func(n *kstate) bool { // LeaseExpire
			if !n.over[r] || n.sent[r] != n.gen[r] || !n.cas(r, sDisp, sUnc) {
				return false
			}
			n.owner[r], n.over[r] = noneIdx, false
			return true
		})
		try(func(n *kstate) bool { // ClaimUnused
			if !n.over[r] || n.sent[r] >= n.gen[r] && !p.mutUnusedIgnoresSent {
				return false
			}
			to := sUnc
			if n.gen[r] == 1 {
				to = sFailed
			}
			if !n.cas(r, sDisp, to) {
				return false
			}
			if to == sFailed {
				n.releaseFence(r)
			}
			n.owner[r], n.over[r] = noneIdx, false
			return true
		})
		try(func(n *kstate) bool { // ProbeCommitted
			if !n.shown(r) || !n.cas(r, sUnc, sRecon) {
				return false
			}
			n.disp[r] = dPresent
			n.releaseFence(r)
			return true
		})
		try(func(n *kstate) bool { // ProbeAbsentDispose
			if n.shown(r) || !n.quietFor(r, p) || !n.cas(r, sUnc, sRecon) {
				return false
			}
			n.disp[r] = dAbsent
			n.releaseFence(r)
			return true
		})
		try(func(n *kstate) bool { // HumanReconcile
			if !n.quiet(r) || !n.cas(r, sUnc, sRecon) {
				return false
			}
			if n.shown(r) {
				n.disp[r] = dPresent
			} else {
				n.disp[r] = dAbsent
			}
			n.releaseFence(r)
			return true
		})
		for w := 0; w < mWorkers && (p.workers == 0 || w < p.workers); w++ {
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
					n.over[r] = false
					n.outcome[r] = oNone
					n.fence = int8(r)
					n.gatedGen[r] = n.gen[r]
					return true
				})
			}
			try(func(n *kstate) bool { // Send
				if n.st[r] != sDisp || n.owner[r] != int8(w) || n.held[w][r] != n.gen[r] || n.sent[r] >= n.gen[r] || n.inflight[r] != 0 || n.over[r] && !p.mutSendAfterExpiry {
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
					n.owner[r], n.over[r] = noneIdx, false
					n.releaseFence(r)
					return true
				})
			}
			try(func(n *kstate) bool { // ReportFailure
				if !p.atomic[r] && !p.mutErrorMeansNothing || n.gen[r] > 1 && p.dedupe[r] && !p.mutErrorOfTheRetry {
					return false
				}
				if !fenced(n) || n.outcome[r] != oRejected || !n.cas(r, sDisp, sFailed) {
					return false
				}
				n.owner[r], n.over[r] = noneIdx, false
				n.releaseFence(r)
				return true
			})
			try(func(n *kstate) bool { // ReportUncertain
				if !fenced(n) || !n.cas(r, sDisp, sUnc) {
					return false
				}
				n.owner[r], n.over[r] = noneIdx, false
				return true
			})
			try(func(n *kstate) bool { // LateSuccess
				if n.held[w][r] != n.gen[r] || n.sent[r] != n.gen[r] || n.inflight[r] != 0 ||
					n.outcome[r] != oApplied && !p.mutLateSuccessIsAnyAnswer || !n.cas(r, sUnc, sRecon) {
					return false
				}
				n.disp[r] = dPresent
				n.releaseFence(r)
				return true
			})
			try(func(n *kstate) bool { // RetryUncertain
				gatesOK := n.passedGates(r) || (p.mutRetrySkipsPolicy && n.admitted[r])
				if !n.mayRepeat(r, p) || n.inflight[r] != 0 || n.retries[r] >= p.maxRetries || !gatesOK ||
					!n.fenceFree(r) || n.gen[r] >= p.maxGen || !n.cas(r, sUnc, sDisp) {
					return false
				}
				n.gen[r]++
				n.owner[r] = int8(w)
				n.held[w][r] = n.gen[r]
				n.over[r] = false
				n.outcome[r] = oNone
				n.retries[r]++
				n.fence = int8(r)
				if n.passedGates(r) {
					n.gatedGen[r] = n.gen[r]
				}
				return true
			})
		}
	}
	for i := 0; i < p.steps; i++ { // saga steps and compensation
		i := i
		for r := 0; r < mRuns; r++ {
			r := r
			try(func(n *kstate) bool { // BindStep
				if n.stepRun[i] != noneIdx || !n.succeeded(r, p) {
					return false
				}
				for _, other := range n.stepRun {
					if other == int8(r) && !p.mutRunBacksTwoSteps {
						return false
					}
				}
				n.stepRun[i] = int8(r)
				return true
			})
		}
		try(func(n *kstate) bool { // BeginComp
			if n.stepRun[i] == noneIdx || !n.compStep(i, cNone, cCompensating) {
				return false
			}
			n.compSent[i] = false
			return true
		})
		try(func(n *kstate) bool { // CompSend
			if n.comp[i] != cCompensating || n.compSent[i] || n.compInflight[i] {
				return false
			}
			n.compSent[i], n.compInflight[i] = true, true
			return true
		})
		try(func(n *kstate) bool { // CompDeliver
			if !n.compInflight[i] {
				return false
			}
			n.compApplied[i]++
			n.compInflight[i] = false
			return true
		})
		try(func(n *kstate) bool { // CompLose
			if !n.compInflight[i] {
				return false
			}
			n.compInflight[i], n.compLate[i] = false, true
			return true
		})
		try(func(n *kstate) bool { // CompLateDeliver
			if !n.compLate[i] {
				return false
			}
			n.compApplied[i]++
			n.compLate[i] = false
			return true
		})
		try(func(n *kstate) bool { // CompLateDrop
			if !n.compLate[i] {
				return false
			}
			n.compLate[i] = false
			return true
		})
		try(func(n *kstate) bool { // CompAck
			return n.compSent[i] && !n.compInflight[i] && n.compApplied[i] > 0 && n.compStep(i, cCompensating, cCompensated)
		})
		try(func(n *kstate) bool { // CompTimeout
			return n.compSent[i] && !n.compInflight[i] && n.compStep(i, cCompensating, cUncertain)
		})
		try(func(n *kstate) bool { // CompReconcile
			if n.compInflight[i] {
				return false
			}
			if n.compApplied[i] > 0 {
				return n.compStep(i, cUncertain, cCompensated)
			}
			if n.compLate[i] && !p.mutUndoIgnoresLate || !n.compStep(i, cUncertain, cCompensating) {
				return false
			}
			n.compSent[i] = false
			return true
		})
	}
	for i := 0; i < p.intents; i++ {
		i := i
		if s.runOf[i] == noneIdx { // Ask
			if p.derived[i] && s.current != noneIdx {
				try(func(n *kstate) bool { n.runOf[i] = n.current; return true })
			} else {
				for r := 0; r < mRuns; r++ {
					r := r
					try(func(n *kstate) bool {
						if slices.Contains(n.runOf[:], int8(r)) {
							return false
						}
						n.runOf[i], n.opened[i] = int8(r), true
						if p.derived[i] {
							n.current = int8(r)
						}
						return true
					})
				}
			}
		}
		try(func(n *kstate) bool { // Answer
			if n.runOf[i] == noneIdx || n.told[i] != tNothing || !IsTerminal(mStates[n.st[n.runOf[i]]]) {
				return false
			}
			n.told[i] = tDuplicate
			if n.opened[i] || p.mutSilentReplay {
				n.told[i] = tAnswer
			}
			return true
		})
	}
	try(func(n *kstate) bool { // ScopeEnds
		if n.current == noneIdx || !IsTerminal(mStates[n.st[n.current]]) && !p.mutOpenScopeEnds {
			return false
		}
		n.current = noneIdx
		return true
	})
	return out
}

func checkInvariants(s kstate, p kparams) error {
	if s.admittedCount() > p.rateLimit {
		return fmt.Errorf("RateLimitAdmission violated")
	}
	for i, by := range s.stepRun {
		if s.compApplied[i] > 1 {
			return fmt.Errorf("NoUnreconciledCompensationReplay violated for step %d", i)
		}
		if s.comp[i] == cCompensated && (s.compApplied[i] != 1 || s.compLate[i] || s.compInflight[i]) {
			return fmt.Errorf("CompensatedIsUndone violated for step %d", i)
		}
		if s.comp[i] != cNone && by == noneIdx {
			return fmt.Errorf("NoCompensationWithoutEffect: step %d has no run", i)
		}
		for j := range i {
			if by != noneIdx && by == s.stepRun[j] && !p.mutRunBacksTwoSteps {
				return fmt.Errorf("StepRunInjective violated for steps %d and %d", j, i)
			}
		}
	}
	for i := 0; i < p.intents; i++ {
		r := s.runOf[i]
		if r == noneIdx {
			continue
		}
		if p.derived[i] && !IsTerminal(mStates[s.st[r]]) && s.current != r {
			return fmt.Errorf("OpenRunKeepsItsKey violated for intent %d", i)
		}
		for j := 0; j < p.intents; j++ {
			if i == j || s.runOf[j] != r {
				continue
			}
			if s.told[i] == tAnswer && s.told[j] == tAnswer {
				return fmt.Errorf("NoSilentReplay violated for intents %d and %d", i, j)
			}
			if !p.derived[i] {
				return fmt.Errorf("ExplicitKeyIsOwn violated for intents %d and %d", i, j)
			}
		}
	}
	for r := 0; r < mRuns; r++ {
		if s.applied[r] > 1 {
			return fmt.Errorf("NoDoubleExecution violated for run %d", r)
		}
		if s.sent[r] > s.gatedGen[r] {
			return fmt.Errorf("NoPolicyBypass violated for run %d (sent gen %d, gated gen %d)", r, s.sent[r], s.gatedGen[r])
		}
		var undone uint8
		for i, by := range s.stepRun {
			if by == int8(r) && s.comp[i] != cNone {
				undone++
			}
		}
		if undone > 0 && s.applied[r] == 0 {
			return fmt.Errorf("NoCompensationWithoutEffect violated for run %d", r)
		}
		if undone > s.applied[r] {
			return fmt.Errorf("CompensationsLeqEffects violated for run %d", r)
		}
		switch s.disp[r] {
		case dAbsent:
			if s.applied[r] != 0 || s.late[r] != 0 || s.inflight[r] != 0 {
				return fmt.Errorf("SoundDisposition: run %d CONFIRMED_ABSENT but applied=%d late=%d inflight=%d", r, s.applied[r], s.late[r], s.inflight[r])
			}
		case dPresent:
			if s.applied[r] == 0 {
				return fmt.Errorf("SoundDisposition: run %d CONFIRMED_PRESENT but nothing applied", r)
			}
		}
		if s.st[r] == sFailed && (s.applied[r] != 0 || !s.quiescent(r)) {
			return fmt.Errorf("FailedIsHarmless violated for run %d", r)
		}
		if (s.disp[r] != dNone) != (s.st[r] == sRecon) {
			return fmt.Errorf("SoundDisposition: run %d disposition/state mismatch", r)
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
		if a.sent[r] != b.sent[r] && a.over[r] {
			return fmt.Errorf("SendsUnderALease violated for run %d", r)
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
	n, reached, err := exploreKernelModelErr(p)
	if err != nil {
		t.Fatal(err)
	}
	return n, reached
}

// exploreKernelModelErr runs the BFS and returns the first violation found.
func exploreKernelModelErr(p kparams) (int, map[string]bool, error) {
	var inits []kstate
	for mask := 0; mask < 1<<(2*mRuns); mask++ {
		var s kstate
		s.fence, s.current = noneIdx, noneIdx
		for i := range s.runOf {
			s.runOf[i] = noneIdx
		}
		for i := range s.stepRun {
			s.stepRun[i] = noneIdx
		}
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
			return 0, nil, fmt.Errorf("initial state violates invariant: %v", err)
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
		succ := successors(cur, p)
		if len(succ) == 0 {
			// TLA Next also has the Terminated stutter step; any other state
			// without a successor is a deadlock (CHECK_DEADLOCK TRUE).
			for r := 0; r < mRuns; r++ {
				if !cur.settled(r, p) {
					return len(seen), reachedStates, fmt.Errorf("deadlock: run %d stuck in %s\nstate %+v", r, mStates[cur.st[r]], cur)
				}
			}
			for i := 0; i < p.intents; i++ {
				if cur.runOf[i] == noneIdx {
					return len(seen), reachedStates, fmt.Errorf("deadlock: intent %d gets no run\nstate %+v", i, cur)
				}
			}
			for i := 0; i < mSteps; i++ {
				if !cur.stepSettled(i) {
					return len(seen), reachedStates, fmt.Errorf("deadlock: compensation of step %d is stuck\nstate %+v", i, cur)
				}
			}
		}
		for _, nxt := range succ {
			if err := checkStep(cur, nxt); err != nil {
				return len(seen), reachedStates, fmt.Errorf("action property violated: %v\nfrom %+v\nto   %+v", err, cur, nxt)
			}
			if _, ok := seen[nxt]; ok {
				continue
			}
			if err := checkInvariants(nxt, p); err != nil {
				return len(seen), reachedStates, fmt.Errorf("invariant violated: %v\nstate %+v", err, nxt)
			}
			seen[nxt] = struct{}{}
			queue = append(queue, nxt)
		}
	}
	return len(seen), reachedStates, nil
}

// cfgParams are the SeigoKernel.cfg bounds: r1's target neither dedupes nor is atomic,
// r2's is both.
func cfgParams() kparams {
	return kparams{maxRetries: 1, rateLimit: 2, maxGen: 3, steps: mSteps, dedupe: [mRuns]bool{false, true}, atomic: [mRuns]bool{false, true}}
}

// TestKernelModelExhaustive model-checks the RFC-001 kernel (SeigoKernel.cfg bounds)
// using the production transition table as the CAS guard, including the
// deadlock check (every successor-free state must be settled). One step of a saga
// is bound to a run, and both of the cfg with SEIGO_MODEL_FULL=1, which takes a
// minute.
func TestKernelModelExhaustive(t *testing.T) {
	bound := cfgParams()
	if os.Getenv("SEIGO_MODEL_FULL") != "1" {
		bound.steps = 1
	}
	saturated := bound
	saturated.rateLimit = 1
	// The errors of the target that does not dedupe are atomic, and those of the other
	// are not, as in SeigoKernelCallback.cfg.
	atomic := bound
	atomic.steps, atomic.atomic = 0, [mRuns]bool{true, false}
	// SeigoKernelIntent.cfg and SeigoKernelIntentMixed.cfg, and two callers with keys of
	// their own.
	derived := bound
	derived.steps, derived.workers, derived.atomic = 0, 1, [mRuns]bool{true, true}
	derived.intents, derived.derived = mIntents, [mIntents]bool{true, true}
	mixed := derived
	mixed.atomic, mixed.derived = [mRuns]bool{true, false}, [mIntents]bool{true, false}
	explicit := derived
	explicit.derived = [mIntents]bool{}
	cases := []struct {
		name     string
		p        kparams
		allReach bool // every kernel state must be reachable (non-vacuity)
	}{
		{"cfg", bound, true},
		{"saturated-rate-limiter", saturated, false}, // no fence contention
		{"atomic-errors-of-the-other", atomic, true},
		{"intents-without-keys", derived, false},
		{"one-intent-with-a-key", mixed, true},
		{"intents-with-keys", explicit, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			n, reached := exploreKernelModel(t, tc.p)
			t.Logf("explored %d distinct reachable states: 0 invariant violations, 0 deadlocks", n)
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

// TestKernelModelMutationsAreCaught proves the checker is not vacuous: each
// mutation re-introduces one defect the Round 5 TLC review found in the
// committed spec, and the checker must report the matching invariant.
func TestKernelModelMutationsAreCaught(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*kparams)
		want string
	}{
		{"absent-retry-ignores-late-delivery", func(p *kparams) { p.mutAbsentRetryIgnoresLate = true }, "NoDoubleExecution"},
		{"absent-retry-ignores-lag", func(p *kparams) { p.mutAbsentRetryIgnoresLag = true }, "NoDoubleExecution"},
		{"retry-after-the-target-forgot-the-key", func(p *kparams) { p.mutRetryIgnoresRetention = true }, "NoDoubleExecution"},
		{"undo-sent-again-while-the-first-may-land", func(p *kparams) { p.mutUndoIgnoresLate = true }, "NoUnreconciledCompensationReplay"},
		{"reconciled-counts-as-success", func(p *kparams) { p.mutReconciledIsSuccess = true }, "NoCompensationWithoutEffect"},
		{"absent-retry-skips-policy", func(p *kparams) { p.mutRetrySkipsPolicy = true }, "NoPolicyBypass"},
		{"heartbeat-ends-quiescence", func(p *kparams) { p.mutHeartbeatEndsQuiescence = true }, "SoundDisposition"},
		{"sent-after-the-lease", func(p *kparams) { p.mutSendAfterExpiry = true }, "SendsUnderALease"},
		{"used-claim-counts-as-unused", func(p *kparams) { p.mutUnusedIgnoresSent = true }, "FailedIsHarmless"},
		{"any-late-answer-is-a-success", func(p *kparams) { p.mutLateSuccessIsAnyAnswer = true }, "SoundDisposition"},
		{"an-error-means-nothing-happened", func(p *kparams) { p.steps, p.mutErrorMeansNothing = 0, true }, "FailedIsHarmless"},
		{"an-error-of-the-retry-speaks-for-the-first", func(p *kparams) { p.steps, p.mutErrorOfTheRetry = 0, true }, "FailedIsHarmless"},
		{"a-duplicate-gets-the-answer", func(p *kparams) {
			p.steps, p.intents, p.derived, p.mutSilentReplay = 0, mIntents, [mIntents]bool{true, true}, true
		}, "NoSilentReplay"},
		{"the-key-of-an-open-run-ends", func(p *kparams) {
			p.steps, p.intents, p.derived, p.mutOpenScopeEnds = 0, mIntents, [mIntents]bool{true, true}, true
		}, "OpenRunKeepsItsKey"},
		{"run-backs-two-steps", func(p *kparams) { p.mutRunBacksTwoSteps = true }, "CompensationsLeqEffects"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p := cfgParams()
			tc.mut(&p)
			_, _, err := exploreKernelModelErr(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutation not caught: want %s violation, got %v", tc.want, err)
			}
		})
	}
	// With a deduping target, a late duplicate of the original request is
	// harmless, so even the ignore-late mutation cannot double-apply there.
	p := cfgParams()
	p.steps = 0
	p.dedupe = [mRuns]bool{true, true}
	p.mutAbsentRetryIgnoresLate = true
	if _, _, err := exploreKernelModelErr(p); err != nil {
		t.Fatalf("deduping targets must tolerate late delivery: %v", err)
	}
}

// TestKernelModelDetectsUnsafeTable: widening the production table with a
// blind-replay edge must be caught as a NoDoubleExecution violation.
func TestKernelModelDetectsUnsafeTable(t *testing.T) {
	p := cfgParams()
	var s kstate
	s.fence, s.current = noneIdx, noneIdx
	s.stepRun, s.runOf = [mSteps]int8{noneIdx, noneIdx}, [mIntents]int8{noneIdx, noneIdx}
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
	s.gen[0], s.gatedGen[0], s.owner[0], s.held[0][0], s.fence = 1, 1, 0, 1, 0
	s.sent[0], s.applied[0], s.outcome[0] = 1, 1, oApplied
	if !s.cas(0, sDisp, sUnc) {
		t.Fatal("expire failed")
	}
	s.owner[0] = noneIdx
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
	for _, n := range successors(s, p) {
		if n.st[0] == sDisp {
			t.Fatalf("RetryUncertain enabled although the effect was applied: %+v", n)
		}
	}
}
