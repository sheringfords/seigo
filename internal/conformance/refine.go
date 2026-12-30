package conformance

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/store"
)

// Refinement of spec/SeigoKernel.tla by the running kernel.
//
// What a test sees of a run is its row after each commit and the effects at the
// target (store.WatchRuns). This is the refinement mapping, from the row to the
// variables of the spec:
//
//	state        runs.state
//	owner        runs.dispatch_owner while the run is DISPATCHED, else None
//	gen          runs.dispatch_generation
//	retries      runs.retry_count
//	disposition  runs.reconciliation_disposition (succeeded: CONFIRMED_PRESENT;
//	             failed, rolled_back: CONFIRMED_ABSENT)
//	sent         runs.dispatch_spent
//	applied      the number of effects that the target counted
//
// The other variables are not in the row, because they belong to the network, to
// a person or to a process. Explain finds steps of Next that move them: for each
// change that was seen it names the action of the spec that makes it, and before
// that the unseen actions that it needs. A change for which there is none is a
// step that the spec does not allow.
//
// RefinementModule writes the steps as a TLA+ module. TLC then checks that each of
// them is enabled and is a step of Next, that the mapped variables have the values
// that were seen, and that the safety invariants hold on the way. So Explain can
// be wrong only in one direction: it can fail to explain, but not explain falsely.

// SpecStep is one action of SeigoKernel.tla. Seen is the row after it, nil for an
// action that leaves no trace.
type SpecStep struct {
	Act, Worker, Run string
	Seen             *store.RunChange
}

const (
	theRun = "r"
	// other is a run of somebody else that holds the resource.
	other  = "other"
	nobody = "none"
)

// mapped returns the variables of the spec that a row says something about.
func mapped(c store.RunChange) store.RunChange {
	if c.State != store.StateDispatched {
		c.Owner = nobody
	}
	switch c.Disposition {
	case "":
		c.Disposition = "NONE"
	case store.DispositionSucceeded:
		c.Disposition = "CONFIRMED_PRESENT"
	case store.DispositionFailed, store.DispositionRolledBack:
		c.Disposition = "CONFIRMED_ABSENT"
	}
	return c
}

// explainer follows one run. seen is the last row; the rest are the variables of
// the spec that no row shows.
type explainer struct {
	dedupes  bool // the target knows keys: DedupeRuns has the run
	steps    []SpecStep
	seen     store.RunChange
	admitted bool
	sent     bool // the current generation was sent
	inFlight bool
	late     bool
	applied  bool
	hidden   bool // the target does not show the effect yet
	landed   bool // the request of the current claim reached the target in time
	blocked  bool // the other run holds the resource
}

func (e *explainer) do(act string) { e.steps = append(e.steps, SpecStep{Act: act, Run: theRun}) }

func (e *explainer) others(acts ...string) {
	for _, act := range acts {
		e.steps = append(e.steps, SpecStep{Act: act, Worker: "w", Run: other})
	}
}

// send puts the request of the current claim on its way.
func (e *explainer) send() {
	if !e.sent {
		e.steps = append(e.steps, SpecStep{Act: "Send", Worker: e.seen.Owner, Run: theRun})
		e.sent, e.inFlight = true, true
	}
}

// Explain finds the steps of the spec behind the changes of one run. dedupes says
// whether the target applies a key only once.
func Explain(changes []store.RunChange, dedupes bool) ([]SpecStep, error) {
	e := explainer{dedupes: dedupes}
	for i, c := range changes {
		if err := e.next(mapped(c), i == 0); err != nil {
			return e.steps, fmt.Errorf("change %d (%+v): %w", i, c, err)
		}
	}
	return e.steps, nil
}

func (e *explainer) next(now store.RunChange, first bool) error {
	was := e.seen
	if now.Effect {
		return e.effect()
	}
	if first {
		if now.State != store.StatePending || now.Generation != 0 || now.Retries != 0 || now.Disposition != "NONE" {
			return fmt.Errorf("a run does not begin like that")
		}
		e.seen = now
		return nil
	}
	if now == was {
		return nil // nothing that the spec knows about
	}
	if now.State == store.StateDispatched && !was.Used {
		again := now
		if again.Used = false; again == was {
			e.seen = now
			e.send()
			return nil
		}
	}
	act, worker := "", ""
	switch edge := [2]string{was.State, now.State}; edge {
	case [2]string{store.StatePending, store.StateDispatched}, [2]string{store.StateRetryableConflict, store.StateDispatched},
		[2]string{store.StateAwaitingApproval, store.StateDispatched}:
		e.admit()
		if was.State == store.StateAwaitingApproval {
			e.do("Approve")
		}
		act, worker = "Claim", now.Owner
		e.sent, e.landed = false, false
	case [2]string{store.StatePending, store.StateAwaitingApproval}, [2]string{store.StateRetryableConflict, store.StateAwaitingApproval}:
		e.admit()
		act = "RequestApproval"
	case [2]string{store.StatePending, store.StateRetryableConflict}:
		// Also a limit of the circuit breaker: for the spec it is a resource that
		// somebody else holds.
		e.others("Admit", "Claim")
		e.blocked = true
		e.admitNow()
		act = "FenceConflict"
	case [2]string{store.StatePending, store.StateFailed}:
		if !e.admitted {
			e.do("PolicyRevoke")
		}
		act = "PolicyDeny"
	case [2]string{store.StateRetryableConflict, store.StateFailed}:
		act = "ConflictAbandon"
	case [2]string{store.StateAwaitingApproval, store.StateFailed}:
		act = "RejectApproval"
		if was.Limited { // by whom it ended is not in the row; the spec allows both
			act = "ApprovalDeadlineExpire"
		}
	case [2]string{store.StateDispatched, store.StateReported}, [2]string{store.StateDispatched, store.StateVerified}:
		if !e.landed {
			return fmt.Errorf("a success is recorded and the target applied nothing")
		}
		act, worker = "ReportSuccess", was.Owner
	case [2]string{store.StateDispatched, store.StateFailed}:
		if e.landed {
			return fmt.Errorf("a failure is recorded and the target applied the run")
		}
		if !e.sent { // also a call that the last gate refused, whose holder gives the claim up
			if was.Generation > 1 {
				return fmt.Errorf("a failure is recorded and nobody knows about the generations before")
			}
			e.do("LeaseRunsOut")
			act = "ClaimUnused"
			break
		}
		if !e.inFlight {
			return fmt.Errorf("a failure is recorded and no answer came")
		}
		if e.dedupes && was.Generation > 1 {
			return fmt.Errorf("a failure is recorded and nobody asked about the attempt before")
		}
		e.do("Reject")
		e.inFlight = false
		act, worker = "ReportFailure", was.Owner
	case [2]string{store.StateDispatched, store.StateUncertain}:
		// By whom it ended is not in the row. A request that is in flight stays there.
		e.do("LeaseRunsOut")
		if act = "LeaseExpire"; !e.sent {
			if act = "ClaimUnused"; was.Generation <= 1 {
				return fmt.Errorf("the outcome is unknown and nothing was ever sent")
			}
		}
	case [2]string{store.StateUncertain, store.StateDispatched}:
		if !e.dedupes {
			if e.applied {
				return fmt.Errorf("the run is sent again and the target had applied it")
			}
			e.settle()
		}
		e.giveUp() // the spec has one request of a run in flight at a time
		act, worker = "RetryUncertain", now.Owner
		e.sent, e.landed = false, false
	case [2]string{store.StateUncertain, store.StateReconciled}:
		// A success that came after the claim had ended (LateSuccess) is explained as a
		// probe that finds the effect, because the row does not say who knew it.
		e.settle()
		act = "ProbeCommitted"
		if now.Disposition != "CONFIRMED_PRESENT" {
			act = "ProbeAbsentDispose"
		}
		if e.applied != (now.Disposition == "CONFIRMED_PRESENT") {
			return fmt.Errorf("the run is settled as %s, which it is not", now.Disposition)
		}
	default:
		return fmt.Errorf("no action of the spec leads there from %+v", was)
	}
	e.steps = append(e.steps, SpecStep{Act: act, Worker: worker, Run: theRun, Seen: &now})
	e.seen = now
	return nil
}

func (e *explainer) admitNow() {
	if !e.admitted {
		e.do("Admit")
		e.admitted = true
	}
}

// admit lets the run through, after the other one gave the resource back.
func (e *explainer) admit() {
	if e.blocked {
		e.others("Send", "Deliver", "ReportSuccess")
		e.blocked = false
	}
	e.admitNow()
}

func (e *explainer) effect() error {
	switch {
	case e.seen.State == store.StateDispatched && !e.sent:
		e.send()
		fallthrough
	case e.inFlight:
		e.do("Deliver")
		e.inFlight, e.landed = false, true
	case e.late:
		e.do("LateDeliver")
		e.late = false
	default:
		return fmt.Errorf("the target got a request that no claim sent")
	}
	e.hidden = e.hidden || !e.applied || !e.dedupes
	e.applied = true
	return nil
}

// giveUp stops waiting for the answer. The request can still land.
func (e *explainer) giveUp() {
	if e.inFlight {
		e.do("Timeout")
		e.inFlight, e.late = false, true
	}
}

// settle waits until nothing can land or appear any more.
func (e *explainer) settle() {
	e.giveUp()
	if e.late {
		e.do("LateDrop")
		e.late = false
	}
	if e.hidden {
		e.do("ShowEffect")
		e.hidden = false
	}
}

// ByRun splits a list of changes into one per run, in the order in which the runs
// began.
func ByRun(changes []store.RunChange) [][]store.RunChange {
	var out [][]store.RunChange
	at := map[string]int{}
	for _, c := range changes {
		i, ok := at[c.Run]
		if !ok {
			i = len(out)
			at[c.Run] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], c)
	}
	return out
}

// RefinementModule renders the explained runs as a TLA+ module with its cfg. TLC
// picks one run at the start and has to do its steps. It stops with a deadlock at a
// step that the spec does not allow.
func RefinementModule(name, source string, runs [][]SpecStep, dedupes bool) (tla, cfg string) {
	deduping := "{}"
	if dedupes {
		deduping = `{"r"}`
	}
	workers := map[string]bool{"w": true}
	maxGen := int64(1)
	asked := make([]string, len(runs))
	for i, steps := range runs {
		held := false
		for _, s := range steps {
			if s.Worker != "" {
				workers[s.Worker] = true
			}
			if s.Seen != nil {
				maxGen = max(maxGen, s.Seen.Generation)
			}
			held = held || s.Act == "RequestApproval"
		}
		asked[i] = strings.ToUpper(fmt.Sprint(held))
	}
	names := slices.Collect(maps.Keys(workers))
	slices.Sort(names)
	for i, n := range names {
		names[i] = tlaString(n)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "---- MODULE %s ----\n\\* Generated by internal/conformance from %s. Do not edit.\n", name, source)
	b.WriteString("EXTENDS SeigoKernel, Sequences\n\nVARIABLES run, i\n\n")
	fmt.Fprintf(&b, "TraceRuns == {%q, %q}\nTraceWorkers == {%s}\n\n", theRun, other, strings.Join(names, ", "))
	fmt.Fprintf(&b, "NeedsApproval == <<%s>>\n\nTraces == <<\n", strings.Join(asked, ", "))
	for j, steps := range runs {
		b.WriteString("  <<\n")
		for k, s := range steps {
			seen := cmp.Or(s.Seen, &store.RunChange{})
			fmt.Fprintf(&b, "    [a |-> %q, w |-> %s, r |-> %q, seen |-> %s, state |-> %q, owner |-> %s, gen |-> %d, retries |-> %d, disposition |-> %q]%s\n",
				s.Act, tlaString(s.Worker), s.Run, strings.ToUpper(fmt.Sprint(s.Seen != nil)), seen.State, tlaString(seen.Owner), seen.Generation, seen.Retries, seen.Disposition,
				comma(k, len(steps)))
		}
		fmt.Fprintf(&b, "  >>%s\n", comma(j, len(runs)))
	}
	b.WriteString(`>>

Act(t) ==
    CASE t.a = "Admit"              -> Admit(t.r)
      [] t.a = "PolicyRevoke"       -> PolicyRevoke(t.r)
      [] t.a = "PolicyDeny"         -> PolicyDeny(t.r)
      [] t.a = "FenceConflict"      -> FenceConflict(t.r)
      [] t.a = "ConflictAbandon"    -> ConflictAbandon(t.r)
      [] t.a = "RequestApproval"    -> RequestApproval(t.r)
      [] t.a = "Approve"            -> Approve(t.r)
      [] t.a = "RejectApproval"     -> RejectApproval(t.r)
      [] t.a = "ApprovalDeadlineExpire" -> ApprovalDeadlineExpire(t.r)
      [] t.a = "Claim"              -> Claim(t.w, t.r)
      [] t.a = "Send"               -> Send(t.w, t.r)
      [] t.a = "Deliver"            -> Deliver(t.r)
      [] t.a = "Reject"             -> Reject(t.r)
      [] t.a = "Timeout"            -> Timeout(t.r)
      [] t.a = "LateDeliver"        -> LateDeliver(t.r)
      [] t.a = "LateDrop"           -> LateDrop(t.r)
      [] t.a = "ShowEffect"         -> ShowEffect(t.r)
      [] t.a = "ReportSuccess"      -> ReportSuccess(t.w, t.r)
      [] t.a = "ReportFailure"      -> ReportFailure(t.w, t.r)
      [] t.a = "LeaseRunsOut"       -> LeaseRunsOut(t.r)
      [] t.a = "LeaseExpire"        -> LeaseExpire(t.r)
      [] t.a = "ClaimUnused"        -> ClaimUnused(t.r)
      [] t.a = "RetryUncertain"     -> RetryUncertain(t.w, t.r)
      [] t.a = "ProbeCommitted"     -> ProbeCommitted(t.r)
      [] t.a = "ProbeAbsentDispose" -> ProbeAbsentDispose(t.r)

\* The refinement mapping: what the row of the run says after the step.
Matches(t) ==
    t.seen => /\ state'[t.r] = t.state
              /\ owner'[t.r] = t.owner
              /\ gen'[t.r] = t.gen
              /\ retries'[t.r] = t.retries
              /\ disposition'[t.r] = t.disposition

TraceInit ==
    /\ Init
    /\ run \in 1..Len(Traces)
    /\ i = 1
    /\ policyOK = [r \in Runs |-> TRUE]
    /\ needsApproval = [r \in Runs |-> r = "r" /\ NeedsApproval[run]]

TraceNext ==
    \/ /\ i <= Len(Traces[run])
       /\ Act(Traces[run][i])
       /\ Next
       /\ Matches(Traces[run][i])
       /\ i' = i + 1
       /\ UNCHANGED run
    \/ /\ i > Len(Traces[run])
       /\ UNCHANGED <<vars, run, i>>
====
`)
	return b.String(), fmt.Sprintf(`\* Generated. A step that the spec does not allow leaves TLC without a successor.
INIT TraceInit
NEXT TraceNext
CHECK_DEADLOCK TRUE
CONSTANTS
    Runs <- TraceRuns
    Workers <- TraceWorkers
    Steps = {}
    MaxRetries = %d
    RateLimit = 2
    MaxGen = %d
    DedupeRuns = %s
    \* Every target of a trace that ends as FAILED is declared atomic.
    AtomicRuns <- TraceRuns
    Intents = {}
    Derived = {}
    Callbacks = {}
    None = %q
INVARIANT SafetyInvariant
`, store.MaxAbsentRetries, maxGen, deduping, nobody)
}

func comma(i, n int) string {
	if i == n-1 {
		return ""
	}
	return ","
}
