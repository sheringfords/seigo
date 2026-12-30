package effectkernel

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tracectx"
)

// The Dispatcher: send a claimed run once, and record what became of it.

func (k *Kernel) dispatch(ctx context.Context, run store.RunRecord, claim *permit.DispatchClaim, call Call, t Terms, b *Budget) Outcome {
	run.DispatchPID = os.Getpid()
	if k.Detached {
		// A caller that leaves must not cut off a write that may have reached the
		// target already. The steps around the call are bounded as well.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), t.attemptTime())
		defer cancel()
	}
	if ref := k.lastGate(ctx, run, call, t); ref != nil {
		return k.notSent(ctx, run, t, b, ref)
	}
	// The claim is used up here, in memory and in the store, together with the
	// evidence. After this nobody can send the call under it again, also not this
	// process after a restart.
	said := t.Dispatched
	details := map[string]any{"timeout": t.Timeout.String(), "pid": run.DispatchPID}
	if t.Heartbeat > 0 {
		details["heartbeat_timeout"] = t.Heartbeat.String()
	}
	if id := tracectx.FromInputs(run.Inputs).TraceID(); id != "" {
		details["trace_id"] = id
	}
	for name, v := range said.Details {
		details[name] = v
	}
	said.Details = details
	if t.Worker {
		said = withDetails(said, claimDetails(run, b.fence))
	}
	if err := claim.Use(ctx, run, k.event(run, proof.EventDispatched, t.Actor, said)); err != nil {
		if permit.Unsent(err) {
			return k.notSent(ctx, run, t, b, &admission.Refusal{Code: feedback.CodeClaimRefused, Detail: k.hide("use the dispatch claim", err), Cause: err})
		}
		k.settleBudget(run, b, Unknown)
		return Outcome{Kind: Lost, Run: run, Terms: t, Err: err}
	}
	k.passed(ctx, run)
	if t.Worker {
		return k.handOver(run, t, b)
	}
	// From here on the claim protects the run in the store. Its holder has to
	// record the outcome, also if this began in a sweep and somebody else leads now.
	ctx = store.WithoutLeadership(ctx)

	callCtx, cut := context.WithCancel(ctx)
	defer cut()
	if k.Cut != nil {
		defer context.AfterFunc(k.Cut, cut)()
	}
	// Whoever loses the claim or the lock stops sending. The lock has to outlast the
	// attempt, so its time does not depend on heartbeats.
	defer guard.StartLeaseRenewer(callCtx, guard.Renewal{Store: k.Store, RunID: run.ID, Owner: run.DispatchOwner, Generation: run.DispatchGeneration,
		TTL: t.Timeout + leaseSlack, Every: t.leaseTime() / 3, Now: k.wall, Kernel: k.Guards, Fence: b.fence, Lost: cut})()
	return k.settle(ctx, run, t, b, call.Send(callCtx, run, b.fence))
}

// settle records the outcome, also when the caller has left.
func (k *Kernel) settle(ctx context.Context, run store.RunRecord, t Terms, b *Budget, rep Report) Outcome {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTime)
	defer cancel()
	run.State, run.ExitCode, run.TargetOutput, run.VerifyOutput, run.ErrorSummary = rep.State, rep.ExitCode, rep.Output, rep.VerifyOutput, rep.Reason
	run.DispatchPID, run.UpdatedAt = 0, k.stamp()
	var evs []proof.Event
	for _, e := range rep.Evidence {
		evs = append(evs, k.event(run, e.Type, e.Actor, e.Note))
	}
	fate := Applied
	switch rep.State {
	case store.StateFailed:
		actor := rep.Actor
		if actor == "" {
			actor = t.Actor
		}
		evs, fate = append(evs, k.event(run, proof.EventFailed, actor, Note{Summary: rep.Reason})), NotApplied
	case store.StateUncertain:
		ev := k.uncertainEvent(run, t, rep.Reason)
		if rep.RetryAfter > 0 {
			ev.Details[pausedUntil] = k.now().Add(rep.RetryAfter).UTC().Format(time.RFC3339Nano)
		}
		evs, fate = append(evs, ev), Unknown
	}
	out := Outcome{Kind: Sent, Run: run, Terms: t}
	if rep.State == store.StateUncertain && rep.RetryAfter > 0 && leadsFurther(run, t, k.now().Add(rep.RetryAfter)) {
		out.RetryAfter = rep.RetryAfter
	}
	err := k.complete(ctx, run, evs...)
	if errors.Is(err, store.ErrLeaseLost) {
		k.settleBudget(run, b, Unknown)
		return Outcome{Kind: Lost, Run: run, Terms: t, Err: err}
	}
	if err != nil && succeeded(rep.State) {
		fate = Unknown // the row does not say yet that it was applied
	}
	fenceErr := k.SettleBudget(b, fate)
	if fenceErr != nil {
		k.notSettled(run, fenceErr)
	}
	switch {
	case rep.State == store.StateUncertain:
		// Without the row the run stays DISPATCHED and becomes UNCERTAIN when its
		// lease ends, so the answer holds either way.
		out.Err = err
		k.alert("uncertain", run, rep.Reason)
	case err != nil:
		return fault(run, "record the outcome", err)
	case fenceErr != nil && fate == Applied:
		// The call succeeded, and the answer has to say so.
		out.Fence = fenceErr
		store.RecordAudit(ctx, k.Store, k.Identity, k.event(run, "fencing_warning", t.Actor,
			Note{Summary: "The lock could not be committed after the call succeeded: " + fenceErr.Error()}))
	}
	return out
}

// notSent settles a claimed run whose call was refused before it left.
func (k *Kernel) notSent(ctx context.Context, run store.RunRecord, t Terms, b *Budget, ref *admission.Refusal) Outcome {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTime)
	defer cancel()
	state, note := unsent(run.DispatchGeneration)
	run.State, run.ErrorSummary = state, ref.Code+" ("+note+"): "+ref.Detail
	run.DispatchPID, run.UpdatedAt = 0, k.stamp()
	ev, fate := k.event(run, proof.EventFailed, t.Actor, Note{Summary: run.ErrorSummary}), NotApplied
	if state == store.StateUncertain {
		ev, fate = k.uncertainEvent(run, t, run.ErrorSummary), Unknown
	}
	out := Outcome{Kind: Refused, Run: run, Terms: t, Refusal: ref, Err: k.complete(ctx, run, ev)}
	k.settleBudget(run, b, fate)
	if state == store.StateUncertain {
		k.alert("uncertain", run, run.ErrorSummary)
	}
	return out
}

// pausedUntil is the detail of an UNCERTAIN event that says when the target may be
// asked again.
const pausedUntil = "target_paused_until"

func (k *Kernel) uncertainEvent(run store.RunRecord, t Terms, why string) proof.Event {
	return k.event(run, proof.EventUncertain, t.Actor, Note{Summary: "External effect is uncertain; blind replay is blocked until reconciled: " + why,
		Details: map[string]any{"reason": why}})
}
