package effectkernel

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/logging"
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
	callCtx, cut := context.WithCancel(ctx)
	defer cut()
	if k.Cut != nil {
		defer context.AfterFunc(k.Cut, cut)()
	}
	// The claim is kept from here on, also while the last gate asks somebody. Whoever
	// loses the claim or the lock stops sending. The lock has to outlast the attempt,
	// so its time does not depend on heartbeats.
	defer guard.StartLeaseRenewer(store.WithoutLeadership(callCtx), guard.Renewal{Store: k.Store, RunID: run.ID, Owner: run.DispatchOwner, Generation: run.DispatchGeneration,
		Until: claim.Until(), TTL: t.Timeout + leaseSlack, Every: t.leaseTime() / 3, Now: k.wall, Kernel: k.Guards, Fence: b.fence, Lost: cut})()
	ref := k.lastGate(callCtx, run, call, t)
	if callCtx.Err() != nil && ctx.Err() == nil { // what the gate says then is only that
		ref = &admission.Refusal{Code: feedback.CodeClaimRefused, Detail: "the claim could not be kept until the call was sent"}
	}
	if ref != nil {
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
		k.settleBudget(ctx, run, b, Unknown)
		return Outcome{Kind: Lost, Run: run, Terms: t, Err: err}
	}
	k.passed(ctx, run)
	if t.Worker {
		return k.handOver(run, t, b)
	}
	// From here on the claim protects the run in the store. Its holder has to
	// record the outcome, also if this began in a sweep and somebody else leads now.
	ctx = store.WithoutLeadership(ctx)

	out := k.settle(ctx, run, t, b, call.Send(store.WithoutLeadership(callCtx), run, b.fence))
	if err := out.Err; out.applied && (out.Kind == Lost || out.Kind == Faulted) {
		// The caller gets the answer of the target, whatever became of the record.
		logging.Or(k.Log).Error("a call succeeded and its outcome could not be recorded", "run_id", run.ID, "generation", run.DispatchGeneration, "error", err)
		out.Kind, out.Unrecorded, out.Err = Sent, err, nil
	}
	return out
}

// NotAtomic ends the reason of a run whose target answered with an error and does not
// declare atomic_errors.
const NotAtomic = "; it may have done part of the call, because the target does not declare atomic_errors"

// afterCall is for everything that is written about a call once it is over. The caller
// may have left.
func afterCall(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), leaseSlack)
}

// settle records the outcome, also when the caller has left.
func (k *Kernel) settle(ctx context.Context, run store.RunRecord, t Terms, b *Budget, rep Report) Outcome {
	ctx, cancel := afterCall(ctx)
	defer cancel()
	if rep.State == store.StateFailed && run.DispatchGeneration > 1 && config.RulesFor(t.Effect).RetryWithoutProbe {
		// This attempt changed nothing. Nobody asked what became of the one before it.
		rep.State, rep.Reason = store.StateUncertain, rep.Reason+" (an earlier attempt may have taken effect)"
	}
	run.State, run.ExitCode, run.TargetOutput, run.TargetOutputContentType, run.TargetOutputTruncated, run.VerifyOutput, run.ErrorSummary = rep.State, rep.ExitCode, rep.Output, rep.OutputContentType, rep.OutputTruncated, rep.VerifyOutput, rep.Reason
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
		if done, ok := k.settleLate(ctx, run, rep); ok {
			out.Run, err = done, nil
		} else {
			k.settleBudget(ctx, run, b, Unknown)
			return Outcome{Kind: Lost, Run: run, Terms: t, Err: err, applied: succeeded(rep.State)}
		}
	}
	if err != nil && succeeded(rep.State) {
		fate = Unknown // the row does not say yet that it was applied
	}
	fenceErr := k.SettleBudget(ctx, b, fate)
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
		out = fault(run, "record the outcome", err)
		out.Terms, out.applied = t, succeeded(rep.State)
	case fenceErr != nil && fate == Applied:
		// The call succeeded, and the answer has to say so.
		out.Fence = fenceErr
		store.RecordAudit(ctx, k.Store, k.Identity, k.event(run, "fencing_warning", t.Actor,
			Note{Summary: "The lock could not be committed after the call succeeded: " + fenceErr.Error()}))
	}
	return out
}

// settleLate records a success that arrived after the claim had ended. The run is
// UNCERTAIN then, and what it waits for is somebody who knows the outcome of this very
// generation. ok is false when the run went on without it: it was sent again, or
// somebody else has settled it.
func (k *Kernel) settleLate(ctx context.Context, run store.RunRecord, rep Report) (_ store.RunRecord, ok bool) {
	if !succeeded(rep.State) {
		return run, false
	}
	const actor = "seigo"
	const reason = "the target reported success after the claim had ended"
	var done store.RunRecord
	err := k.persist(ctx, func(ctx context.Context) error {
		now, err := k.Store.GetRunByID(ctx, run.ID)
		if err != nil {
			return err
		}
		if now.State == store.StateReconciled && now.DispatchGeneration == run.DispatchGeneration && now.UpdatedAt == done.UpdatedAt && now.ReconciliationReason == reason {
			ok = true // by a try whose answer was lost
			return nil
		}
		if now.State != store.StateUncertain || now.DispatchGeneration != run.DispatchGeneration {
			return store.ErrLeaseLost
		}
		done = *now
		done.State, done.ReconciliationDisposition, done.ReconciliationReason, done.ReconciliationActor = store.StateReconciled, store.DispositionSucceeded, reason, actor
		done.ExitCode, done.TargetOutput, done.TargetOutputContentType, done.TargetOutputTruncated, done.VerifyOutput = rep.ExitCode, rep.Output, rep.OutputContentType, rep.OutputTruncated, rep.VerifyOutput
		done.UpdatedAt = k.stamp()
		done.ReconciledAt = done.UpdatedAt
		details := map[string]any{claimGeneration: run.DispatchGeneration, "outcome": rep.State}
		if rep.ExitCode != nil {
			details["exit_code"] = *rep.ExitCode
		}
		ok, err = k.Store.AutoReconcile(ctx, k.Identity, done,
			k.event(run, proof.EventTargetReported, actor, Note{Summary: "The target reported success after the claim of this generation had ended", Details: details}),
			k.event(run, proof.EventReconciled, actor, Note{Summary: "Reconciled as succeeded: " + reason,
				Details: map[string]any{"disposition": store.DispositionSucceeded, "reason": reason, "actor": actor, "source": "late_answer"}}))
		return err
	})
	if err != nil || !ok {
		return run, false
	}
	k.settled(ctx, done)
	return done, true
}

// notSent settles a claimed run whose call was refused before it left.
func (k *Kernel) notSent(ctx context.Context, run store.RunRecord, t Terms, b *Budget, ref *admission.Refusal) Outcome {
	ctx, cancel := afterCall(ctx)
	defer cancel()
	state, note := unsent(run.DispatchGeneration)
	run.State, run.ErrorSummary = state, ref.Code+" ("+note+"): "+ref.Detail
	run.DispatchPID, run.UpdatedAt = 0, k.stamp()
	ev, fate := k.event(run, proof.EventFailed, t.Actor, Note{Summary: run.ErrorSummary}), NotApplied
	if state == store.StateUncertain {
		ev, fate = k.uncertainEvent(run, t, run.ErrorSummary), Unknown
	}
	out := Outcome{Kind: Refused, Run: run, Terms: t, Refusal: ref, Err: k.complete(ctx, run, ev)}
	k.settleBudget(ctx, run, b, fate)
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
