package effectkernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// The Authority: who holds a run. At most one process does, for a time that it has
// to renew, and only it may send the call and say what became of it.

// leaseSlack is what a claim lasts beyond the timeout of its call.
const leaseSlack = 30 * time.Second

// settleTime bounds the writes after a call. They do not end with the caller.
const settleTime = 5 * time.Second

// claimTime bounds a claim, which goes on when its caller leaves.
const claimTime = 10 * time.Second

// attemptTime is what an attempt has from its claim to its outcome.
func (t Terms) attemptTime() time.Duration { return t.Timeout + t.Checks + leaseSlack }

// leaseTime is what a claim lasts without a renewal or a heartbeat.
func (t Terms) leaseTime() time.Duration {
	if t.Heartbeat > 0 {
		return min(t.Heartbeat, t.attemptTime())
	}
	return t.Timeout + leaseSlack
}

func (k *Kernel) lease(t Terms, why []proof.Event) permit.Lease {
	now := k.wall()
	return permit.Lease{Owner: k.Owner, ExpiresAt: now.Add(t.leaseTime()).Format(time.RFC3339Nano), Now: k.stamp(),
		Attempt: store.Attempt{DeadlineAt: now.Add(t.attemptTime()).Format(time.RFC3339Nano), Heartbeat: t.Heartbeat},
		Signer:  k.Identity, Events: why}
}

// claimed runs claim, which goes on when the caller leaves in the middle of it. A
// transaction that is cut off at its commit leaves open whether the claim is stored,
// and then a run to which nothing was sent would have an unknown outcome.
func claimed(ctx context.Context, claim func(context.Context) (*permit.DispatchClaim, error)) (*permit.DispatchClaim, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimTime)
	defer cancel()
	return claim(ctx)
}

// callerLeft answers when the caller was gone before the claim. Nothing was sent,
// and the same key can try again at once.
func (k *Kernel) callerLeft(ctx context.Context, run store.RunRecord, t Terms) Outcome {
	out := fault(run, "claim the run", context.Cause(ctx))
	out.Terms = t
	return k.postpone(ctx, out, "the caller left before the call was sent")
}

// claimAndSend reserves the budget of a run to which nothing was sent yet, claims
// it with the evidence why it may be sent, and sends it.
func (k *Kernel) claimAndSend(ctx context.Context, run store.RunRecord, call Call, t Terms, req *guard.Request, limits []store.CircuitLimit, why []proof.Event) Outcome {
	if req == nil {
		restored := k.guardRequest(ctx, run, t)
		req = &restored
	}
	if run.PastTotalDeadline(k.now()) {
		return k.Refuse(ctx, run, t.Actor, tooLate(run))
	}
	if k.BeforeBudget != nil {
		k.BeforeBudget(run)
	}
	budget, err := k.ReserveBudget(ctx, run, *req, t)
	if ctx.Err() != nil {
		if err == nil {
			k.settleBudget(run, budget, GivenUp)
		}
		return k.callerLeft(ctx, run, t)
	}
	if err != nil {
		out := Outcome{Kind: GuardRefused, Run: run, Terms: t, Err: err}
		if run.State != store.StatePending {
			return out
		}
		if errors.Is(err, guard.ErrResourceConflict) {
			return k.postpone(ctx, out, err.Error())
		}
		return k.end(ctx, out, t.Actor, err.Error())
	}
	// Before the claim, because nothing may be sent whose place in the quarantine graph
	// is not on record: a later quarantine of its parent would miss it.
	req.Context = ctx
	if err := k.Guards.RecordProvenance(run.ID, *req); err != nil {
		k.settleBudget(run, budget, GivenUp)
		if ctx.Err() != nil {
			return k.callerLeft(ctx, run, t)
		}
		out := fault(run, "record where the run came from", err)
		out.Terms = t
		return k.postpone(ctx, out, "the origin of the run could not be recorded")
	}
	// Before the claim, so that nobody here takes the run for abandoned.
	defer k.Active.add(run.ID)()
	from := run
	claim, err := claimed(ctx, func(ctx context.Context) (*permit.DispatchClaim, error) {
		return permit.Dispatch(ctx, k.Store, &run, run.State, k.lease(t, why), limits...)
	})
	if claim == nil {
		return k.notClaimed(ctx, from, t, budget, err)
	}
	k.settleBudget(run, budget, Claimed)
	return k.dispatch(ctx, run, claim, call, t, budget)
}

// notClaimed answers when permit.Dispatch gave no claim. Nothing was sent.
func (k *Kernel) notClaimed(ctx context.Context, run store.RunRecord, t Terms, b *Budget, why error) Outcome {
	switch {
	case why == nil: // somebody else was faster
		k.settleBudget(run, b, GivenUp)
		return k.look(ctx, run, t)
	case errors.Is(why, store.ErrCircuitFull): // the calls ahead may settle
		if err := k.SettleBudget(b, GivenUp); err != nil {
			why = fmt.Errorf("%w; %v", why, err)
		}
		out := k.pause(ctx, run, t, why)
		out.Full = out.Kind == CircuitOpen
		return out
	case errors.Is(why, store.ErrKeyClosed):
		k.settleBudget(run, b, GivenUp)
		return k.Refuse(ctx, run, t.Actor, sagaUndone())
	}
	// Nobody knows whether the claim is stored, so the lease stays charged. The
	// same dispatch is not charged again.
	k.settleBudget(run, b, NotApplied)
	return fault(run, "claim the run", why)
}

// look answers with what another process has done with the run.
func (k *Kernel) look(ctx context.Context, run store.RunRecord, t Terms) Outcome {
	now, err := k.Store.GetRunByID(ctx, run.ID)
	if err != nil {
		return fault(run, "read the run", err)
	}
	return Outcome{Kind: seenAs(now.State), Run: *now, Terms: t, Detail: now.ErrorSummary, Repeated: true}
}

// complete stores the outcome of a claimed run with its evidence. It is always
// bound to the claim: whoever has none had no right to send the call.
func (k *Kernel) complete(ctx context.Context, run store.RunRecord, evs ...proof.Event) error {
	if run.DispatchOwner == "" || run.DispatchGeneration <= 0 {
		return fmt.Errorf("%w: run %s has no dispatch lease (owner=%q generation=%d); refusing unfenced outcome write",
			store.ErrLeaseLost, run.ID, run.DispatchOwner, run.DispatchGeneration)
	}
	if err := k.Store.CompleteWithEvents(ctx, k.Identity, run.DispatchOwner, run.DispatchGeneration, run, evs...); err != nil {
		return err
	}
	k.settled(ctx, run)
	return nil
}

func (k *Kernel) settled(ctx context.Context, run store.RunRecord) {
	k.reached(ctx, run)
	if k.OnSettled != nil && run.State != store.StateUncertain {
		k.OnSettled(ctx, run)
	}
}

// Abandoned reports whether nobody holds the DISPATCHED run any more. On local
// SQLite an owner whose process is provably dead (SIGKILL) has given it up at
// once. Otherwise the lease decides: the owner can be on another host, or be
// another part of this process.
func Abandoned(be store.Backend, run store.RunRecord, now time.Time) bool {
	// The process that gave a worker its claim is not the one that holds it.
	otherPID := run.DispatchPID > 0 && run.DispatchPID != os.Getpid() && !ofWorker(run)
	if _, local := be.(*store.Store); local && otherPID && !processAlive(run.DispatchPID) {
		return true
	}
	if run.LeaseExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339Nano, run.LeaseExpiresAt)
		return err != nil || !now.Before(exp)
	}
	// A row of an older version has only the PID.
	return !otherPID || !processAlive(run.DispatchPID)
}

func (k *Kernel) abandoned(run store.RunRecord) bool {
	return run.State == store.StateDispatched && Abandoned(k.Store, run, k.wall())
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Recover marks a DISPATCHED run UNCERTAIN whose process is gone, or whose worker sent
// no heartbeat in time: the call may have been sent, and nobody will say what became
// of it. This says nothing about the request, which can still arrive: the quiescence
// window begins now.
func (k *Kernel) Recover(ctx context.Context, run *store.RunRecord) error {
	beats := run.HeartbeatTimeoutMS > 0
	if !k.abandoned(*run) || k.Active.Has(run.ID) && !beats {
		return nil
	}
	if beats { // the last heartbeat may be newer than this copy of the run
		fresh, err := k.Store.GetRunByID(ctx, run.ID)
		if err != nil {
			return err
		}
		if *run = *fresh; !k.abandoned(*run) {
			return nil
		}
	}
	pid, now := run.DispatchPID, k.stamp()
	why := fmt.Sprintf("The dispatching process (pid=%d) is gone or lost its claim before it recorded an outcome; the external effect is unknown", pid)
	details := map[string]any{"stale_dispatch_pid": pid, "recovery_reason": "process_crashed_while_dispatched"}
	if ofWorker(*run) {
		why = fmt.Sprintf("The worker of generation %d did not settle its claim in time; the external effect is unknown", run.DispatchGeneration)
		details = map[string]any{"recovery_reason": "worker_claim_expired"}
	}
	if beats {
		silence := time.Duration(run.HeartbeatTimeoutMS) * time.Millisecond
		why = fmt.Sprintf("No heartbeat came within %s, so the claim of generation %d ended; the external effect is unknown", silence, run.DispatchGeneration)
		details["recovery_reason"], details["heartbeat_timeout"], details["last_heartbeat_at"] = "heartbeat_timeout", silence.String(), run.LastHeartbeatAt
	}
	ev := k.event(*run, proof.EventUncertain, "seigo", Note{Summary: why + "; blind replay is blocked until reconciled", Details: details})
	next := *run
	next.State, next.DispatchPID, next.ErrorSummary, next.UpdatedAt = store.StateUncertain, 0, why, now
	var ok bool
	var err error
	if run.DispatchOwner != "" && run.DispatchGeneration > 0 {
		// Under the claim that was looked at, so that a newer one is left alone.
		err = k.Store.CompleteWithEvents(ctx, k.Identity, run.DispatchOwner, run.DispatchGeneration, next, ev)
		if ok = err == nil; errors.Is(err, store.ErrLeaseLost) {
			err = nil
		}
	} else { // a row of an older version
		ok, err = k.Store.TransitionWithEvent(ctx, k.Identity, run.ID, store.StateDispatched, store.StateUncertain, why, now, ev)
	}
	if err != nil {
		return fmt.Errorf("recover stale dispatched run: %w", err)
	}
	if ok {
		*run = next
		k.Metrics.LeaseExpired()
		k.reached(ctx, *run)
		return nil
	}
	fresh, err := k.Store.GetRunByID(ctx, run.ID)
	if err != nil {
		return err
	}
	*run = *fresh
	return nil
}

// Expire fails a run that waited for an approval until its total deadline. Nothing was
// sent for it.
func (k *Kernel) Expire(ctx context.Context, run *store.RunRecord) error {
	if run.State != store.StateAwaitingApproval || !run.PastTotalDeadline(k.now()) {
		return nil
	}
	out := k.Refuse(ctx, *run, "seigo", tooLate(*run))
	if out.Kind == Faulted {
		return fmt.Errorf("%s: %w", out.Doing, out.Err)
	}
	if *run = out.Run; run.State != store.StateAwaitingApproval {
		return nil
	}
	fresh, err := k.Store.GetRunByID(ctx, run.ID) // somebody else was faster
	if err != nil {
		return err
	}
	*run = *fresh
	return nil
}

// tooLate refuses to send a run after its total deadline.
func tooLate(run store.RunRecord) *admission.Refusal {
	return &admission.Refusal{Code: feedback.CodeDeadlinePassed, Detail: "the total deadline of the run was " + run.TotalDeadlineAt}
}
