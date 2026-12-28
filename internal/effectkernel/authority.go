package effectkernel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"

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

func (k *Kernel) lease(t Terms, why []proof.Event) permit.Lease {
	return permit.Lease{Owner: k.Owner, ExpiresAt: k.wall().Add(t.Timeout + leaseSlack).Format(time.RFC3339Nano), Now: k.stamp(),
		Signer: k.Identity, Events: why}
}

// claimAndSend reserves the budget of a run to which nothing was sent yet, claims
// it with the evidence why it may be sent, and sends it.
func (k *Kernel) claimAndSend(ctx context.Context, run store.RunRecord, call Call, t Terms, req *guard.Request, limits []store.CircuitLimit, why []proof.Event) Outcome {
	if req == nil {
		restored := k.guardRequest(ctx, run, t)
		req = &restored
	}
	if k.BeforeBudget != nil {
		k.BeforeBudget(run)
	}
	budget, err := k.ReserveBudget(ctx, run, *req, t)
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
	// Before the claim, so that nobody here takes the run for abandoned.
	defer k.Active.add(run.ID)()
	from := run
	claim, err := permit.Dispatch(ctx, k.Store, &run, run.State, k.lease(t, why), limits...)
	if claim == nil {
		return k.notClaimed(ctx, from, t, budget, err)
	}
	_ = k.SettleBudget(budget, Claimed)
	req.Context = ctx
	_ = k.Guards.RecordProvenance(run.ID, *req)
	return k.dispatch(ctx, run, claim, call, t, budget)
}

// notClaimed answers when permit.Dispatch gave no claim. Nothing was sent.
func (k *Kernel) notClaimed(ctx context.Context, run store.RunRecord, t Terms, b *Budget, why error) Outcome {
	switch {
	case why == nil: // somebody else was faster
		_ = k.SettleBudget(b, GivenUp)
		return k.look(ctx, run, t)
	case errors.Is(why, store.ErrCircuitFull): // the calls ahead may settle
		if err := k.SettleBudget(b, GivenUp); err != nil {
			why = fmt.Errorf("%w; %v", why, err)
		}
		out := k.pause(ctx, run, t, why)
		out.Full = out.Kind == CircuitOpen
		return out
	case errors.Is(why, store.ErrKeyClosed):
		_ = k.SettleBudget(b, GivenUp)
		return k.Refuse(ctx, run, t.Actor, sagaUndone())
	}
	// Nobody knows whether the claim is stored, so the lease stays charged. The
	// same dispatch is not charged again.
	_ = k.SettleBudget(b, NotApplied)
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
	if k.OnSettled != nil && run.State != store.StateUncertain {
		k.OnSettled(ctx, run)
	}
}

// Abandoned reports whether nobody holds the DISPATCHED run any more. On local
// SQLite an owner whose process is provably dead (SIGKILL) has given it up at
// once. Otherwise the lease decides: the owner can be on another host, or be
// another part of this process.
func Abandoned(be store.Backend, run store.RunRecord, now time.Time) bool {
	otherPID := run.DispatchPID > 0 && run.DispatchPID != os.Getpid()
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

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// Recover marks a DISPATCHED run UNCERTAIN whose process is gone: the call may have
// been sent, and nobody will say what became of it.
func (k *Kernel) Recover(ctx context.Context, run *store.RunRecord) error {
	if run.State != store.StateDispatched || k.Active.Has(run.ID) || !Abandoned(k.Store, *run, k.wall()) {
		return nil
	}
	pid, now := run.DispatchPID, k.stamp()
	why := fmt.Sprintf("The dispatching process (pid=%d) is gone or lost its claim before it recorded an outcome; the external effect is unknown", pid)
	ev := k.event(*run, proof.EventUncertain, "seigo", Note{Summary: why + "; blind replay is blocked until reconciled",
		Details: map[string]any{"stale_dispatch_pid": pid, "recovery_reason": "process_crashed_while_dispatched"}})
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
		return nil
	}
	fresh, err := k.Store.GetRunByID(ctx, run.ID)
	if err != nil {
		return err
	}
	*run = *fresh
	return nil
}
