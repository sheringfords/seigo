package effectkernel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// A worker carries out the effect itself, outside this process: a SQL statement, an
// RPC, a message to a queue. The run takes the same path as a call that Seigo sends,
// but it is cut where the call would leave:
//
//	Submit  with Terms.PrepareOnly   admission, and no claim
//	Claim   with Terms.Worker        everything up to the use of the claim
//	Settle                           the outcome, under the same claim
//	Report                           what somebody saw at the target afterwards

// workerOwner begins the name of every owner that is a worker.
const workerOwner = "effect-worker:"

// NewWorkerOwner returns the owner of one claim of a worker. It is random: whoever
// knows it was told by the answer to that claim.
func NewWorkerOwner() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // it never fails
	return workerOwner + hex.EncodeToString(b[:])
}

// ofWorker reports whether the claim of run is held outside this process, so that no
// process here can say by its end that the holder is gone.
func ofWorker(run store.RunRecord) bool { return strings.HasPrefix(run.DispatchOwner, workerOwner) }

// Details of the dispatched event of a worker's claim. The settlement finds the claim
// and its locks there, also after a restart.
const (
	claimGeneration = "dispatch_generation"
	claimOwner      = "dispatch_owner"
	claimToken      = "fence_token"
	claimLocks      = "locks"
)

// Claim takes run for a worker, whose owner is k.Owner. The answer is Granted if the
// worker has to carry it out now. approved finds the approval of a run that waits for
// one.
func (k *Kernel) Claim(ctx context.Context, run store.RunRecord, call Call, approved func(context.Context, store.RunRecord) (*Approval, error)) Outcome {
	ctx, done := k.timed(ctx)
	out := k.resume(ctx, run, &Proposal{Call: call, Approved: approved})
	done(out)
	return out
}

// ready ends the preparation of a run that may be claimed now. Every check is made
// again by the claim.
func (k *Kernel) ready(ctx context.Context, run store.RunRecord, t Terms) Outcome {
	return k.postpone(ctx, Outcome{Kind: Ready, Run: run, Terms: t}, "")
}

// FenceToken is the token that a target compares: that of the lock of run, or, for a
// run without a lock, one that grows with each attempt.
func FenceToken(run store.RunRecord, lock *concurrency.FenceToken) string {
	if lock == nil {
		return protocol.FenceToken{ResourceKey: "run:" + run.ID, Epoch: uint64(run.DispatchGeneration)}.String()
	}
	return protocol.FenceToken{ResourceKey: lock.ResourceKey, Epoch: lock.FenceEpoch, Version: lock.Version}.String()
}

// claimDetails is what the dispatched event of a worker's claim says about it.
func claimDetails(run store.RunRecord, lock *concurrency.FenceToken) map[string]any {
	out := map[string]any{claimGeneration: run.DispatchGeneration, claimOwner: run.DispatchOwner, claimToken: FenceToken(run, lock)}
	var locks []any
	for l := lock; l != nil; l = l.Narrower {
		locks = append(locks, map[string]any{"token": FenceToken(run, l), "holder": l.HolderRunID})
	}
	if locks != nil {
		out[claimLocks] = locks
	}
	return out
}

// workerClaim is a claim as its dispatched event has it.
type workerClaim struct {
	owner string
	lock  *concurrency.FenceToken
}

// claimIn finds the claim of a generation.
func claimIn(events []proof.Event, generation int64) (workerClaim, bool) {
	for _, ev := range slices.Backward(events) {
		if ev.EventType != proof.EventDispatched || !sameGeneration(ev, generation) {
			continue
		}
		c := workerClaim{}
		c.owner, _ = ev.Details[claimOwner].(string)
		locks, _ := ev.Details[claimLocks].([]any)
		for _, l := range slices.Backward(locks) {
			m, _ := l.(map[string]any)
			text, _ := m["token"].(string)
			holder, _ := m["holder"].(string)
			tok, err := protocol.ParseFenceToken(text)
			if err != nil || holder == "" {
				continue // the lock ends by itself
			}
			c.lock = &concurrency.FenceToken{ResourceKey: tok.ResourceKey, FenceEpoch: tok.Epoch, Version: tok.Version, HolderRunID: holder, Narrower: c.lock}
		}
		return c, true
	}
	return workerClaim{}, false
}

func sameGeneration(ev proof.Event, generation int64) bool {
	return fmt.Sprint(ev.Details[claimGeneration]) == fmt.Sprint(generation)
}

// Settle records what a worker says about the claim that it holds. Lost means that the
// claim is not the one that holds the run now. A worker whose first settlement arrived
// but whose answer was lost says the same again, and gets Settled or Blocked.
func (k *Kernel) Settle(ctx context.Context, run store.RunRecord, t Terms, owner string, generation int64, rep Report) Outcome {
	events, err := k.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return fault(run, "read the claim", err)
	}
	c, ok := claimIn(events, generation)
	if !ok || c.owner == "" || c.owner != owner || run.DispatchGeneration != generation {
		return Outcome{Kind: Lost, Run: run, Terms: t, Err: store.ErrLeaseLost}
	}
	if run.State == store.StateDispatched {
		claimed := run
		claimed.DispatchOwner = owner
		out := k.settle(ctx, claimed, t, &Budget{fence: c.lock}, rep)
		if out.Kind != Lost {
			return out
		}
		now, err := k.Store.GetRunByID(ctx, run.ID)
		if err != nil {
			return fault(run, "read the run", err)
		}
		if now.DispatchGeneration != generation {
			// Somebody sent the call again, and this worker knows nothing about that one.
			return Outcome{Kind: Lost, Run: *now, Terms: t, Err: store.ErrLeaseLost}
		}
		run = *now
	}
	if run.State == store.StateUncertain && succeeded(rep.State) {
		// The claim has ended, but nobody knows more about this generation than its worker.
		if done, ok := k.settleLate(ctx, run, rep); ok {
			return Outcome{Kind: Reconciled, Run: done, Terms: t}
		}
	}
	said := run.State == rep.State || run.State == store.StateReconciled && run.ReconciliationDisposition == store.DispositionSucceeded && succeeded(rep.State)
	if said && run.TargetOutput == rep.Output {
		return Outcome{Kind: seenAs(run.State), Run: run, Terms: t, Detail: run.ErrorSummary, Repeated: true}
	}
	return Outcome{Kind: Lost, Run: run, Terms: t, Err: store.ErrLeaseLost}
}

// Finding is what somebody saw at the target of an UNCERTAIN run.
type Finding struct {
	Verdict  Verdict
	By       string // who says so
	Operator bool   // a person with the right to settle runs
	Reason   string
	Evidence map[string]any
	// SeenAfter is a time that had passed when they began to look. What was seen too
	// early to be final does not count as absent.
	SeenAfter time.Time
}

// Report settles an UNCERTAIN run by what the target shows, or leaves it alone. If the
// target has a probe, Seigo asks it itself and nobody's word counts.
//
// The answer is Reconciled when the run is settled now, Ready when the write is absent
// and the run may be claimed once more, and Blocked with RetryAfter when it is too
// early to say so. Nothing is sent here.
func (k *Kernel) Report(ctx context.Context, run store.RunRecord, t Terms, f Finding) Outcome {
	if err := k.Recover(ctx, &run); err != nil {
		return fault(run, "recover the run", err)
	}
	if run.State != store.StateUncertain {
		return Outcome{Kind: seenAs(run.State), Run: run, Terms: t, Detail: run.ErrorSummary, Repeated: true}
	}
	events, err := k.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return fault(run, "read the run", err)
	}
	out := Outcome{Run: run, Terms: t}
	kind, actor, source := proof.EventOutcomeClaimed, "caller:"+f.By, "caller"
	if t.Driver != nil {
		f.SeenAfter = k.now()
		probe := k.Ask(ctx, run, t.Driver)
		out.Probe = &probe
		f.Verdict, f.Reason, f.Evidence = verdictOf(probe.Verdict), probe.Reason, probe.Evidence
		kind, actor, source = k.ProbeEvent(run, probe, "").EventType, autoActor(probe), probe.Driver
	}
	details := map[string]any{"verdict": string(f.Verdict), "reason": f.Reason, "source": source, claimGeneration: run.DispatchGeneration}
	if !f.SeenAfter.IsZero() {
		details["seen_after"] = f.SeenAfter.UTC().Format(time.RFC3339Nano)
	}
	if len(f.Evidence) > 0 {
		details["evidence"] = f.Evidence
	}
	step, until, why := afterFinding(run, t, f, lastTimeout(events, t.Timeout))
	said := func(then string) proof.Event {
		return k.event(run, kind, actor, Note{Summary: fmt.Sprintf("%s says that the effect is %s: %s; %s", actor, f.Verdict, f.Reason, then), Details: details})
	}
	switch step {
	case settleSucceeded, settleFailed:
		how := store.DispositionSucceeded
		if step == settleFailed {
			how = store.DispositionFailed
		}
		now := k.stamp()
		done := run
		done.State, done.ReconciliationDisposition, done.ReconciliationReason = store.StateReconciled, how, f.Reason
		done.ReconciliationActor, done.ReconciledAt, done.UpdatedAt = actor, now, now
		ok, err := k.Store.AutoReconcile(ctx, k.Identity, done, said("the run is settled"), k.event(run, proof.EventReconciled, actor, Note{
			Summary: fmt.Sprintf("Reconciled as %s by %s: %s", how, actor, f.Reason),
			Details: map[string]any{"disposition": how, "reason": f.Reason, "actor": actor, "source": source}}))
		if err != nil {
			return fault(run, "record the finding", err)
		}
		if !ok {
			seen := k.look(ctx, run, t)
			seen.Probe = out.Probe
			return seen
		}
		k.settled(ctx, done)
		out.Kind, out.Run = Reconciled, done
		return out
	case permitRetry:
		details[retryPermitted] = true
		if _, err := k.Store.AppendEvent(ctx, k.Identity, said("a single controlled retry is permitted")); err != nil {
			return fault(run, "record the finding", err)
		}
		out.Kind = Ready
		return out
	}
	if why == "" {
		why = f.Reason
	}
	// It is recorded, but it is no change of the run: that would begin the wait anew.
	store.RecordAudit(ctx, k.Store, k.Identity, said("the run stays UNCERTAIN: "+why))
	out.Kind, out.Detail = Blocked, why
	if !until.IsZero() {
		out.RetryAfter = max(until.Sub(k.now()), time.Millisecond)
	}
	return out
}

func verdictOf(v reconcile.Verdict) Verdict {
	switch v {
	case reconcile.VerdictConfirmedCommitted:
		return FoundSucceeded
	case reconcile.VerdictConfirmedAbsent:
		return FoundAbsent
	}
	return FoundNothing
}

// lastTimeout is the longest timeout that a call of the run was sent with, or the
// configured one if that is longer.
func lastTimeout(events []proof.Event, configured time.Duration) time.Duration {
	if configured <= 0 {
		configured = config.DefaultTimeout
	}
	for _, ev := range events {
		configured = max(configured, DispatchedTimeout(ev))
	}
	return configured
}

// QuietAt is the time from which on nobody expects the request of an UNCERTAIN run to
// arrive any more. A worker that begins to look after it can say that the effect is
// absent.
func (k *Kernel) QuietAt(ctx context.Context, run store.RunRecord, t Terms) (time.Time, error) {
	events, err := k.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return time.Time{}, err
	}
	return quietAt(run, lastTimeout(events, t.Timeout))
}

// permitted finds the finding that allows the retry of a worker's run.
func permitted(events []proof.Event, generation int64) bool {
	return slices.ContainsFunc(events, func(ev proof.Event) bool {
		yes, _ := ev.Details[retryPermitted].(bool)
		return yes && ev.EventType == proof.EventOutcomeClaimed && sameGeneration(ev, generation)
	})
}

// handOver gives the claim, which is used up, to its worker.
func (k *Kernel) handOver(run store.RunRecord, t Terms, b *Budget) Outcome {
	return Outcome{Kind: Granted, Run: run, Terms: t, Token: FenceToken(run, b.fence)}
}

func withDetails(said Note, more map[string]any) Note {
	details := maps.Clone(said.Details)
	if details == nil {
		details = map[string]any{}
	}
	maps.Copy(details, more)
	said.Details = details
	return said
}
