package effectkernel

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// resume goes on with the run that the operation key has already.
func (k *Kernel) resume(ctx context.Context, run store.RunRecord, p *Proposal) Outcome {
	if err := k.Recover(ctx, &run); err != nil {
		return fault(run, "recover the run", err)
	}
	if err := k.Expire(ctx, &run); err != nil {
		return fault(run, "end the run at its deadline", err)
	}
	stale := k.PendingStaleAfter
	if stale <= 0 {
		stale = store.DefaultPendingStaleAfter
	}
	// A run whose creator crashed must not block its key for ever.
	if _, err := store.RecoverStalePending(ctx, k.Store, &run, stale, k.now()); err != nil {
		return fault(run, "recover the run", err)
	}
	switch nextStep(run.State) {
	case askPerson:
		if p.Approved == nil {
			break
		}
		a, err := p.Approved(ctx, run)
		if err != nil {
			return Outcome{Kind: Mismatched, Run: run, Err: err}
		}
		if a != nil {
			return k.Approve(ctx, run, p.Call, *a)
		}
	case askTarget:
		return k.uncertain(ctx, run, p.Call)
	case startAgain:
		return k.admit(ctx, run, p.Call, nil, p.Inline)
	}
	return Outcome{Kind: seenAs(run.State), Run: run, Terms: p.Call.Terms(run), Detail: run.ErrorSummary, Repeated: true}
}

// Approve sends a run that a person has approved. Every check is made again but the
// one that asked for the approval. No limit of the circuit breaker applies: the
// person decided about this one call.
func (k *Kernel) Approve(ctx context.Context, run store.RunRecord, call Call, a Approval) Outcome {
	ctx, done := k.timed(ctx)
	out := k.approve(ctx, run, call, a)
	done(out)
	return out
}

func (k *Kernel) approve(ctx context.Context, run store.RunRecord, call Call, a Approval) Outcome {
	if a.Permit != nil {
		if err := a.Permit.Use(run, a.By); err != nil {
			return Outcome{Kind: Mismatched, Run: run, Err: err}
		}
	}
	t := call.Terms(run)
	if run.State != store.StateAwaitingApproval {
		return k.look(ctx, run, t)
	}
	if out := k.recheck(ctx, run, call, t); out != nil {
		if out.Kind == Refused && !out.Refusal.Pause {
			return k.Refuse(ctx, run, a.By, out.Refusal)
		}
		return *out
	}
	// An approval satisfies the need for one. It never overrides a refusal that
	// holds now.
	if err := decide(t); err != nil {
		err = fmt.Errorf("policy denied at approval time: %w", err)
		return k.end(ctx, Outcome{Kind: PolicyRefused, Run: run, Terms: t, Err: err}, a.By, err.Error())
	}
	var why []proof.Event
	if !a.Recorded {
		note := a.Note
		if note.Summary == "" {
			note.Summary = "Run approved by " + a.By
		}
		why = append(why, k.event(run, proof.EventApproved, a.By, note))
	}
	return k.claimAndSend(ctx, run, call, t, nil, nil, why)
}

// decide asks the policy alone, for a call whose approval is settled.
func decide(t Terms) error {
	if t.ParamsErr != nil {
		return t.ParamsErr
	}
	_, err := policy.Decide(t.Policy, t.Params, t.RequireApproval)
	return err
}

// uncertain does what is safe with a run whose outcome is unknown: send it again to
// a target that knows the key, or ask the target, or leave it to a person.
func (k *Kernel) uncertain(ctx context.Context, run store.RunRecord, call Call) Outcome {
	t := call.Terms(run)
	if t.PrepareOnly {
		return Outcome{Kind: Blocked, Run: run, Terms: t, Detail: run.ErrorSummary, Repeated: true}
	}
	// A target that asked for a pause is neither probed nor sent anything before it
	// is over: more requests can get the account of the operator blocked.
	events, err := k.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return fault(run, "read when the target may be asked again", err)
	}
	if left := pauseLeft(events, k.now()); left > 0 {
		if !leadsFurther(run, t, k.now().Add(left)) {
			return k.blocked(run, t, nil, "")
		}
		return Outcome{Kind: Blocked, Run: run, Terms: t, Detail: run.ErrorSummary, RetryAfter: left}
	}
	late := ""
	if run.PastTotalDeadline(k.now()) {
		late = tooLate(run).Detail
	}
	if late == "" && repeatable(run, t, k.now()) {
		return k.retry(ctx, run, call, t, nil, k.event(run, proof.EventEffectRetryAuthorized, "seigo", Note{
			Summary: fmt.Sprintf("Effect class %s permits a bounded same-key re-dispatch of an UNCERTAIN run without a probe (RFC-002)", t.Effect),
			Details: map[string]any{"effect": string(t.Effect)}}))
	}
	if t.Driver == nil && t.Worker && late == "" && permitted(events, run.DispatchGeneration) {
		// Judged again: the operator may have changed the class since.
		if ok, why := retryAllowed(run, t, k.now()); !ok {
			return k.blocked(run, t, nil, why)
		}
		return k.retry(ctx, run, call, t, nil, k.event(run, proof.EventEffectRetryAuthorized, "seigo", Note{
			Summary: "The recorded finding that the effect is absent permits a single controlled retry",
			Details: map[string]any{"effect": string(t.Effect), claimGeneration: run.DispatchGeneration}}))
	}
	if t.Driver == nil {
		return k.blocked(run, t, nil, late)
	}
	settled := k.QuietBeforeProbe(ctx, run, t.Effect, t.Timeout, t.Retention)
	probe := k.Ask(ctx, run, t.Driver)
	next, why := afterProbe(run, t, probe.Verdict, settled)
	switch next {
	case writeIsIn:
		done, ok, err := k.ReconcileByProbe(ctx, run, probe)
		if err != nil {
			return fault(run, "record that the write is there", err)
		}
		if !ok {
			out := k.look(ctx, run, t)
			out.Probe = &probe
			return out
		}
		return Outcome{Kind: Reconciled, Run: done, Terms: t, Probe: &probe}
	case sendAgain:
		return k.retry(ctx, run, call, t, &probe, k.ProbeEvent(run, probe, "permitting a single controlled retry"))
	}
	store.RecordAudit(ctx, k.Store, k.Identity, k.ProbeEvent(run, probe, blockedNote(probe.Verdict, why)))
	return k.blocked(run, t, &probe, why)
}

func blockedNote(v reconcile.Verdict, why string) string {
	if v != reconcile.VerdictConfirmedAbsent {
		return ""
	}
	return "automatic retry refused, human reconciliation required (" + why + ")"
}

func (k *Kernel) blocked(run store.RunRecord, t Terms, probe *reconcile.ProbeResult, why string) Outcome {
	if why == "" {
		why = run.ErrorSummary
	}
	k.alert("blocked_blind_replay", run, run.ErrorSummary)
	return Outcome{Kind: Blocked, Run: run, Terms: t, Probe: probe, Detail: why}
}

// RetriesExhausted is Outcome.Detail of a run that had its one retry.
const RetriesExhausted = "controlled retry budget exhausted; escalate to human reconciliation"

// retry sends an UNCERTAIN run once more, claimed together with the evidence that
// allows it. A refusal leaves the run UNCERTAIN: the first attempt may have had its
// effect.
func (k *Kernel) retry(ctx context.Context, run store.RunRecord, call Call, t Terms, probe *reconcile.ProbeResult, why proof.Event) Outcome {
	out := k.tryRetry(ctx, run, call, t, why)
	out.Probe = probe
	return out
}

func (k *Kernel) tryRetry(ctx context.Context, run store.RunRecord, call Call, t Terms, why proof.Event) Outcome {
	if run.PastTotalDeadline(k.now()) {
		return k.blocked(run, t, nil, tooLate(run).Detail)
	}
	if out := k.recheck(ctx, run, call, t); out != nil {
		return *out
	}
	// A retry is a new dispatch: the stored request must satisfy the policy that
	// is in force now.
	if err := decide(t); err != nil {
		return Outcome{Kind: PolicyRefused, Run: run, Terms: t, Err: err}
	}
	budget, err := k.ReserveBudget(ctx, run, k.guardRequest(ctx, run, t), t)
	if err != nil {
		return Outcome{Kind: GuardRefused, Run: run, Terms: t, Err: err}
	}
	if ctx.Err() != nil { // the caller left, and the run is as it was
		k.settleBudget(ctx, run, budget, GivenUp)
		return fault(run, "claim the retry", context.Cause(ctx))
	}
	defer k.Active.add(run.ID)()
	before, lease := run, k.lease(t, nil)
	why.TimestampUTC = lease.UpdatedAt
	claim, err := claimed(ctx, func(ctx context.Context) (*permit.DispatchClaim, error) {
		return permit.Retry(ctx, k.Store, k.Identity, &run, lease, store.MaxAbsentRetries, why)
	})
	if errors.Is(err, store.ErrKeyClosed) {
		k.settleBudget(ctx, run, budget, GivenUp)
		return k.blocked(before, t, nil, sagaUndone().Detail)
	}
	if err != nil {
		k.settleBudget(ctx, run, budget, NotApplied)
		return fault(before, "claim the retry", err)
	}
	if claim == nil {
		k.settleBudget(ctx, run, budget, GivenUp)
		out := k.look(ctx, before, t)
		if out.Kind == Blocked {
			return k.blocked(out.Run, t, nil, RetriesExhausted)
		}
		return out
	}
	k.settleBudget(ctx, run, budget, Claimed)
	run.RetryCount++
	out := k.dispatch(ctx, run, claim, call, t, budget)
	out.Retried = true
	return out
}

// Ask asks the target what became of a run. Nothing secret stays in the answer.
func (k *Kernel) Ask(ctx context.Context, run store.RunRecord, d reconcile.Driver) reconcile.ProbeResult {
	res := d.Probe(ctx, reconcile.ProbeRequest{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		Inputs: run.Inputs, CreatedAt: run.CreatedAt, WorkDir: k.WorkDir})
	k.probed(res.Verdict)
	res.Reason = proof.RedactTextSecrets(res.Reason)
	if len(res.Evidence) > 0 {
		if m, ok := proof.RedactAny(res.Evidence).(map[string]any); ok {
			res.Evidence = m
		}
	}
	return res
}

func autoActor(res reconcile.ProbeResult) string { return "seigo-auto:" + res.Driver }

// ProbeEvent is the evidence of an answer of the target, with a note on what
// follows from it.
func (k *Kernel) ProbeEvent(run store.RunRecord, res reconcile.ProbeResult, note string) proof.Event {
	kind, said := proof.EventProbeInconclusive, "inconclusive"
	switch res.Verdict {
	case reconcile.VerdictConfirmedCommitted:
		kind, said = proof.EventProbeConfirmedCommitted, "confirmed write committed"
	case reconcile.VerdictConfirmedAbsent:
		kind, said = proof.EventProbeConfirmedAbsent, "confirmed write absent"
	}
	if note = strings.TrimSpace(note); note != "" {
		note = "; " + note
	}
	details := map[string]any{"driver": res.Driver, "verdict": string(res.Verdict), "reason": res.Reason, "duration_ms": res.DurationMS}
	if k.Simulated {
		details["duration_ms"] = int64(0)
	}
	if len(res.Evidence) > 0 {
		details["evidence"] = res.Evidence
	}
	return k.event(run, kind, autoActor(res), Note{Summary: fmt.Sprintf("Authoritative %s probe %s%s: %s", res.Driver, said, note, res.Reason), Details: details})
}

// ReconcileByProbe settles an UNCERTAIN run as the target says: succeeded, or
// failed when the write is absent. Whoever concludes failed must know that the
// request cannot arrive any more. ok is false when the run was settled by somebody
// else.
func (k *Kernel) ReconcileByProbe(ctx context.Context, run store.RunRecord, res reconcile.ProbeResult) (_ store.RunRecord, ok bool, _ error) {
	how, said := store.DispositionSucceeded, "succeeded"
	switch res.Verdict {
	case reconcile.VerdictConfirmedCommitted:
	case reconcile.VerdictConfirmedAbsent:
		how, said = store.DispositionFailed, "failed (confirmed absent)"
	default:
		return run, false, fmt.Errorf("verdict %s settles nothing", res.Verdict)
	}
	now := k.stamp()
	run.State, run.ReconciliationDisposition, run.ReconciliationReason = store.StateReconciled, how, res.Reason
	run.ReconciliationActor, run.ReconciledAt, run.UpdatedAt = autoActor(res), now, now
	ok, err := k.Store.AutoReconcile(ctx, k.Identity, run, k.ProbeEvent(run, res, ""), k.event(run, proof.EventReconciled, autoActor(res), Note{
		Summary: fmt.Sprintf("Auto-reconciled as %s by %s: %s", said, autoActor(res), res.Reason),
		Details: map[string]any{"disposition": how, "reason": res.Reason, "actor": autoActor(res), "driver": res.Driver, "evidence": res.Evidence}}))
	if ok && err == nil {
		k.settled(ctx, run)
	}
	return run, ok, err
}

// QuietBeforeProbe looks, before the target is probed, whether the request of
// run can still arrive (RetryUncertain in spec/SeigoKernel.tla). The function that it
// returns says whether an absent verdict of that probe counts: a probe that read
// the target too early saw nothing because the request was still on its way, and
// the time that the probe itself took does not change what it saw.
//
// timeout is the configured one. A longer one that the run was sent with counts
// instead. For an idempotent effect the time is a deadline, so it is looked at
// again after the probe.
func (k *Kernel) QuietBeforeProbe(ctx context.Context, run store.RunRecord, class config.EffectClass, timeout, retention time.Duration) func() (bool, string) {
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}
	events, err := k.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return func() (bool, string) {
			return false, fmt.Sprintf("delivery quiescence cannot be verified: %v", err)
		}
	}
	for _, ev := range events {
		timeout = max(timeout, DispatchedTimeout(ev))
	}
	check := func() (bool, string) {
		return config.AbsentRetryQuiescenceCheck(class, run.CreatedAt, run.UpdatedAt, k.now(), timeout, config.DefaultQuiescenceGrace, retention)
	}
	quiet, why := check()
	return func() (bool, string) {
		if !quiet {
			return false, why
		}
		return check()
	}
}

// DispatchedTimeout is the timeout that a dispatch event names, 0 when none.
func DispatchedTimeout(ev proof.Event) time.Duration {
	if ev.EventType != proof.EventDispatched {
		return 0
	}
	text, _ := ev.Details["timeout"].(string)
	d, _ := time.ParseDuration(text)
	return d
}

// Ambiguous reports whether the target's reply could be read in two ways.
func (o Outcome) Ambiguous() bool { return protocol.IsAmbiguousReply(o.Run.ErrorSummary) }
