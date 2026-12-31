package effectkernel

import (
	"context"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// The Gate: may this run go on? A run that was just created ends when the answer is
// no. One that tried before keeps its state, so its key can try again.

// admit takes a run to which nothing was sent yet through every check and sends it.
// req is nil for a run that existed before this request.
func (k *Kernel) admit(ctx context.Context, run store.RunRecord, call Call, req *guard.Request, inline *Approval) Outcome {
	t := call.Terms(run)
	if req == nil {
		if out := k.recheck(ctx, run, call, t); out != nil {
			return *out
		}
	}
	if t.ParamsErr != nil {
		return k.denied(ctx, run, t, t.ParamsErr)
	}
	if breaker := k.breaker(); breaker != nil {
		if err := policy.EvaluateLimits(ctx, k.wall(), k.Store, t.Scope, breaker, t.Params); err != nil {
			return k.pause(ctx, run, t, err)
		}
	}
	res, err := k.evaluate(ctx, run, t)
	if errors.Is(err, policy.ErrCircuitBreakerOpen) {
		return k.pause(ctx, run, t, err)
	}
	if err != nil {
		return k.denied(ctx, run, t, err)
	}
	why := []proof.Event{k.event(run, proof.EventAuthorized, t.Actor, t.Authorized)}
	// Last, so that a call that is refused never stands in the way of another one.
	near, err := k.nearDuplicate(ctx, run, t)
	if err != nil {
		return fault(run, "look for another run with the same effect", err)
	}
	if near != nil {
		res.Decision, res.MatchedRule, res.Reason = policy.DecisionRequireApproval, IdentityRule, near.Summary
		why = append(why, *near)
	}
	if t.PrepareOnly && (res.Decision != policy.DecisionRequireApproval || inline != nil) {
		if run.PastTotalDeadline(k.now()) {
			return k.Refuse(ctx, run, t.Actor, tooLate(run))
		}
		return k.ready(ctx, run, t)
	}
	if res.Decision == policy.DecisionRequireApproval {
		if inline == nil {
			return k.hold(ctx, run, t, res, why)
		}
		why = append(why, k.event(run, proof.EventApproved, inline.By, inline.Note))
	}
	out := k.claimAndSend(ctx, run, call, t, req, policy.CircuitLimits(t.Scope, k.breaker(), t.Policy), why)
	out.Policy = res
	return out
}

// recheck makes the checks again that a new run passed before it was created.
func (k *Kernel) recheck(ctx context.Context, run store.RunRecord, call Call, t Terms) *Outcome {
	if err := k.Guards.CheckIdentityAndEpoch(k.guardRequest(ctx, run, t), t.Guard); err != nil {
		return &Outcome{Kind: GuardRefused, Run: run, Terms: t, Err: err}
	}
	if ref := call.Check(ctx, run); ref != nil {
		return &Outcome{Kind: Refused, Run: run, Terms: t, Refusal: ref}
	}
	return nil
}

// guardRequest is what a run was admitted with.
func (k *Kernel) guardRequest(ctx context.Context, run store.RunRecord, t Terms) guard.Request {
	req := guard.RestoreFromRun(run, t.Resource, k.Owner)
	req.Context = ctx
	if req.AgentID == "" {
		req.AgentID = t.Agent
	}
	return req
}

func (k *Kernel) breaker() *config.PolicyConfig {
	if k.Config == nil {
		return nil
	}
	return k.Config.CircuitBreaker
}

// evaluate asks the policy, then the effect class, and then the optional risk
// classifier, which can only be stricter. What the policy refuses is refused and
// not held: no approval stands in for a policy.
func (k *Kernel) evaluate(ctx context.Context, run store.RunRecord, t Terms) (policy.Result, error) {
	res, err := policy.EvaluateAt(ctx, k.wall(), k.Store, t.Scope, t.Policy, t.Params, t.RequireApproval)
	if err != nil {
		return res, err
	}
	if config.RulesFor(t.Effect).ForceApproval && res.Decision == policy.DecisionAllow {
		res.Decision = policy.DecisionRequireApproval
		res.Reason = fmt.Sprintf("effect class %s always requires approval", t.Effect)
	}
	risk := t.Risk
	risk.Effect, risk.Arguments = string(t.Effect), t.Params
	return guard.DecideRisk(ctx, k.Config, k.Store, k.Identity, run, k.now(), risk, res)
}

// nearDuplicate says that another run had, has or may still have the effect of run,
// although the key is new, or that nobody can tell. The event names that run for the
// operator, and the answer to the call does not.
func (k *Kernel) nearDuplicate(ctx context.Context, run store.RunRecord, t Terms) (*proof.Event, error) {
	if len(t.Identity.Fields) == 0 || t.Effect == config.EffectReadOnly {
		return nil, nil
	}
	note := Note{Details: map[string]any{"effect_identity": []string(t.Identity.Fields)}}
	digest, err := identityDigest(run.TenantID, t.Operation, t.Identity, t.Params)
	if err != nil {
		note.Summary = "the effect_identity cannot be read: " + err.Error()
	} else {
		other, err := k.Store.RegisterEffect(ctx, store.EffectIdentity{RunID: run.ID, TenantID: run.TenantID, Digest: digest, Now: k.now(), Window: t.Identity.Window})
		if err != nil || other == "" {
			return nil, err
		}
		note.Summary = "another run has the same effect_identity"
		note.Details["digest"], note.Details["same_effect_as"] = digest, other
	}
	ev := k.event(run, EventNearDuplicate, "seigo", note)
	return &ev, nil
}

// EventNearDuplicate names, in same_effect_as, the run that has the same effect.
const EventNearDuplicate = "near_duplicate"

// hold parks a run until a person approves it.
func (k *Kernel) hold(ctx context.Context, run store.RunRecord, t Terms, res policy.Result, why []proof.Event) Outcome {
	note := Note{Summary: fmt.Sprintf("Approval required (%s)", res.Reason)}
	if run.TotalDeadlineAt == "" {
		run.TotalDeadlineAt = k.now().Add(config.DefaultApprovalDeadline).Format(store.DeadlineTime)
		note.Details = map[string]any{"total_deadline_at": run.TotalDeadlineAt}
	}
	evs := append(why, k.event(run, proof.EventApprovalRequested, t.Actor, note))
	now := k.stamp()
	write, cancel := store.Detached(ctx)
	defer cancel()
	ok, err := k.Store.TransitionWithEvent(write, k.Identity, run.ID, run.State, store.StateAwaitingApproval, "", now, evs...)
	if err != nil {
		return fault(run, "hold the run for approval", err)
	}
	if !ok {
		return k.look(ctx, run, t)
	}
	run.State, run.UpdatedAt = store.StateAwaitingApproval, now
	return Outcome{Kind: Held, Run: run, Terms: t, Policy: res}
}

// denied answers a call that the policy refuses.
func (k *Kernel) denied(ctx context.Context, run store.RunRecord, t Terms, why error) Outcome {
	if ctx.Err() != nil { // it is not the policy that refused
		return k.callerLeft(ctx, run, t)
	}
	out := Outcome{Kind: PolicyRefused, Run: run, Terms: t, Err: why}
	if run.State == store.StatePending {
		return k.end(ctx, out, t.Actor, why.Error())
	}
	return out
}

// Refuse ends a run to which nothing was sent, because a check of its surface
// refuses it.
func (k *Kernel) Refuse(ctx context.Context, run store.RunRecord, actor string, ref *admission.Refusal) Outcome {
	out := Outcome{Kind: Refused, Run: run, Refusal: ref}
	if ref.Pause {
		return k.postpone(ctx, out, ref.Error())
	}
	_, note := unsent(0)
	return k.end(ctx, out, actor, ref.Code+" ("+note+"): "+ref.Detail)
}

// pause answers while the circuit breaker is open or a rate limit is reached.
// Neither says anything about the call itself.
func (k *Kernel) pause(ctx context.Context, run store.RunRecord, t Terms, why error) Outcome {
	return k.postpone(ctx, Outcome{Kind: CircuitOpen, Run: run, Terms: t, Err: why}, why.Error())
}

// postpone lets the key of a new run try again, with every check anew.
func (k *Kernel) postpone(ctx context.Context, out Outcome, why string) Outcome {
	if out.Run.State != store.StatePending {
		return out
	}
	now := k.stamp()
	write, cancel := store.Detached(ctx)
	defer cancel()
	if _, err := k.Store.TransitionRunState(write, out.Run.ID, store.StatePending, store.StateRetryableConflict, why, now); err != nil {
		return fault(out.Run, "record that the call may try again", err)
	}
	out.Run.State, out.Run.ErrorSummary, out.Run.UpdatedAt = store.StateRetryableConflict, why, now
	return out
}

// end fails a run that was refused before anybody claimed it.
func (k *Kernel) end(ctx context.Context, out Outcome, actor, why string) Outcome {
	run, now := &out.Run, k.stamp()
	write, cancel := store.Detached(ctx)
	defer cancel()
	ok, err := k.Store.TransitionWithEvent(write, k.Identity, run.ID, run.State, store.StateFailed, why, now,
		k.event(*run, proof.EventFailed, actor, Note{Summary: "Refused before dispatch: " + why}))
	if err != nil {
		return fault(*run, "record the refusal", err)
	}
	if ok {
		run.State, run.ErrorSummary, run.UpdatedAt = store.StateFailed, why, now
		k.settled(ctx, *run)
	}
	return out
}

// lastGate looks once more at what can have changed since the admission, while
// nobody else can send the run.
func (k *Kernel) lastGate(ctx context.Context, run store.RunRecord, call Call, t Terms) *admission.Refusal {
	if err := k.Guards.CheckQuarantine(k.guardRequest(ctx, run, t)); err != nil {
		return &admission.Refusal{Code: CodeQuarantined, Detail: err.Error()}
	}
	return call.Gate(ctx, run)
}

// CodeQuarantined is the refusal of a call whose agent, parent, saga or own run is
// quarantined.
const CodeQuarantined = "quarantined"

// sagaUndone refuses a call whose saga is being undone.
func sagaUndone() *admission.Refusal {
	return &admission.Refusal{Code: feedback.CodeSagaUndone, Detail: store.ErrKeyClosed.Error()}
}
