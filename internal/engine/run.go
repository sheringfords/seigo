package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func (e *Engine) kernel() *effectkernel.Kernel {
	return &effectkernel.Kernel{Store: e.Store, Identity: e.Identity, Guards: e.guardKernel(), Config: e.Config, Notifier: e.Notifier,
		Owner: e.ownerID, WorkDir: e.WorkDir, Active: e.active, Now: e.now, Wall: e.now, Simulated: e.Now != nil, PendingStaleAfter: e.PendingStaleAfter, Log: e.guardKernel().Log, Metrics: e.Metrics}
}

// Run executes or deduplicates an Action Run according to the honest state machine.
func (e *Engine) Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	s := &actionSurface{e: e, req: req}
	e.kernel().Serve(ctx, s)
	return s.res, s.err
}

// actionSurface is the way of a configured action into the kernel, and the answer
// that it got.
type actionSurface struct {
	e   *Engine
	req RunRequest
	// derived says that the caller gave no key.
	derived bool

	res *RunResult
	err error
}

// Propose implements effectkernel.Surface. Templates are rendered here, so that a
// mistake in one never becomes a run.
func (s *actionSurface) Propose(ctx context.Context) *effectkernel.Proposal {
	p, err := s.propose(ctx)
	s.err = err
	return p
}

func (s *actionSurface) propose(ctx context.Context) (*effectkernel.Proposal, error) {
	e, req := s.e, s.req
	name := strings.TrimSpace(req.ActionName)
	act, ok := e.Config.Actions[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAction, name)
	}
	// Round 5 B1-C1: server-owned metadata namespaces are never caller-supplied.
	if err := store.ValidateCallerInputs(req.Inputs); err != nil {
		return nil, err
	}
	for _, required := range act.RequiredInputs {
		if strings.TrimSpace(req.Inputs[required]) == "" {
			return nil, fmt.Errorf("action %q requires input %q (--input %s=...)", name, required, required)
		}
	}
	call := &actionCall{e: e, act: act, actor: resolveActor(req.Actor), keySource: "explicit"}
	inputs := map[string]string{}
	for k, v := range req.Inputs {
		inputs[k] = v
	}
	key := strings.TrimSpace(req.IdempotencyKey)
	var scope *store.IntentScope
	if key == "" {
		first, err := identity.ForAction(name, inputs)
		if err != nil {
			return nil, fmt.Errorf("derive canonical operation key: %w", err)
		}
		intent, err := admission.ResolveIntent(ctx, e.Store, e.now(), admission.DerivedCall{Name: first, Identity: act.Identity(), ReadOnly: act.EffectClass() == config.EffectReadOnly,
			Keys: func(scope, _ int) ([]string, error) { return []string{identity.InScope(first, scope)}, nil }})
		if errors.Is(err, ErrIntentKeyRequired) {
			return nil, fmt.Errorf("action %q: %w: give the run a key that names this one intent (--key), or let the operator declare effect_identity for the action", name, err)
		}
		if err != nil {
			return nil, err
		}
		key, scope, call.keySource, s.derived = intent.Key, intent.Scope, "auto", true
	}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		return nil, fmt.Errorf("hash inputs: %w", err)
	}
	gReq := req.Guard
	if gReq.AgentID == "" {
		gReq.AgentID = call.actor
	}
	gReq.ActionName, gReq.DefaultResource, gReq.OwnerID = name, name, e.ownerID
	if err := e.guardKernel().CheckIdentityAndEpoch(gReq, call.guardPolicy()); err != nil {
		return nil, err
	}
	if call.command, err = config.RenderCommand(act.Command, inputs); err != nil {
		return nil, fmt.Errorf("render action command: %w", err)
	}
	if call.timeout, err = act.TimeoutDuration(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(act.VerifyCmd) != "" {
		if call.verify, err = config.RenderCommand(act.VerifyCmd, inputs); err != nil {
			return nil, fmt.Errorf("render verify_cmd: %w", err)
		}
		if call.verifyTimeout, err = act.VerifyTimeoutDuration(); err != nil {
			return nil, err
		}
	}
	guard.PersistToInputs(inputs, gReq)
	now := e.nowUTC()
	p := &effectkernel.Proposal{Call: call, Guard: gReq, AdmittedBy: "engine",
		Run: store.RunRecord{ID: newRunID(), ActionName: name, IdempotencyKey: key, Scope: scope, Inputs: inputs, InputHash: inputHash, State: StatePending,
			CommandRendered: call.command.Command, CreatedAt: now, UpdatedAt: now},
		Match: func(_ context.Context, existing store.RunRecord) error {
			if existing.ActionName != name || existing.InputHash != inputHash {
				return fmt.Errorf("%w (existing run %s for action %q)", ErrIdempotencyConflict, existing.ID, existing.ActionName)
			}
			return nil
		}}
	if req.Approve {
		// The approval is in the signed log whatever asked for it: require_approval,
		// a rule of the policy or the effect class.
		p.Inline = &effectkernel.Approval{By: call.actor, Note: effectkernel.Note{Summary: "Run approved inline by " + call.actor}}
		p.Approved = func(_ context.Context, run store.RunRecord) (*effectkernel.Approval, error) {
			if run.CommandRendered != call.command.Command {
				return nil, errors.New("command changed since approval request; inspect the action before submitting a new request")
			}
			return &effectkernel.Approval{By: call.actor}, nil
		}
	}
	return p, nil
}

// Render implements effectkernel.Surface.
func (s *actionSurface) Render(ctx context.Context, out effectkernel.Outcome) {
	run := out.Run
	res := &RunResult{Run: run, Deduplicated: out.Kind != effectkernel.Sent && out.Kind != effectkernel.Held, ProbeResult: out.Probe,
		RetriedAfterAbsent: out.Retried, LockWarning: out.Fence, RecordWarning: out.Unrecorded}
	switch out.Kind {
	case effectkernel.Settled:
		if s.derived && feedback.RefusedBefore(run) == "" {
			asked, err := admission.ToldToAskAgain(ctx, s.e.Store, run)
			if err != nil {
				s.err = fmt.Errorf("read the evidence of the run: %w", err)
				return
			}
			res.Duplicate = !asked && run.State != StateReconciled
		}
		s.res = res
	case effectkernel.Sent, effectkernel.InFlight:
		s.res = res
	case effectkernel.Held:
		res.Deduplicated, res.AwaitingApproval = out.Repeated, true
		s.res = res
	case effectkernel.Reconciled:
		res.AutoReconciled = true
		s.res = res
	case effectkernel.Blocked:
		s.block(res, out.Detail)
	case effectkernel.PolicyRefused:
		s.err = out.Err
		if run.State == StateUncertain {
			s.block(res, "retry refused by current policy: "+out.Err.Error())
		}
	case effectkernel.CircuitOpen:
		s.err = out.Err
		if !errors.Is(s.err, policy.ErrCircuitBreakerOpen) {
			s.err = fmt.Errorf("%w: %w", policy.ErrCircuitBreakerOpen, out.Err)
		}
	case effectkernel.Refused:
		s.err = out.Refusal
		if out.Refusal.Cause != nil {
			s.err = fmt.Errorf("%s: %w", out.Refusal.Code, out.Refusal.Cause)
		}
		if out.Err != nil {
			s.err = errors.Join(s.err, out.Err)
		}
		if out.Refusal.Code == feedback.CodeRunPruned {
			s.err = out.Refusal.Cause
		}
		if out.Refusal.Code == feedback.CodeSagaUndone {
			s.err = fmt.Errorf("%w: run %s", store.ErrKeyClosed, run.ID)
		}
	case effectkernel.Faulted:
		s.err = fmt.Errorf("%s: %w", out.Doing, out.Err)
	default:
		s.err = out.Err
	}
}

func (s *actionSurface) block(res *RunResult, why string) {
	res.BlockedBlindReplay = true
	run := res.Run
	if p := res.ProbeResult; p != nil {
		why = fmt.Sprintf("%s; %s probe: %s", why, p.Driver, p.Reason)
	}
	s.res = res
	s.err = fmt.Errorf("%w: run %s (key=%s; %s): inspect target state and run `seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"`",
		ErrBlindReplayBlocked, run.ID, run.IdempotencyKey, why, run.ID)
}

// actionCall runs the command of a configured action.
type actionCall struct {
	e                *Engine
	act              config.Action
	actor, keySource string

	command, verify        config.RenderedCommand
	timeout, verifyTimeout time.Duration
}

func (c *actionCall) guardPolicy() config.GuardPolicy {
	var global *config.GuardPolicy
	if c.e.Config != nil {
		global = c.e.Config.Guards
	}
	return guard.ApplyEffect(guard.MergePolicy(global, c.act.Guards), c.act.EffectClass())
}

// Terms implements effectkernel.Call.
func (c *actionCall) Terms(run store.RunRecord) effectkernel.Terms {
	inputs := make(map[string]string, len(run.Inputs))
	for k, v := range run.Inputs {
		if !store.IsReservedInputKey(k) {
			inputs[k] = v
		}
	}
	t := effectkernel.Terms{
		Actor: c.actor, Scope: run.ActionName, Policy: c.act.Policy, RequireApproval: c.act.RequireApproval, Params: policy.ParamsFromStrings(inputs),
		Risk:   guard.RiskRequest{Transport: "cli", Target: run.ActionName, Operation: run.ActionName},
		Effect: c.act.EffectClass(), Retention: c.act.DedupeRetentionDuration(), TimedAbsentRetry: c.act.AllowTimedAbsentRetry,
		Identity: c.act.Identity(), Operation: "action:" + run.ActionName,
		Guard: c.guardPolicy(), Resource: run.ActionName, Agent: c.actor, Timeout: c.timeout, Checks: c.verifyTimeout,
		Heartbeat: c.act.Heartbeat(), TotalDeadline: c.act.Total(),
		Authorized: effectkernel.Note{Summary: fmt.Sprintf("Authorized action %s (key=%s)", run.ActionName, run.IdempotencyKey),
			Details: map[string]any{"input_hash": run.InputHash, "redacted_inputs": proof.RedactInputs(inputs), "key_source": c.keySource}},
		Dispatched: effectkernel.Note{Summary: fmt.Sprintf("Dispatched command with timeout %s", c.timeout)},
	}
	// A probe that cannot be built leaves the run to a person.
	t.Driver, _ = c.e.driverForAction(run.ActionName, c.act)
	return t
}

// Check implements effectkernel.Call. The key and the inputs were compared already.
func (c *actionCall) Check(context.Context, store.RunRecord) *admission.Refusal { return nil }

// Gate implements effectkernel.Call.
func (c *actionCall) Gate(context.Context, store.RunRecord) *admission.Refusal { return nil }

// Send implements effectkernel.Call.
func (c *actionCall) Send(ctx context.Context, run store.RunRecord, fence *concurrency.FenceToken) effectkernel.Report {
	env := []string{"SEIGO_ACTION=" + run.ActionName, "SEIGO_RUN_ID=" + run.ID, "SEIGO_IDEMPOTENCY_KEY=" + run.IdempotencyKey}
	if fence != nil {
		env = append(env, fmt.Sprintf("SEIGO_FENCE_TOKEN=%s:%d:%d", fence.ResourceKey, fence.FenceEpoch, fence.Version))
	}
	if run.HeartbeatTimeoutMS > 0 {
		env = append(env, "SEIGO_DISPATCH_OWNER="+run.DispatchOwner, fmt.Sprintf("SEIGO_DISPATCH_GENERATION=%d", run.DispatchGeneration))
	}
	ran := runShellCommand(ctx, c.e.WorkDir, c.command.Command, append(c.command.Env, env...), c.timeout)
	said := fmt.Sprintf("Command exited with code %d in %dms", ran.ExitCode, ran.DurationMS)
	if ran.TimedOut {
		said = fmt.Sprintf("Command timed out after %s (external effect unknown)", c.timeout)
	} else if ran.Signaled {
		said = fmt.Sprintf("Command terminated by signal (%s)", ran.ErrText)
	}
	rep := effectkernel.Report{State: StateReported, Output: ran.Output, Evidence: []effectkernel.Evidence{{Type: proof.EventTargetReported, Actor: "target",
		Note: effectkernel.Note{Summary: said, Details: ran.details()}}}}
	if ran.HasExitCode {
		rep.ExitCode = &ran.ExitCode
	}
	if !ran.successful() {
		// A command may fail after it committed a write. Its exit code alone does
		// not rule that out.
		rep.State, rep.Reason = StateUncertain, said
		return rep
	}
	if c.verify.Command == "" {
		return rep
	}

	// The check takes time, so what the target said is on record before it.
	reported := rep.Evidence[0]
	rep.Evidence = nil
	write, cancel := store.Detached(ctx)
	defer cancel()
	if _, err := c.e.Store.AppendEvent(write, c.e.Identity, proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: reported.Type, TimestampUTC: c.e.nowUTC(), Actor: reported.Actor, Summary: reported.Summary, Details: reported.Details}); err != nil {
		rep.State, rep.Reason = StateUncertain, "target exited 0, but that could not be recorded"
		logging.Or(c.e.guardKernel().Log).Error("what the target reported is not on record, so the run is UNCERTAIN", "run_id", run.ID, "error", err)
		return rep
	}
	checked := runShellCommand(ctx, c.e.WorkDir, c.verify.Command, append(c.verify.Env, env...), c.verifyTimeout)
	rep.VerifyOutput = checked.Output
	if checked.successful() {
		rep.State = StateVerified
		rep.Evidence = []effectkernel.Evidence{{Type: proof.EventIndependentlyVerified, Actor: "seigo",
			Note: effectkernel.Note{Summary: fmt.Sprintf("Independent verify_cmd succeeded in %dms", checked.DurationMS), Details: checked.details()}}}
		return rep
	}
	rep.State, rep.Reason = StateUncertain, fmt.Sprintf("target exited 0 but verify_cmd failed (exit=%d, timed_out=%v)", checked.ExitCode, checked.TimedOut)
	rep.Evidence = []effectkernel.Evidence{{Type: proof.EventVerificationFailed, Actor: "seigo", Note: effectkernel.Note{Summary: rep.Reason, Details: checked.details()}}}
	return rep
}
