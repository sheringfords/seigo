package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

type roundTripper func(context.Context, json.RawMessage, []byte) ([]byte, error)

func (p *Proxy) kernel() *effectkernel.Kernel {
	return &effectkernel.Kernel{Store: p.store, Identity: p.identity, Guards: p.guards, Config: p.cfg, Notifier: p.notifier,
		Owner: p.ownerID, WorkDir: p.workDir, Active: &p.active, Now: p.now, Simulated: p.simulated, OnSettled: p.epochs.Settle, Log: p.guards.Log}
}

// handleMutatingToolCall answers a tools/call that may have an effect.
func (p *Proxy) handleMutatingToolCall(ctx context.Context, reqID json.RawMessage, params toolCallParams, rawLine []byte, send roundTripper) rpcMessage {
	s := &toolSurface{p: p, reqID: reqID, params: params, line: rawLine, send: send}
	p.kernel().Serve(ctx, s)
	return s.answer
}

// toolSurface is the way of a tools/call over stdio into the kernel, and the answer
// that it got.
type toolSurface struct {
	p      *Proxy
	reqID  json.RawMessage
	params toolCallParams
	line   []byte // the call as the client wrote it
	send   roundTripper
	// derived says that the caller gave no key, so an equal call can be a new intent.
	derived bool

	args   map[string]any
	reply  rpcMessage // of the downstream server, if it was asked
	answer rpcMessage
}

func (s *toolSurface) refuse(body map[string]any) *effectkernel.Proposal {
	s.answer = toolErrorResponse(s.reqID, body)
	return nil
}

// Propose implements effectkernel.Surface.
func (s *toolSurface) Propose(ctx context.Context) *effectkernel.Proposal {
	p, params := s.p, s.params
	if p.cfg != nil && p.cfg.Shadow.ExclusiveTarget(p.scope) {
		return s.refuse(map[string]any{"error": "shadow_only"})
	}
	if effect, _, _, _ := p.effectRules(params.Name, "mcp:"+p.scope+":"+params.Name); effect == config.EffectIdempotent {
		if _, ok := p.scopeTarget().KeyPlaceFor(params.Name); !ok {
			return s.refuse(map[string]any{"error": feedback.CodeKeyNotCarried})
		}
	}
	invalid := func(err error) *effectkernel.Proposal {
		return s.refuse(map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()})
	}
	// RFC-006: the caller names its intent, or the operator said how to tell one from
	// the call.
	effectID, _ := p.effectIdentity(params.Name, "mcp:"+p.scope+":"+params.Name)
	resolved, derived, err := p.intent(ctx, params, effectID)
	switch {
	case errors.Is(err, admission.ErrIntentKeyRequired):
		return s.refuse(map[string]any{"error": feedback.CodeIntentKeyRequired})
	case errors.Is(err, errKeyAndOccurrence):
		return s.refuse(map[string]any{"error": feedback.CodeInvalidOccurrence})
	case errors.Is(err, protocol.ErrInvalidKeyInput):
		return invalid(err)
	case errors.Is(err, store.ErrRunPruned):
		ref := admission.Pruned(store.PrunedRun(err), err)
		body := map[string]any{"error": ref.Code, "detail": ref.Detail}
		for k, v := range ref.Extras {
			body[k] = v
		}
		return s.refuse(body)
	case err != nil:
		return s.refuse(map[string]any{"error": fmt.Sprintf("compute canonical operation identity: %v", err)})
	}
	s.derived = derived
	keySource := "canonical_mcp"
	if resolved.Legacy {
		keySource = "legacy_mcp"
	} else if !derived {
		keySource = "explicit"
	}
	canonArgs, err := identity.CanonicalArgsJSON(params.Arguments)
	if err != nil {
		return invalid(err)
	}
	action := "mcp:" + p.scope + ":" + params.Name

	// Quarantine and epoch come before any run is created or replayed.
	req := p.baseGuard
	req.ActionName, req.DefaultResource, req.OwnerID = action, params.Name, p.ownerID
	gp, _, _ := p.resolveToolPolicy(action, params.Name)
	if err := p.guards.CheckIdentityAndEpoch(req, gp); err != nil {
		s.answer = guardRefusal(s.reqID, err, "")
		return nil
	}
	if s.args, err = policy.ParamsFromJSONStrict(params.Arguments); err != nil {
		return invalid(err)
	}
	if p.cfg != nil {
		if err := reconcile.CheckReservedMetadata(p.cfg.Targets[p.scope].Reconcile, s.args); err != nil {
			return invalid(err)
		}
	}
	if resolved.Run == nil {
		if refusal := p.gateNewCall(ctx, s.reqID, params, resolved.Previous); refusal != nil {
			s.answer = *refusal
			return nil
		}
	}

	inputs := map[string]string{"tool": params.Name, "scope": p.scope, "arguments": string(canonArgs)}
	if params.occurrence > 1 {
		inputs["occurrence"] = fmt.Sprint(params.occurrence)
	}
	guard.PersistToInputs(inputs, req)
	snapshot, err := p.snapshot(ctx, params.Name, action, req)
	if err != nil {
		return s.refuse(map[string]any{"error": "semantic_snapshot_unavailable", "detail": err.Error()})
	}
	if err := p.epochs.Bind(ctx, inputs, req); err != nil {
		code := "epoch_state_unavailable"
		if errors.Is(err, epoch.ErrNotCurrentEpoch) {
			code = "stale_epoch_replay"
		}
		return s.refuse(map[string]any{"error": code, "detail": err.Error()})
	}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		return s.refuse(map[string]any{"error": err.Error()})
	}
	now := p.nowUTC()
	return &effectkernel.Proposal{
		Call: &toolCall{toolSurface: s, keySource: keySource}, Guard: req, AdmittedBy: "mcp-proxy:" + p.scope,
		Run: store.RunRecord{ID: newRunID(), TenantID: tenancy.Default, ActionName: action, IdempotencyKey: resolved.Key, Scope: resolved.Scope, Inputs: inputs, InputHash: inputHash,
			State: store.StatePending, CommandRendered: "mcp tools/call " + params.Name, SemanticSnapshot: snapshot, CreatedAt: now, UpdatedAt: now},
		Match: func(_ context.Context, run store.RunRecord) error {
			if run.ActionName == action {
				if derived || p.sameCall(params, run) {
					return nil
				}
				return &admission.Refusal{Code: "idempotency_conflict", Detail: "the operation key was used for other arguments of the tool"}
			}
			// The key is shared with the HTTP-MCP route: the same call to a
			// target of the same name there. Its outcome is not this one's.
			return &admission.Refusal{Code: "idempotency_conflict", Detail: "the operation key belongs to a run of another transport (" + run.ActionName + ")"}
		},
		Admitted: s.admitted, Approved: s.approved,
	}
}

func (s *toolSurface) admitted(ctx context.Context, run store.RunRecord) *admission.Refusal {
	err := s.p.epochs.Register(ctx, run)
	if err == nil {
		return nil
	}
	code := admission.CodeEpochLedger
	if errors.Is(err, epoch.ErrNotCurrentEpoch) || errors.Is(err, epoch.ErrEpochAbandoned) {
		code = admission.CodeEpochAbandoned
	}
	return &admission.Refusal{Code: code, Detail: "epoch intent registration failed: " + err.Error()}
}

func (s *toolSurface) approved(ctx context.Context, run store.RunRecord) (*effectkernel.Approval, error) {
	ok, err := admission.LocallyApproved(ctx, s.p.store, s.p.identity, run)
	if err != nil || !ok {
		return nil, err
	}
	return &effectkernel.Approval{By: mcpActor, Recorded: true}, nil
}

// Render implements effectkernel.Surface.
func (s *toolSurface) Render(ctx context.Context, out effectkernel.Outcome) {
	run := out.Run
	fail := func(body map[string]any) { s.answer = toolErrorResponse(s.reqID, body) }
	switch out.Kind {
	case effectkernel.Sent:
		if run.State != store.StateUncertain {
			s.answer = s.reply
			return
		}
		fail(map[string]any{"error": feedback.CodeOutcomeUnknown, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": run.State,
			"detail": "External effect is UNCERTAIN; blind replay is blocked until reconciled."})
	case effectkernel.Settled, effectkernel.Reconciled:
		s.replay(ctx, run)
	case effectkernel.Held:
		body := map[string]any{}
		if !out.Repeated {
			var rules []string
			if out.Terms.Policy != nil {
				rules = out.Terms.Policy.RequireApprovalIf
			}
			body = feedback.Rule(s.p.disclosure(), s.p.scope, "approve", out.Policy.MatchedRule, rules)
		}
		s.answer = heldResponse(s.reqID, run, body)
	case effectkernel.Blocked:
		fail(blockedBody(out))
	case effectkernel.InFlight, effectkernel.Lost:
		fail(map[string]any{"error": feedback.CodeInFlight, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": run.State})
	case effectkernel.CircuitOpen:
		body := map[string]any{"error": feedback.CodeCircuitOpen, "run_id": run.ID}
		if out.Full {
			body["detail"] = out.Err.Error()
		}
		fail(body)
	case effectkernel.GuardRefused:
		s.answer = guardRefusal(s.reqID, out.Err, run.ID)
	case effectkernel.PolicyRefused:
		if run.State == store.StateUncertain {
			fail(map[string]any{"error": feedback.CodePolicyDenied, "detail": "retry refused: " + out.Err.Error(), "run_id": run.ID, "state": run.State})
			return
		}
		s.answer = s.p.denied(s.reqID, run.ID, out.Err.Error(), out.Terms.Policy, out.Terms.Params)
	case effectkernel.Refused:
		body := map[string]any{"error": out.Refusal.Code, "detail": out.Refusal.Detail, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": run.State}
		for k, v := range out.Refusal.Extras {
			body[k] = v
		}
		if out.Err != nil {
			body["persist_error"] = out.Err.Error()
		}
		fail(body)
	case effectkernel.Mismatched:
		body := map[string]any{"error": out.Err.Error(), "run_id": run.ID, "state": run.State}
		var ref *admission.Refusal
		if errors.As(out.Err, &ref) {
			body["error"], body["detail"] = ref.Code, ref.Detail
		}
		fail(body)
	default:
		fail(map[string]any{"error": fmt.Sprintf("%s: %v", out.Doing, out.Err), "run_id": run.ID})
	}
}

func blockedBody(out effectkernel.Outcome) map[string]any {
	run := out.Run
	body := map[string]any{"error": feedback.CodeBlockedReplay, "blocked_blind_replay": true, "run_id": run.ID, "operation_key": run.IdempotencyKey,
		"state": store.StateUncertain, "detail": out.Detail}
	if out.Probe != nil {
		body["effect"], body["probe_verdict"], body["probe_reason"] = string(out.Terms.Effect), string(out.Probe.Verdict), out.Probe.Reason
	}
	return body
}

// replay answers with the outcome of a run that is over.
func (s *toolSurface) replay(ctx context.Context, run store.RunRecord) {
	if s.derived && run.State != store.StateReconciled && feedback.RefusedBefore(run) == "" {
		asked, err := admission.ToldToAskAgain(ctx, s.p.store, run)
		if err != nil {
			s.answer = toolErrorResponse(s.reqID, map[string]any{"error": err.Error(), "run_id": run.ID})
			return
		}
		if !asked {
			s.answer = duplicateResponse(s.reqID, run)
			return
		}
	}
	defer func() {
		if marked, ok := feedback.MarkResult(s.answer.Result, run.ID); ok {
			s.answer.Result = marked
		}
	}()
	switch {
	case run.State == store.StateFailed:
		s.answer = s.p.replayFailed(s.reqID, run, s.params)
	case run.State == store.StateReconciled && run.ReconciliationDisposition != store.DispositionSucceeded:
		s.answer = toolErrorResponse(s.reqID, map[string]any{"error": "reconciled_non_succeeded", "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": run.State})
	case run.State != store.StateReconciled && json.Valid([]byte(run.TargetOutput)):
		s.answer = rpcMessage{JSONRPC: "2.0", ID: s.reqID, Result: json.RawMessage(run.TargetOutput)}
	default:
		s.answer = toolDoneResponse(s.reqID, run)
	}
}

const (
	mcpActor        = "mcp-proxy"
	downstreamActor = "downstream-mcp"
)

// toolCall sends a tools/call to the downstream server.
type toolCall struct {
	*toolSurface
	keySource string
}

// Terms implements effectkernel.Call.
func (c *toolCall) Terms(run store.RunRecord) effectkernel.Terms {
	p, tool := c.p, c.params.Name
	gp, pol, requireApproval := p.resolveToolPolicy(run.ActionName, tool)
	effect, _, retention, _ := p.effectRules(tool, run.ActionName)
	identity, operation := p.effectIdentity(tool, run.ActionName)
	t := effectkernel.Terms{
		Identity: identity, Operation: operation,
		Actor: mcpActor, Scope: "mcp:" + p.scope + ":*", Policy: pol, RequireApproval: requireApproval, Params: c.args,
		Risk:   guard.RiskRequest{Transport: "mcp", Target: p.scope, Operation: tool},
		Effect: effect, Retention: retention, TimedAbsentRetry: p.timedAbsentRetry(tool, run.ActionName),
		Guard: gp, Resource: tool, Agent: p.baseGuard.AgentID, Timeout: p.callTimeout,
		Authorized: effectkernel.Note{Summary: fmt.Sprintf("Authorized proxied MCP tool %s (scope=%s, key=%s)", tool, p.scope, run.IdempotencyKey),
			Details: map[string]any{"scope": p.scope, "tool": tool, "input_hash": run.InputHash, "key_source": c.keySource}},
		Dispatched: effectkernel.Note{Summary: fmt.Sprintf("Forwarded MCP tools/call %s to downstream server", tool), Details: map[string]any{"tool": tool}},
	}
	if d := p.driverForTool(tool, run.ActionName); d != nil {
		t.Driver = d
	}
	return t
}

// Check implements effectkernel.Call. The key of a run binds its tool and arguments.
func (c *toolCall) Check(context.Context, store.RunRecord) *admission.Refusal { return nil }

// Gate implements effectkernel.Call.
func (c *toolCall) Gate(ctx context.Context, run store.RunRecord) *admission.Refusal {
	return c.p.dispatchGate(ctx, run)
}

// Send implements effectkernel.Call. Only an answer that can be read in one way
// says what became of the call.
func (c *toolCall) Send(ctx context.Context, run store.RunRecord, _ *concurrency.FenceToken) effectkernel.Report {
	tool := c.params.Name
	said := func(state, what, summary string) effectkernel.Report {
		return effectkernel.Report{State: state, Actor: downstreamActor, Reason: summary,
			Evidence: []effectkernel.Evidence{{Type: what, Actor: downstreamActor, Note: effectkernel.Note{Summary: summary, Details: map[string]any{"tool": tool}}}}}
	}
	unknown := func(format string, a ...any) effectkernel.Report {
		return said(store.StateUncertain, proof.EventTargetReported, fmt.Sprintf(format, a...))
	}
	target := c.p.scopeTarget()
	// An error says that the call failed, not that it changed nothing: the server may
	// have stopped halfway.
	failed := func(output []byte, format string, a ...any) effectkernel.Report {
		rep := effectkernel.Report{State: store.StateFailed, Actor: downstreamActor, Output: string(output), Reason: fmt.Sprintf(format, a...)}
		if !target.AtomicErrorsFor(tool) {
			rep.State, rep.Reason = store.StateUncertain, rep.Reason+effectkernel.NotAtomic
		}
		return rep
	}

	var place *protocol.KeyPlace
	if at, ok := target.KeyPlaceFor(tool); ok {
		place = &at
	}
	call, err := protocol.CarryKey(c.line, place, run.IdempotencyKey)
	if err != nil {
		return unknown("the key could not be put into the call: %v", err)
	}
	line, err := c.send(ctx, c.reqID, call)
	if err != nil {
		return unknown("downstream MCP failure mid-call: %v", err)
	}
	c.reply = rpcMessage{}
	if err = json.Unmarshal(line, &c.reply); err == nil {
		// Another parser could read another outcome: it proves neither.
		err = protocol.CheckExactEnvelopeMembers(line)
	}
	if err != nil {
		// The reply proves no outcome, so nothing is recorded as reported.
		return effectkernel.Report{State: store.StateUncertain, Reason: fmt.Sprintf("%sinvalid JSON response from downstream MCP server: %v", protocol.AmbiguousReplyReason, err)}
	}
	if e := c.reply.Error; e != nil {
		return failed(line, jsonRPCErrorReason+"%d: %s", e.Code, e.Message)
	}
	var result map[string]any
	if err := json.Unmarshal(c.reply.Result, &result); err != nil || result == nil {
		return unknown("downstream MCP tool %s returned an empty, null, malformed or non-object result", tool)
	}
	if v, exists := result["isError"]; exists {
		isError, ok := v.(bool)
		if !ok {
			return unknown("downstream MCP tool %s returned non-boolean isError field", tool)
		}
		if isError {
			return failed(c.reply.Result, "downstream MCP tool %s returned isError=true", tool)
		}
	}
	rep := said(store.StateReported, proof.EventTargetReported, fmt.Sprintf("Downstream MCP tool %s reported success", tool))
	rep.Reason, rep.Output = "", string(c.reply.Result)
	return rep
}
