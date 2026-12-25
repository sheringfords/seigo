package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

func (p *Proxy) disclosure() string {
	if p.cfg != nil {
		return p.cfg.Targets[p.scope].Disclosure()
	}
	return config.DiscloseClass
}

// denied answers a call that the policy refused. summary is what is stored with
// the run, so a repeated call gets the same answer.
func (p *Proxy) denied(reqID json.RawMessage, runID, summary string, pol *config.PolicyConfig, params map[string]any) rpcMessage {
	body := feedback.Denied(p.disclosure(), p.scope, summary, pol, params)
	body["run_id"] = runID
	return toolErrorResponse(reqID, body)
}

func guardRefusal(reqID json.RawMessage, err error, runID string) rpcMessage {
	code := "invalid_guard_input"
	for _, e := range []error{guard.ErrQuarantined, guard.ErrLeaseDenied, guard.ErrEpochRejected, guard.ErrResourceConflict} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	return toolErrorResponse(reqID, map[string]any{"error": code, "detail": err.Error(), "run_id": runID})
}

// hold parks a run until a person approves it.
func (p *Proxy) hold(ctx context.Context, reqID json.RawMessage, run store.RunRecord, pol *config.PolicyConfig, res policy.Result) rpcMessage {
	ok, err := p.store.TransitionRunState(ctx, run.ID, run.State, engine.StateAwaitingApproval, "", nowUTC())
	if err == nil && !ok {
		return toolErrorResponse(reqID, map[string]any{"error": "operation_conflict", "run_id": run.ID})
	}
	if err == nil {
		_, err = p.store.AppendEvent(ctx, p.identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: proof.EventApprovalRequested, TimestampUTC: nowUTC(), Actor: "mcp-proxy",
			Summary: fmt.Sprintf("Approval required (%s)", res.Reason),
		})
	}
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist awaiting_approval: %v", err), "run_id": run.ID})
	}
	var rules []string
	if pol != nil {
		rules = pol.RequireApprovalIf
	}
	run.State = engine.StateAwaitingApproval
	return heldResponse(reqID, run, feedback.Rule(p.disclosure(), p.scope, "approve", res.MatchedRule, rules))
}

func heldResponse(reqID json.RawMessage, run store.RunRecord, body map[string]any) rpcMessage {
	body["approval_required"], body["state"], body["run_id"], body["operation_key"] = true, run.State, run.ID, run.IdempotencyKey
	return toolErrorResponse(reqID, body)
}

// resumeHeld answers a repeated call whose run waits for approval. If a person
// has approved it, every check but the one that asked for the approval is made
// again, and the call is sent.
func (p *Proxy) resumeHeld(
	ctx context.Context,
	reqID json.RawMessage,
	run store.RunRecord,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
) rpcMessage {
	approved, err := admission.LocallyApproved(ctx, p.store, p.identity, run)
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": err.Error(), "run_id": run.ID, "state": run.State})
	}
	if !approved {
		return heldResponse(reqID, run, map[string]any{})
	}
	gp, localPol, _ := p.resolveToolPolicy(run.ActionName, params.Name)
	req := guard.RestoreFromRun(run, params.Name, p.ownerID)
	if req.AgentID == "" {
		req.AgentID = p.baseGuard.AgentID
	}
	req.MinLockTTL = p.callTimeout + 30*time.Second
	if err := p.guards.CheckIdentityAndEpoch(req, gp); err != nil {
		return guardRefusal(reqID, err, run.ID)
	}
	args, err := policy.ParamsFromJSONStrict(params.Arguments)
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()})
	}
	// An approval satisfies the need for one. It never overrides a deny rule that
	// holds now.
	if _, err := policy.EvaluateDeny(localPol, args); err != nil {
		reason := "policy denied at approval time: " + err.Error()
		if _, tErr := p.store.TransitionRunState(ctx, run.ID, engine.StateAwaitingApproval, engine.StateFailed, reason, nowUTC()); tErr != nil {
			return toolErrorResponse(reqID, map[string]any{"error": tErr.Error(), "run_id": run.ID})
		}
		return p.denied(reqID, run.ID, reason, localPol, args)
	}
	fenceTok, refund, err := p.guards.CheckExecutionWithRefund(req, gp, args)
	if err != nil {
		return guardRefusal(reqID, err, run.ID)
	}
	leaseExp := time.Now().UTC().Add(p.callTimeout + 30*time.Second).Format(time.RFC3339Nano)
	p.markActive(run.ID)
	defer p.unmarkActive(run.ID)
	// No circuit limit: the person decided about this one call.
	gen, claimed, err := p.store.ClaimDispatchLease(ctx, run.ID, engine.StateAwaitingApproval, p.ownerID, leaseExp, nowUTC())
	if err != nil || !claimed {
		p.guards.AbortFence(fenceTok)
		if rErr := refund(); rErr != nil && err == nil {
			err = rErr
		}
		if err != nil {
			return toolErrorResponse(reqID, map[string]any{"error": err.Error(), "run_id": run.ID})
		}
		return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInFlight, "run_id": run.ID})
	}
	_ = p.guards.RecordProvenance(run.ID, req)
	run.State, run.DispatchPID, run.DispatchOwner = engine.StateDispatched, os.Getpid(), p.ownerID
	run.DispatchGeneration, run.LeaseExpiresAt = gen, leaseExp
	return p.forwardClaimedCall(ctx, reqID, run, params, rawLine, roundTrip, fenceTok)
}

const jsonRPCErrorReason = "downstream MCP returned JSON-RPC error "

// replayFailed answers a repeated call whose run is FAILED: with the refusal, if
// it was never sent, and otherwise with what the target answered.
func (p *Proxy) replayFailed(reqID json.RawMessage, run store.RunRecord, params toolCallParams) rpcMessage {
	if code := feedback.RefusedBefore(run); code != "" {
		if code != feedback.CodePolicyDenied {
			return toolErrorResponse(reqID, map[string]any{"error": code, "run_id": run.ID})
		}
		_, localPol, _ := p.resolveToolPolicy(run.ActionName, params.Name)
		args, _ := policy.ParamsFromJSONStrict(params.Arguments)
		return p.denied(reqID, run.ID, run.ErrorSummary, localPol, args)
	}
	if out := []byte(run.TargetOutput); json.Valid(out) {
		if !strings.HasPrefix(run.ErrorSummary, jsonRPCErrorReason) {
			return rpcMessage{JSONRPC: "2.0", ID: reqID, Result: out}
		}
		var msg rpcMessage
		if json.Unmarshal(out, &msg) == nil && msg.Error != nil {
			return rpcMessage{JSONRPC: "2.0", ID: reqID, Error: msg.Error}
		}
	}
	return toolErrorResponse(reqID, map[string]any{"error": "operation_failed", "run_id": run.ID})
}

// gateNewCall refuses a call that must not become a new run: a tool that the
// downstream server does not have, or a repeated intent whose previous
// occurrence is not settled.
func (p *Proxy) gateNewCall(ctx context.Context, reqID json.RawMessage, in protocol.KeyInput) *rpcMessage {
	fail := func(body map[string]any) *rpcMessage {
		m := toolErrorResponse(reqID, body)
		return &m
	}
	gone, err := admission.ToolVanished(ctx, p.store, admission.StdioTarget(p.scope), in.Tool)
	if err != nil {
		return fail(map[string]any{"error": err.Error()})
	}
	if gone {
		return fail(map[string]any{"error": feedback.CodeUnknownTool})
	}
	if in.Occurrence <= 1 {
		return nil
	}
	in.Occurrence--
	previousKey, err := protocol.ResolveKey(ctx, in, p.runExists)
	if err != nil {
		return fail(map[string]any{"error": err.Error()})
	}
	previous, err := p.store.GetRunByIdempotencyKey(ctx, previousKey.Key)
	if errors.Is(err, store.ErrNotFound) {
		previous = nil
	} else if err != nil {
		return fail(map[string]any{"error": err.Error()})
	}
	if previous != nil {
		if err := p.recoverIfStaleDispatched(ctx, previous); err != nil {
			return fail(map[string]any{"error": err.Error()})
		}
	}
	if body := feedback.OpenOccurrence(previous); body != nil {
		return fail(body)
	}
	return nil
}

// rpcFault is a JSON-RPC error. A message whose id could not be read is answered
// with a null id, as JSON-RPC requires.
func rpcFault(id json.RawMessage, code int, message string) rpcMessage {
	if len(id) == 0 {
		id = feedback.NullID
	}
	return rpcMessage{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

// toolErrorResponse answers a tools/call in Seigo's name. An "error" that is not
// a stable code is a cause for the log and never repeated to the agent.
func toolErrorResponse(id json.RawMessage, payload map[string]any) rpcMessage {
	const internalError = 500
	return rpcMessage{JSONRPC: "2.0", ID: id, Result: feedback.Read(internalError, "", payload).ToolResult("")}
}

// toolDoneResponse says that a call was already done, with what is known of its
// result.
func toolDoneResponse(id json.RawMessage, run store.RunRecord) rpcMessage {
	extra := ""
	if run.TargetOutput != "" {
		extra = "The target answered: " + run.TargetOutput
	}
	e := feedback.Read(200, run.State, map[string]any{"run_id": run.ID, "operation_key": run.IdempotencyKey})
	return rpcMessage{JSONRPC: "2.0", ID: id, Result: e.ToolResult(extra)}
}
