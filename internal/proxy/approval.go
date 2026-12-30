package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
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
	if errors.Is(err, guard.ErrQueueShed) { // also an ErrResourceConflict
		code = feedback.CodeOverloaded
	}
	return toolErrorResponse(reqID, map[string]any{"error": code, "detail": err.Error(), "run_id": runID})
}

func heldResponse(reqID json.RawMessage, run store.RunRecord, body map[string]any) rpcMessage {
	body["approval_required"], body["state"], body["run_id"], body["operation_key"] = true, run.State, run.ID, run.IdempotencyKey
	return toolErrorResponse(reqID, body)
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
func (p *Proxy) gateNewCall(ctx context.Context, reqID json.RawMessage, params toolCallParams, previous *store.RunRecord) *rpcMessage {
	fail := func(body map[string]any) *rpcMessage {
		m := toolErrorResponse(reqID, body)
		return &m
	}
	gone, err := admission.ToolVanished(ctx, p.store, admission.StdioTarget(p.scope), params.Name)
	if err != nil {
		return fail(map[string]any{"error": err.Error()})
	}
	if gone {
		return fail(map[string]any{"error": feedback.CodeUnknownTool})
	}
	if params.occurrence <= 1 {
		return nil
	}
	if previous != nil {
		if err := p.kernel().Recover(ctx, previous); err != nil {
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

// duplicateResponse answers a call without a key of its own whose equal was made
// already. The caller may mean a second effect, so it does not get the old answer as if
// it were the answer to this call.
func duplicateResponse(id json.RawMessage, run store.RunRecord) rpcMessage {
	extra := ""
	if run.TargetOutput != "" {
		extra = "The target answered then: " + run.TargetOutput
	}
	e := feedback.Read(409, run.State, map[string]any{"error": feedback.CodeDuplicateCall, "duplicate_of": run.ID, "run_id": run.ID, "operation_key": run.IdempotencyKey})
	return rpcMessage{JSONRPC: "2.0", ID: id, Result: e.ToolResult(extra)}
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
