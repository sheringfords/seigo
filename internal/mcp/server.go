package mcp

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

const ProtocolVersion = "2024-11-05"

// Server implements a newline-delimited JSON-RPC 2.0 MCP server over stdio.
type Server struct {
	engine *engine.Engine
}

// NewServer constructs an MCP server backed by an Engine.
func NewServer(eng *engine.Engine) *Server {
	return &Server{engine: eng}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve reads JSON-RPC requests line-by-line from r and writes responses to w until EOF or ctx cancel.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	reader := bufio.NewReaderSize(r, 256*1024)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line, err := reader.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(line) == 0 {
					return nil
				}
			} else {
				return err
			}
		}
		if len(line) == 0 {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}

		// Notifications have no ID and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}

		resp := s.handleRequest(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"serverInfo": map[string]any{
					"name":    "seigo",
					"version": "0.6.0-dev",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": toolDefinitions(),
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		result, isErr := s.callTool(ctx, params.Name, params.Arguments)
		text, _ := json.MarshalIndent(result, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(text)},
				},
				"isError": isErr,
			},
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, bool) {
	switch name {
	case "seigo_list_actions":
		names := s.engine.Config.SortedActionNames()
		actions := make([]map[string]any, 0, len(names))
		for _, n := range names {
			a := s.engine.Config.Actions[n]
			actions = append(actions, map[string]any{
				"name":             n,
				"description":      a.Description,
				"timeout":          cmp.Or(a.AttemptTimeout, a.Timeout),
				"require_approval": a.RequireApproval,
				"required_inputs":  a.RequiredInputs,
				"has_verify_cmd":   a.VerifyCmd != "",
			})
		}
		return map[string]any{"actions": actions}, false

	case "seigo_run_action":
		var args struct {
			Action         string            `json:"action"`
			IdempotencyKey string            `json:"idempotency_key"`
			Inputs         map[string]string `json:"inputs"`
			Approve        bool              `json:"approve"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return map[string]any{"error": "invalid arguments: " + err.Error()}, true
		}
		if args.Approve {
			return map[string]any{"error": "approval requires the operator CLI"}, true
		}
		res, err := s.engine.Run(ctx, engine.RunRequest{
			ActionName:     args.Action,
			IdempotencyKey: args.IdempotencyKey,
			Inputs:         args.Inputs,
			Actor:          "mcp-agent",
		})
		if err != nil {
			payload := map[string]any{"error": err.Error()}
			if res != nil {
				payload["run_id"] = res.Run.ID
				payload["state"] = res.Run.State
				payload["blocked_blind_replay"] = res.BlockedBlindReplay
			}
			return payload, true
		}
		output, encoding := store.EncodeOutput(res.Run.TargetOutput)
		answer := map[string]any{
			"run_id":            res.Run.ID,
			"action":            res.Run.ActionName,
			"idempotency_key":   res.Run.IdempotencyKey,
			"state":             res.Run.State,
			"deduplicated":      res.Deduplicated,
			"duplicate":         res.Duplicate,
			"awaiting_approval": res.AwaitingApproval,
			"exit_code":         res.Run.ExitCode,
			"target_output":     output,
			"verify_output":     res.Run.VerifyOutput,
			"error_summary":     res.Run.ErrorSummary,
			"disposition":       res.Run.ReconciliationDisposition,
		}
		if encoding != "" {
			answer["target_output_encoding"] = encoding
		}
		if res.RecordWarning != nil {
			answer["settlement_warning"] = protocol.NotRecorded
		}
		if res.Duplicate {
			answer["error"], answer["duplicate_of"] = feedback.CodeDuplicateCall, res.Run.ID
		}
		return answer, !res.Succeeded() || res.Duplicate

	case "seigo_get_run":
		var args struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return map[string]any{"error": "invalid arguments: " + err.Error()}, true
		}
		run, err := s.engine.GetRun(ctx, args.RunID)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		output, encoding := store.EncodeOutput(run.TargetOutput)
		answer := map[string]any{
			"run_id":                     run.ID,
			"action":                     run.ActionName,
			"idempotency_key":            run.IdempotencyKey,
			"state":                      run.State,
			"exit_code":                  run.ExitCode,
			"target_output":              output,
			"verify_output":              run.VerifyOutput,
			"error_summary":              run.ErrorSummary,
			"reconciliation_disposition": run.ReconciliationDisposition,
			"reconciliation_reason":      run.ReconciliationReason,
			"reconciliation_actor":       run.ReconciliationActor,
			"created_at":                 run.CreatedAt,
			"updated_at":                 run.UpdatedAt,
		}
		if encoding != "" {
			answer["target_output_encoding"] = encoding
		}
		return answer, false

	case "seigo_get_proof":
		var args struct {
			RunID  string `json:"run_id"`
			Format string `json:"format"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return map[string]any{"error": "invalid arguments: " + err.Error()}, true
		}
		bundle, err := s.engine.BuildProof(ctx, args.RunID)
		if err != nil {
			return map[string]any{"error": err.Error()}, true
		}
		switch args.Format {
		case "markdown":
			return map[string]any{"format": "markdown", "proof": proof.FormatMarkdown(*bundle)}, false
		case "terminal":
			return map[string]any{"format": "terminal", "proof": proof.FormatTerminal(*bundle)}, false
		case "", "json":
			return bundle, false
		default:
			return map[string]any{"error": errors.New("unsupported format: " + args.Format).Error()}, true
		}

	default:
		return map[string]any{"error": fmt.Sprintf("unknown tool: %s", name)}, true
	}
}

func toolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "seigo_list_actions",
			"description": "List all configured consequential actions in seigo.yaml.",
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			"name":        "seigo_run_action",
			"description": "Request a durable, idempotent Run of a configured Seigo Action. Blind replay is blocked if a Run is in UNCERTAIN state.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"description": "Name of the action defined in seigo.yaml (e.g. deploy.staging, migrate.database).",
					},
					"idempotency_key": map[string]any{
						"type":        "string",
						"description": "Name of this one intent. The same key never runs twice, so use the same one to ask again and a new one for a new effect. Only an action with effect_identity can do without.",
					},
					"inputs": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
						"description":          "Key-value inputs for the action command template.",
					},
				},
				"required": []string{"action"},
			},
		},
		{
			"name":        "seigo_get_run",
			"description": "Inspect the durable state and outputs of an Seigo Run by run_id.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string"},
				},
				"required": []string{"run_id"},
			},
		},
		{
			"name":        "seigo_get_proof",
			"description": "Retrieve the Ed25519-signed, hash-linked Proof for a Run (json, markdown PR card, or terminal).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string"},
					"format": map[string]any{
						"type": "string",
						"enum": []string{"json", "markdown", "terminal"},
					},
				},
				"required": []string{"run_id"},
			},
		},
	}
}
