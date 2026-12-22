package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// Semantic snapshot isolation (Phase B item 1, "BEGIN AI TRANSACTION").
//
// At admission a run pins three digests of the world it was planned
// against:
//
//   - policy_rev: the target's decision-relevant configuration (policy,
//     require_approval, effect classes, read-only routes, guards, IFC);
//   - tool_schema_hash: the target's tool contract (base URL, secret
//     reference names, effect and dedupe retention of the tool) plus, for an
//     MCP tool, the downstream definition last seen in a tools/list that
//     passed through Seigo ("absent" when the tool has vanished from it);
//   - memory_epoch_watermark: the session, branch and epoch the run was
//     admitted in (recorded, not compared: epoch staleness is enforced by
//     the checkpoint tracker and the abandonment ledger).
//
// Before approval and before every dispatch the policy revision and tool
// schema hash are recomputed from the configuration and observations in
// force; any difference fails closed with 409
// semantic-snapshot-drift, a signed event, and no dispatch. Runs written
// before migration v8 carry no snapshot and are not checked.

const (
	problemTypeSemanticSnapshotDrift = "https://seigo.dev/problems/semantic-snapshot-drift"
	// EventSemanticSnapshotDrift records a refused approval or dispatch.
	EventSemanticSnapshotDrift = "semantic_snapshot_drift"
	mcpToolSchemaNamespace     = "mcp_tool_schemas"
	toolAbsent                 = "absent"
)

type semanticSnapshot struct {
	V                    int    `json:"v"`
	PolicyRev            string `json:"policy_rev"`
	ToolSchemaHash       string `json:"tool_schema_hash"`
	MemoryEpochWatermark string `json:"memory_epoch_watermark,omitempty"`
}

func digest(prefix string, v any) string {
	raw, err := json.Marshal(v)
	if err == nil {
		if canon, jerr := protocol.JCS(raw); jerr == nil {
			raw = canon
		}
	}
	sum := sha256.Sum256(raw)
	return prefix + hex.EncodeToString(sum[:])
}

func policyRevision(target config.TargetConfig) string {
	return digest("pr1:", map[string]any{
		"policy":           target.Policy,
		"require_approval": target.RequireApproval,
		"effect":           target.Effect,
		"tool_effects":     target.ToolEffects,
		"read_only_routes": target.ReadOnlyRoutes,
		"guards":           target.Guards,
		"ifc":              target.IFC,
	})
}

func (s *Server) toolSchemaHash(ctx context.Context, targetName string, target config.TargetConfig, tool string, isMCP bool) (string, error) {
	refs := make([]string, 0, len(target.SecretRefs))
	for _, r := range target.SecretRefs {
		refs = append(refs, r.Name)
	}
	sort.Strings(refs)
	contract := map[string]any{
		"transport":   "http",
		"base_url":    target.BaseURL,
		"secret_refs": refs,
		"dedupe":      target.DedupeRetention,
	}
	if isMCP {
		contract["transport"] = "mcp"
		contract["tool"] = tool
		contract["tool_dedupe"] = target.ToolDedupeRetention[tool]
		observed, err := s.observedToolDefinition(ctx, targetName, tool)
		if err != nil {
			return "", err
		}
		contract["downstream_definition"] = observed
	}
	return digest("ts1:", contract), nil
}

// observedToolDefinition returns the digest of tool's definition in the
// last tools/list seen for targetName, toolAbsent when that list lacked the
// tool, or "" when no tools/list has been observed.
func (s *Server) observedToolDefinition(ctx context.Context, targetName, tool string) (string, error) {
	raw, ok, err := s.store.GetKV(ctx, mcpToolSchemaNamespace, targetName)
	if err != nil || !ok {
		return "", err
	}
	var defs map[string]string
	if err := json.Unmarshal(raw, &defs); err != nil {
		return "", err
	}
	if d, ok := defs[tool]; ok {
		return d, nil
	}
	return toolAbsent, nil
}

// errToolsListUnobservable: a successful tools/list response from which the
// tool definitions cannot be read without ambiguity.
var errToolsListUnobservable = errors.New("the target's tools/list response cannot be observed")

// recordToolsList stores the per-tool definition digests of a tools/list
// response (JSON or SSE framed) that passed through /mcp/<target>. A JSON-RPC
// error response defines no tools and records nothing. Any other response
// that cannot be read, and any storage failure, is an error: the caller must
// not hand the client a list that was not recorded.
//
// Only a complete, unpaginated list (no request cursor, no nextCursor)
// replaces the stored set and so can mark a tool absent; a page of a
// paginated list only adds or updates definitions.
func (s *Server) recordToolsList(ctx context.Context, targetName string, request []byte, contentType string, body []byte) error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", errToolsListUnobservable, why) }
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Cursor *string `json:"cursor"`
		} `json:"params"`
	}
	if err := json.Unmarshal(request, &req); err != nil {
		return bad("unreadable request")
	}
	msgs, ok := protocol.MCPMessages(contentType, body)
	if !ok {
		return bad("not a JSON-RPC message")
	}
	var reply *protocol.MCPMessage
	for i := range msgs {
		// The client's parser must read the list exactly as this one does.
		if err := msgs[i].CheckUnambiguous(); err != nil {
			return bad(err.Error())
		}
		if msgs[i].Method != "" || protocol.MCPIDKey(msgs[i].ID) != protocol.MCPIDKey(req.ID) {
			continue
		}
		if reply != nil {
			return bad("more than one response to the request")
		}
		reply = &msgs[i]
	}
	if reply == nil {
		return bad("no response to the request")
	}
	if len(reply.Error) > 0 && len(reply.Result) == 0 {
		return nil
	}
	var result struct {
		Tools      []json.RawMessage `json:"tools"`
		NextCursor *string           `json:"nextCursor"`
	}
	if err := json.Unmarshal(reply.Result, &result); err != nil || result.Tools == nil {
		return bad("no tools array")
	}
	if err := protocol.CheckExactKeys(reply.Result, "tools", "nextCursor"); err != nil {
		return bad(err.Error())
	}
	complete := req.Params.Cursor == nil && (result.NextCursor == nil || *result.NextCursor == "")
	defs := map[string]string{}
	for _, raw := range result.Tools {
		var t struct {
			Name string `json:"name"`
		}
		var v any
		if json.Unmarshal(raw, &t) != nil || t.Name == "" || json.Unmarshal(raw, &v) != nil {
			return bad("a tool without a name")
		}
		if _, dup := defs[t.Name]; dup {
			return bad("tool " + strconv.Quote(t.Name) + " is defined twice")
		}
		if err := protocol.CheckExactKeys(raw, "name"); err != nil {
			return bad(err.Error())
		}
		defs[t.Name] = digest("td1:", v)
	}
	return s.store.UpdateKV(ctx, mcpToolSchemaNamespace, targetName, func(cur []byte, exists bool) ([]byte, error) {
		merged := defs
		if !complete && exists {
			prev := map[string]string{}
			if err := json.Unmarshal(cur, &prev); err != nil {
				return nil, fmt.Errorf("stored tool definitions are corrupt: %w", err)
			}
			for k, v := range defs {
				prev[k] = v
			}
			merged = prev
		}
		return json.Marshal(merged)
	})
}

// admissionSnapshot computes the snapshot pinned on a new proxy run.
func (s *Server) admissionSnapshot(ctx context.Context, targetName string, target config.TargetConfig, tool string, isMCP bool, gc *guardContext) (string, error) {
	ts, err := s.toolSchemaHash(ctx, targetName, target, tool, isMCP)
	if err != nil {
		return "", err
	}
	snap := semanticSnapshot{V: 1, PolicyRev: policyRevision(target), ToolSchemaHash: ts}
	if gc != nil && gc.req.SessionID != "" {
		snap.MemoryEpochWatermark = fmt.Sprintf("%s@%s:%d", gc.req.SessionID, gc.req.BranchID, gc.req.Epoch)
	}
	raw, err := json.Marshal(snap)
	return string(raw), err
}

type snapshotDriftError struct {
	Pinned, Current semanticSnapshot
	Fields          []string
}

func (e *snapshotDriftError) Error() string {
	return fmt.Sprintf("semantic snapshot drift: %v changed since admission", e.Fields)
}

// checkSnapshot recomputes the run's snapshot under the configuration and
// observations in force. Legacy runs (no snapshot) pass.
func (s *Server) checkSnapshot(ctx context.Context, run store.RunRecord) error {
	if run.SemanticSnapshot == "" {
		return nil
	}
	var pinned semanticSnapshot
	if err := json.Unmarshal([]byte(run.SemanticSnapshot), &pinned); err != nil || pinned.V != 1 {
		return &snapshotDriftError{Pinned: pinned, Fields: []string{"unreadable snapshot"}}
	}
	targetName := run.Inputs["_seigo_target"]
	target, ok := s.cfg.Targets[targetName]
	if !ok {
		return &snapshotDriftError{Pinned: pinned, Fields: []string{"target removed"}}
	}
	isMCP := run.Inputs["_seigo_is_mcp"] == "true"
	ts, err := s.toolSchemaHash(ctx, targetName, target, run.Inputs["tool"], isMCP)
	if err != nil {
		return err
	}
	cur := semanticSnapshot{V: 1, PolicyRev: policyRevision(target), ToolSchemaHash: ts, MemoryEpochWatermark: pinned.MemoryEpochWatermark}
	var fields []string
	if cur.PolicyRev != pinned.PolicyRev {
		fields = append(fields, "policy_rev")
	}
	if cur.ToolSchemaHash != pinned.ToolSchemaHash {
		fields = append(fields, "tool_schema_hash")
	}
	if len(fields) > 0 {
		return &snapshotDriftError{Pinned: pinned, Current: cur, Fields: fields}
	}
	return nil
}

func (s *Server) recordSnapshotDrift(ctx context.Context, run store.RunRecord, actor string, d *snapshotDriftError) {
	_, _ = s.store.AppendEvent(ctx, s.identity, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: EventSemanticSnapshotDrift, TimestampUTC: s.nowUTC(), Actor: actor,
		Summary: d.Error() + "; not dispatched",
		Details: map[string]any{
			"fields":                  d.Fields,
			"pinned_policy_rev":       d.Pinned.PolicyRev,
			"current_policy_rev":      d.Current.PolicyRev,
			"pinned_tool_schema_hash": d.Pinned.ToolSchemaHash,
			"current_tool_schema":     d.Current.ToolSchemaHash,
		},
	})
}

func writeSnapshotDrift(w http.ResponseWriter, run store.RunRecord, d *snapshotDriftError) {
	writeProblem(w, http.StatusConflict, problemTypeSemanticSnapshotDrift, "Semantic Snapshot Drift",
		d.Error()+"; re-submit the operation under the current configuration", map[string]any{
			"error": "semantic_snapshot_drift", "run_id": run.ID, "fields": d.Fields,
		})
}

// asDrift extracts a snapshot drift from err.
func asDrift(err error) (*snapshotDriftError, bool) {
	var d *snapshotDriftError
	ok := errors.As(err, &d)
	return d, ok
}
