// Package admission holds the admission guarantees that every tool transport
// of Seigo shares: the semantic snapshot a run is pinned to, and the binding
// of a run to a checkpoint epoch, its abandonment ledger and its resource
// frontier. The REST, HTTP-MCP and stdio-MCP proxies call the same code.
package admission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/sheringfords/seigo/internal/canonjson"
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
	// EventSemanticSnapshotDrift records a refused approval or dispatch.
	EventSemanticSnapshotDrift = "semantic_snapshot_drift"
	// ToolSchemaNamespace holds the observed tool definitions per target.
	ToolSchemaNamespace = "mcp_tool_schemas"
	toolAbsent          = "absent"
)

// Snapshot is the semantic snapshot pinned on a run at admission.
type Snapshot struct {
	V int `json:"v"`
	// Transport is "stdio" for a run of the stdio proxy and empty otherwise.
	Transport            string `json:"transport,omitempty"`
	PolicyRev            string `json:"policy_rev"`
	ToolSchemaHash       string `json:"tool_schema_hash"`
	MemoryEpochWatermark string `json:"memory_epoch_watermark,omitempty"`
}

// Watermark renders the session, branch and epoch of an admission.
func Watermark(session, branch string, ep uint64) string {
	if session == "" {
		return ""
	}
	return fmt.Sprintf("%s@%s:%d", session, branch, ep)
}

// Encode is the stored form of the snapshot.
func (s Snapshot) Encode() (string, error) {
	raw, err := json.Marshal(s)
	return string(raw), err
}

// DecodeSnapshot reads a stored snapshot. One that this version cannot read
// is a drift: nothing shows that the run's world is unchanged.
func DecodeSnapshot(raw string) (Snapshot, error) {
	var pinned Snapshot
	if err := json.Unmarshal([]byte(raw), &pinned); err != nil || pinned.V != 1 {
		return pinned, &DriftError{Pinned: pinned, Fields: []string{"unreadable snapshot"}}
	}
	return pinned, nil
}

// DriftError refuses an approval or dispatch whose pinned snapshot differs
// from the configuration and observations in force.
type DriftError struct {
	Pinned, Current Snapshot
	Fields          []string
}

func (e *DriftError) Error() string {
	return fmt.Sprintf("semantic snapshot drift: %v changed since admission", e.Fields)
}

// AsDrift extracts a snapshot drift from err.
func AsDrift(err error) (*DriftError, bool) {
	var d *DriftError
	ok := errors.As(err, &d)
	return d, ok
}

// Compare returns a DriftError when cur differs from pinned.
func Compare(pinned, cur Snapshot) error {
	var fields []string
	if cur.PolicyRev != pinned.PolicyRev {
		fields = append(fields, "policy_rev")
	}
	if cur.ToolSchemaHash != pinned.ToolSchemaHash {
		fields = append(fields, "tool_schema_hash")
	}
	if len(fields) > 0 {
		return &DriftError{Pinned: pinned, Current: cur, Fields: fields}
	}
	return nil
}

// RecordDrift appends the signed event of a drift refusal.
func RecordDrift(ctx context.Context, be store.Backend, id *proof.Identity, now string, run store.RunRecord, actor string, d *DriftError) {
	store.RecordAudit(ctx, be, id, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: EventSemanticSnapshotDrift, TimestampUTC: now, Actor: actor,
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

// Digest is prefix plus the SHA-256 of v's canonical JSON.
func Digest(prefix string, v any) string {
	raw, err := json.Marshal(v)
	if err == nil {
		if canon, jerr := protocol.JCS(raw); jerr == nil {
			raw = canon
		}
	}
	sum := sha256.Sum256(raw)
	return prefix + hex.EncodeToString(sum[:])
}

// PolicyRevision digests the decision-relevant configuration of a target.
func PolicyRevision(target config.TargetConfig) string {
	rev := map[string]any{
		"policy":           target.Policy,
		"require_approval": target.RequireApproval,
		"effect":           target.Effect,
		"tool_effects":     target.ToolEffects,
		"read_only_routes": target.ReadOnlyRoutes,
		"guards":           target.Guards,
		"ifc":              target.IFC,
	}
	// Only where they are in force, so that no revision of a version 1 target
	// changes with an upgrade.
	if target.AllowRoutes != nil {
		rev["allow_routes"] = target.AllowRoutes
	}
	if target.AllowTools != nil {
		rev["allow_tools"] = target.AllowTools
	}
	if len(target.EffectIdentity)+len(target.ToolEffectIdentity)+len(target.RouteEffectIdentity) > 0 {
		rev["effect_identity"] = []any{target.EffectIdentity, target.ToolEffectIdentity, target.RouteEffectIdentity, target.EffectIdentityWindow}
	}
	if target.AtomicErrors || len(target.ToolAtomicErrors) > 0 {
		rev["atomic_errors"] = []any{target.AtomicErrors, target.ToolAtomicErrors}
	}
	if target.MCPIdempotency != nil {
		rev["mcp_idempotency"] = target.MCPIdempotency
	}
	return Digest("pr1:", rev)
}

// ObservedToolDefinition returns the digest of tool's definition in the
// last tools/list seen for targetName, toolAbsent when that list lacked the
// tool, or "" when no tools/list has been observed.
func ObservedToolDefinition(ctx context.Context, be store.Backend, targetName, tool string) (string, error) {
	st, err := ReadManifest(ctx, be, targetName)
	if err != nil {
		return "", err
	}
	if st.Approved != nil {
		if _, err := checkManifestState(st, tool, ""); err != nil {
			return "", err
		}
		return canonicalDigest("td1:", st.Approved.Tools[tool])
	}
	raw, ok, err := be.GetKV(ctx, ToolSchemaNamespace, targetName)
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

// ToolVanished reports that the last complete tools/list of the target did not
// have the tool. It is false when no list has been seen.
func ToolVanished(ctx context.Context, be store.Backend, targetName, tool string) (bool, error) {
	d, err := ObservedToolDefinition(ctx, be, targetName, tool)
	return d == toolAbsent, err
}

// ErrToolsListUnobservable: a successful tools/list response from which the
// tool definitions cannot be read without ambiguity.
var ErrToolsListUnobservable = errors.New("the target's tools/list response cannot be observed")

// RecordToolsList stores the per-tool definition digests of a tools/list
// response (JSON or SSE framed) that passed through a proxy. targetName is the
// HTTP target, or StdioTarget(scope). A JSON-RPC error response defines no
// tools and records nothing. Any other response that cannot be read, and any
// storage failure, is an error: the caller must not hand the client a list
// that was not recorded.
//
// Only a complete, unpaginated list (no request cursor, no nextCursor)
// replaces the stored set and so can mark a tool absent; a page of a
// paginated list only adds or updates definitions.
func RecordToolsList(ctx context.Context, be store.Backend, targetName string, request []byte, contentType string, body []byte, identities ...*proof.Identity) error {
	bad := func(why string) error { return fmt.Errorf("%w: %s", ErrToolsListUnobservable, why) }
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
	tools := map[string]json.RawMessage{}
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
		canonical, err := canonjson.JCS(raw)
		if err != nil {
			return bad("invalid tool definition")
		}
		tools[t.Name] = canonical
		defs[t.Name] = Digest("td1:", v)
	}
	var id *proof.Identity
	if len(identities) > 0 {
		id = identities[0]
	}
	manifestErr := recordManifest(ctx, be, id, targetName, tools, complete)
	if manifestErr != nil {
		return manifestErr
	}
	return be.UpdateKV(ctx, ToolSchemaNamespace, targetName, func(cur []byte, exists bool) ([]byte, error) {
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

// StdioTarget is the name under which the tool definitions observed by the
// stdio proxies of one scope are kept, apart from those of an HTTP target of
// the same name.
func StdioTarget(scope string) string { return "stdio:" + scope }
