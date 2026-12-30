package proxy

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// The stdio proxy pins every run to a semantic snapshot and to its checkpoint
// epoch, and checks both again right before the call is sent, with the code
// the HTTP routes use (internal/admission).

// intent finds the operation key of a call. derived says that the caller chose none, so
// that an equal call may be a new intent.
func (p *Proxy) intent(ctx context.Context, params toolCallParams, id config.EffectIdentity) (_ admission.Intent, derived bool, err error) {
	in := protocol.KeyInput{Principal: p.principal, Target: "mcp:" + p.scope, Tool: params.Name, Arguments: params.Arguments, LegacyScope: p.scope}
	for _, key := range params.keys {
		key = strings.TrimSpace(key)
		if in.ExplicitKey != "" && key != in.ExplicitKey {
			return admission.Intent{}, false, fmt.Errorf("%w: the call has two different keys", protocol.ErrInvalidKeyInput)
		}
		in.ExplicitKey = key
	}
	if in.ExplicitKey != "" {
		if params.occurrence > 1 {
			return admission.Intent{}, false, errKeyAndOccurrence
		}
		key, err := protocol.CanonicalKey(in)
		if err != nil {
			return admission.Intent{}, false, err
		}
		run, err := p.store.GetRunByIdempotencyKey(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			run, err = nil, nil
		}
		return admission.Intent{Key: key, Run: run}, false, err
	}
	// The same derived key as on the HTTP-MCP route. A run admitted under the key of a
	// version before v0.8 is still found.
	keys := func(scope, occurrence int) ([]string, error) {
		in := in
		in.Scope, in.Occurrence = scope, occurrence
		key, err := protocol.CanonicalKey(in)
		if err != nil {
			return nil, err
		}
		legacy, err := protocol.LegacyKeys(in)
		return append([]string{key}, legacy...), err
	}
	first, err := keys(1, 1)
	if err != nil {
		return admission.Intent{}, true, err
	}
	found, err := admission.ResolveIntent(ctx, p.store, p.now(), admission.DerivedCall{Name: first[0], Keys: keys, Occurrence: params.occurrence, Identity: id})
	return found, true, err
}

// sameCall reports whether run was made for the arguments of this call. A key that the
// caller chose does not say so.
func (p *Proxy) sameCall(params toolCallParams, run store.RunRecord) bool {
	key := func(args string) (string, error) {
		return protocol.CanonicalKey(protocol.KeyInput{Principal: p.principal, Target: "mcp:" + p.scope, Tool: params.Name, Arguments: []byte(args)})
	}
	now, err := key(string(params.Arguments))
	if err != nil {
		return false
	}
	then, err := key(run.Inputs["arguments"])
	return err == nil && now == then
}

// errKeyAndOccurrence refuses a call that names its intent and numbers it as well.
var errKeyAndOccurrence = errors.New("a call with a key has no occurrence")

// currentSnapshot digests what decides a call of the tool now: the operator's
// policy for it, and the downstream server and tool definition behind it.
func (p *Proxy) currentSnapshot(ctx context.Context, tool, actionName string) (admission.Snapshot, error) {
	digest, err := admission.CheckManifest(ctx, p.store, admission.StdioTarget(p.scope), tool, "")
	if err != nil {
		if errors.Is(err, admission.ErrManifestDrift) {
			return admission.Snapshot{}, &admission.DriftError{Fields: []string{"tool_manifest_digest"}}
		}
		return admission.Snapshot{}, err
	}
	pol := map[string]any{"read_only_tool": p.explicitRO[tool], "mutating_tool": p.explicitMut[tool]}
	if p.policyDefault != "" {
		pol["policy_default"] = p.policyDefault
	}
	if p.cfg != nil {
		if t, ok := p.cfg.Targets[p.scope]; ok {
			pol["target"] = admission.PolicyRevision(t)
		}
		for _, name := range []string{actionName, tool} {
			if act, ok := p.cfg.Actions[name]; ok {
				pol["action "+name] = admission.PolicyRevision(config.TargetConfig{
					Policy: act.Policy, RequireApproval: act.RequireApproval, Effect: act.Effect, Guards: act.Guards})
			}
		}
	}
	observed, err := admission.ObservedToolDefinition(ctx, p.store, admission.StdioTarget(p.scope), tool)
	if err != nil {
		return admission.Snapshot{}, err
	}
	_, _, retention, _ := p.effectRules(tool, actionName)
	contract := map[string]any{
		"transport": "stdio", "scope": p.scope, "tool": tool, "command": p.downstream, "dedupe": retention.String(), "downstream_definition": observed,
	}
	// Only a pinned scope adds the key, as on HTTP, so a run admitted before
	// manifests existed keeps its snapshot hash across an upgrade.
	if digest != "" {
		contract["tool_manifest_digest"] = digest
	}
	return admission.Snapshot{V: 1, Transport: "stdio", PolicyRev: admission.Digest("pr1:", pol), ToolSchemaHash: admission.Digest("ts1:", contract)}, nil
}

// snapshot is the stored form of the snapshot a new run is pinned to.
func (p *Proxy) snapshot(ctx context.Context, tool, actionName string, req guard.Request) (string, error) {
	snap, err := p.currentSnapshot(ctx, tool, actionName)
	if err != nil {
		return "", err
	}
	snap.MemoryEpochWatermark = admission.Watermark(req.SessionID, req.BranchID, req.Epoch)
	return snap.Encode()
}

// checkSnapshot refuses a run whose world changed since admission. Runs
// written before snapshots were pinned on this transport pass.
func (p *Proxy) checkSnapshot(ctx context.Context, run store.RunRecord) error {
	if run.SemanticSnapshot == "" {
		return nil
	}
	pinned, err := admission.DecodeSnapshot(run.SemanticSnapshot)
	if err != nil {
		return err
	}
	cur, err := p.currentSnapshot(ctx, run.Inputs["tool"], run.ActionName)
	if err != nil {
		return err
	}
	return admission.Compare(pinned, cur)
}

// dispatchGate is the last check before a claimed call is sent, after the quarantine: rules,
// semantic snapshot, epoch abandonment, epoch approval, resource frontier.
func (p *Proxy) dispatchGate(ctx context.Context, run store.RunRecord) *admission.Refusal {
	if ref := p.ruleGate(ctx, run.ID, run.PrincipalID, run.Inputs["tool"], []byte(run.Inputs["arguments"])); ref != nil {
		if ref.Code == feedback.CodeRulesUnavailable {
			ref.Code = feedback.CodeRulesLost
		}
		return ref
	}
	if err := p.checkSnapshot(ctx, run); err != nil {
		d, ok := admission.AsDrift(err)
		if !ok {
			return &admission.Refusal{Code: "semantic_snapshot_unavailable", Detail: err.Error()}
		}
		admission.RecordDrift(ctx, p.store, p.identity, p.nowUTC(), run, "mcp-proxy", d)
		return &admission.Refusal{Code: admission.EventSemanticSnapshotDrift, Detail: d.Error(), Extras: map[string]any{"fields": d.Fields}}
	}
	return p.epochs.Gate(ctx, run)
}
