package proxy

import (
	"context"
	"errors"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

// The stdio proxy pins every run to a semantic snapshot and to its checkpoint
// epoch, and checks both again right before the call is sent, with the code
// the HTTP routes use (internal/admission).

func (p *Proxy) runExists(ctx context.Context, key string) (bool, error) {
	_, err := p.store.GetRunByIdempotencyKey(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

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
