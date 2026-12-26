package server

import (
	"context"
	"errors"
	"net/http"
	"sort"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// Semantic snapshot isolation on the REST and HTTP-MCP routes: the pinned
// digests, their comparison and the tools/list observations are in
// internal/admission; this file computes them for a configured target.

const (
	problemTypeSemanticSnapshotDrift = "https://seigo.dev/problems/semantic-snapshot-drift"
	// EventSemanticSnapshotDrift records a refused approval or dispatch.
	EventSemanticSnapshotDrift = admission.EventSemanticSnapshotDrift
	mcpToolSchemaNamespace     = admission.ToolSchemaNamespace
)

type snapshotDriftError = admission.DriftError

func policyRevision(target config.TargetConfig) string { return admission.PolicyRevision(target) }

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
		digest, err := admission.CheckManifest(ctx, s.store, targetName, tool, "")
		if err != nil {
			if errors.Is(err, admission.ErrManifestDrift) {
				return "", &admission.DriftError{Fields: []string{"tool_manifest_digest"}}
			}
			return "", err
		}
		if digest != "" {
			contract["tool_manifest_digest"] = digest
		}
		contract["transport"] = "mcp"
		contract["tool"] = tool
		contract["tool_dedupe"] = target.ToolDedupeRetention[tool]
		observed, err := admission.ObservedToolDefinition(ctx, s.store, targetName, tool)
		if err != nil {
			return "", err
		}
		contract["downstream_definition"] = observed
	}
	return admission.Digest("ts1:", contract), nil
}

// admissionSnapshot computes the snapshot pinned on a new proxy run.
func (s *Server) admissionSnapshot(ctx context.Context, targetName string, target config.TargetConfig, tool string, isMCP bool, gc *guardContext) (string, error) {
	ts, err := s.toolSchemaHash(ctx, targetName, target, tool, isMCP)
	if err != nil {
		return "", err
	}
	snap := admission.Snapshot{V: 1, PolicyRev: policyRevision(target), ToolSchemaHash: ts}
	if gc != nil {
		snap.MemoryEpochWatermark = admission.Watermark(gc.req.SessionID, gc.req.BranchID, gc.req.Epoch)
	}
	return snap.Encode()
}

// checkSnapshot recomputes the run's snapshot under the configuration and
// observations in force. Legacy runs (no snapshot) pass.
func (s *Server) checkSnapshot(ctx context.Context, run store.RunRecord) error {
	if run.SemanticSnapshot == "" {
		return nil
	}
	pinned, err := admission.DecodeSnapshot(run.SemanticSnapshot)
	if err != nil {
		return err
	}
	if pinned.Transport == "stdio" {
		return nil // checked by the stdio proxy, the only one that dispatches it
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
	return admission.Compare(pinned, admission.Snapshot{V: 1, PolicyRev: policyRevision(target), ToolSchemaHash: ts})
}

func (s *Server) recordSnapshotDrift(ctx context.Context, run store.RunRecord, actor string, d *snapshotDriftError) {
	admission.RecordDrift(ctx, s.store, s.identity, s.nowUTC(), run, actor, d)
}

func writeSnapshotDrift(w http.ResponseWriter, run store.RunRecord, d *snapshotDriftError) {
	writeProblem(w, http.StatusConflict, problemTypeSemanticSnapshotDrift, "Semantic Snapshot Drift",
		d.Error()+"; re-submit the operation under the current configuration", map[string]any{
			"error": "semantic_snapshot_drift", "run_id": run.ID, "fields": d.Fields,
		})
}

func asDrift(err error) (*snapshotDriftError, bool) { return admission.AsDrift(err) }
