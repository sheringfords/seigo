package proxy

import (
	"testing"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// M3: a stdio run admitted before manifest pinning existed (the v1.2 snapshot
// shape, without tool_manifest_digest) still dispatches on an unpinned scope.
func TestStdioSnapshotSurvivesUpgrade(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	be, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	p, err := New(Options{Scope: "legacy", Store: be, Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	target := admission.StdioTarget("legacy")
	if err := admission.RecordToolsList(t.Context(), be, target, []byte(`{"id":1}`), "application/json", []byte(`{"id":1,"result":{"tools":[{"name":"pay","inputSchema":{}}]}}`), id); err != nil {
		t.Fatal(err)
	}
	const tool, action = "pay", "mcp:legacy:pay"
	cur, err := p.currentSnapshot(t.Context(), tool, action)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := admission.ObservedToolDefinition(t.Context(), be, target, tool)
	if err != nil {
		t.Fatal(err)
	}
	_, _, retention, _ := p.effectRules(tool, action)
	v12 := admission.Snapshot{V: 1, Transport: "stdio", PolicyRev: cur.PolicyRev, ToolSchemaHash: admission.Digest("ts1:", map[string]any{
		"transport": "stdio", "scope": "legacy", "tool": tool, "command": p.downstream, "dedupe": retention.String(), "downstream_definition": observed,
	})}
	enc, err := v12.Encode()
	if err != nil {
		t.Fatal(err)
	}
	run := store.RunRecord{SemanticSnapshot: enc, ActionName: action, Inputs: map[string]string{"tool": tool}}
	if err := p.checkSnapshot(t.Context(), run); err != nil {
		t.Fatal("v1.2 stdio snapshot drifted after upgrade:", err)
	}
	// Approving a manifest is a real change of contract: the same run drifts.
	st, err := admission.ReadManifest(t.Context(), be, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ApproveManifest(t.Context(), be, id, target, st.Observed.Digest, "steward"); err != nil {
		t.Fatal(err)
	}
	if _, ok := admission.AsDrift(p.checkSnapshot(t.Context(), run)); !ok {
		t.Fatal("pinned manifest left the snapshot unchanged")
	}
}
