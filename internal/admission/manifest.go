package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const ManifestNamespace = "mcp_manifests"
const ManifestHeader = "X-Seigo-Tool-Manifest"

var ErrManifestDrift = errors.New("tool manifest drift: steward approval required")

// Manifest definitions are untrusted data, including their descriptions.
// Approval authorizes this exact content; it does not make metadata trusted.
type Manifest struct {
	Digest string                     `json:"digest"`
	Tools  map[string]json.RawMessage `json:"tools"`
}
type ToolChange struct {
	Name   string          `json:"name"`
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
}
type ManifestState struct {
	Approved *Manifest    `json:"approved,omitempty"`
	Observed *Manifest    `json:"observed,omitempty"`
	Complete bool         `json:"complete"`
	Changes  []ToolChange `json:"changes"`
	// Signed events are stored atomically with the state they attest to. They
	// form a per-target chain, independent of an individual execution's ledger.
	Events []proof.Event `json:"events,omitempty"`
}

func manifest(tools map[string]json.RawMessage) (*Manifest, error) {
	raw, err := canonjson.JCSValue(tools)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return &Manifest{Digest: Digest("tm1:", v), Tools: tools}, nil
}
func manifestChanges(a, b *Manifest) []ToolChange {
	names := map[string]bool{}
	if a != nil {
		for n := range a.Tools {
			names[n] = true
		}
	}
	if b != nil {
		for n := range b.Tools {
			names[n] = true
		}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	slices.Sort(sorted)
	out := []ToolChange{}
	for _, n := range sorted {
		var before, after json.RawMessage
		if a != nil {
			before = a.Tools[n]
		}
		if b != nil {
			after = b.Tools[n]
		}
		if len(before) > 0 {
			if canonical, err := canonjson.JCS(before); err == nil {
				before = canonical
			}
		}
		if len(after) > 0 {
			if canonical, err := canonjson.JCS(after); err == nil {
				after = canonical
			}
		}
		if string(before) != string(after) {
			out = append(out, ToolChange{n, before, after})
		}
	}
	return out
}
func validateManifestState(st ManifestState) error {
	for _, m := range []*Manifest{st.Approved, st.Observed} {
		if m == nil {
			continue
		}
		canonical, err := manifest(m.Tools)
		if err != nil {
			return err
		}
		if canonical.Digest != m.Digest {
			return errors.New("stored manifest digest does not match definitions")
		}
	}
	return nil
}

func ReadManifest(ctx context.Context, be store.Backend, target string) (ManifestState, error) {
	var st ManifestState
	raw, ok, err := be.GetKV(ctx, ManifestNamespace, target)
	if err != nil || !ok {
		return st, err
	}
	err = json.Unmarshal(raw, &st)
	if err == nil {
		err = validateManifestState(st)
	}
	return st, err
}
func signManifestEvent(st *ManifestState, id *proof.Identity, target, actor, kind string) error {
	if id == nil {
		return errors.New("manifest event requires signing identity")
	}
	prev := ""
	if len(st.Events) > 0 {
		prev = st.Events[len(st.Events)-1].EventHash
	}
	ev, err := id.SignEvent(proof.Event{Seq: len(st.Events) + 1, RunID: "manifest:" + target, ActionName: target, EventType: kind, Actor: actor,
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano), PreviousEventHash: prev, Summary: kind,
		Details: map[string]any{"approved": st.Approved, "observed": st.Observed, "changes": st.Changes, "descriptions": "untrusted_tool_output"}})
	if err != nil {
		return err
	}
	st.Events = append(st.Events, ev)
	return nil
}
func recordManifest(ctx context.Context, be store.Backend, id *proof.Identity, target string, tools map[string]json.RawMessage, complete bool) error {
	var drift bool
	err := be.UpdateKV(ctx, ManifestNamespace, target, func(raw []byte, exists bool) ([]byte, error) {
		var st ManifestState
		if exists {
			if err := json.Unmarshal(raw, &st); err != nil {
				return nil, err
			}
		}
		if err := validateManifestState(st); err != nil {
			return nil, err
		}
		merged := tools
		if !complete && st.Observed != nil {
			merged = map[string]json.RawMessage{}
			for n, v := range st.Observed.Tools {
				merged[n] = v
			}
			for n, v := range tools {
				merged[n] = v
			}
		}
		observed, err := manifest(merged)
		if err != nil {
			return nil, err
		}
		changed := st.Observed == nil || st.Observed.Digest != observed.Digest || st.Complete != complete
		st.Observed, st.Complete = observed, complete
		st.Changes = manifestChanges(st.Approved, observed)
		drift = st.Approved != nil && len(st.Changes) > 0
		if drift && changed {
			if err := signManifestEvent(&st, id, target, "mcp-observer", "tool_manifest_drift"); err != nil {
				return nil, err
			}
		}
		return json.Marshal(st)
	})
	if err != nil {
		return err
	}
	if drift {
		return ErrManifestDrift
	}
	return nil
}

// ApproveManifest uses the reviewed digest as a compare-and-swap precondition.
// A concurrently changed list cannot be approved by a stale operator screen.
func ApproveManifest(ctx context.Context, be store.Backend, id *proof.Identity, target, digest, actor string) (ManifestState, error) {
	var out ManifestState
	err := be.UpdateKV(ctx, ManifestNamespace, target, func(raw []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, ErrManifestDrift
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		if err := validateManifestState(out); err != nil {
			return nil, err
		}
		if !out.Complete || out.Observed == nil || digest == "" || out.Observed.Digest != digest {
			return nil, ErrManifestDrift
		}
		if out.Approved != nil && out.Approved.Digest == digest {
			return raw, nil
		}
		out.Changes = manifestChanges(out.Approved, out.Observed)
		out.Approved = out.Observed
		if err := signManifestEvent(&out, id, target, actor, "tool_manifest_approved"); err != nil {
			return nil, err
		}
		out.Changes = []ToolChange{}
		return json.Marshal(out)
	})
	return out, err
}

// CheckManifest also checks a code-mode execution's expected revision. Empty
// expected preserves legacy targets until an operator enrolls them.
func CheckManifest(ctx context.Context, be store.Backend, target, tool, expected string) (string, error) {
	st, err := ReadManifest(ctx, be, target)
	if err != nil {
		return "", err
	}
	if st.Approved == nil {
		if expected != "" {
			return "", ErrManifestDrift
		}
		return "", nil
	}
	if st.Observed == nil || len(manifestChanges(st.Approved, st.Observed)) > 0 {
		return "", ErrManifestDrift
	}
	if _, ok := st.Approved.Tools[tool]; !ok {
		return "", ErrManifestDrift
	}
	if expected != "" && expected != st.Approved.Digest {
		return "", fmt.Errorf("%w: execution revision changed", ErrManifestDrift)
	}
	return st.Approved.Digest, nil
}
