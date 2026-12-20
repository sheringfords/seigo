package ifc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/store"
)

// KVNamespace is the store.Backend kv_state namespace used by the Tracker.
const KVNamespace = "ifc_taint"

// ErrInvalidScope is returned when a taint scope is missing required fields.
var ErrInvalidScope = errors.New("ifc: invalid taint scope")

// Scope identifies one tool invocation inside an agent session.
type Scope struct {
	SessionID string `json:"session_id"`
	RunID     string `json:"run_id"`
	ToolName  string `json:"tool_name"`
}

// Validate requires all three coordinates to be non-blank.
func (s Scope) Validate() error {
	switch {
	case strings.TrimSpace(s.SessionID) == "":
		return fmt.Errorf("%w: session_id is required", ErrInvalidScope)
	case strings.TrimSpace(s.RunID) == "":
		return fmt.Errorf("%w: run_id is required", ErrInvalidScope)
	case strings.TrimSpace(s.ToolName) == "":
		return fmt.Errorf("%w: tool_name is required", ErrInvalidScope)
	}
	return nil
}

// kv keys are built from path-escaped components so no session, run or tool
// name can collide with another tuple (url.PathEscape escapes '/').
func sessionKey(sessionID string) string {
	return "v1/session/" + url.PathEscape(strings.TrimSpace(sessionID))
}

func scopeKey(dir string, s Scope) string {
	return "v1/" + dir + "/" + url.PathEscape(strings.TrimSpace(s.SessionID)) + "/" +
		url.PathEscape(strings.TrimSpace(s.RunID)) + "/" + url.PathEscape(strings.TrimSpace(s.ToolName))
}

type taintRecord struct {
	Labels  LabelSet `json:"labels"`
	Updates uint64   `json:"updates"`
}

// Tracker propagates taint across (session_id, run_id, tool_name) tool calls.
//
// Taint is monotonic: labels are only ever joined in, never removed, so
// concurrent writers can never lose taint (Join is commutative). When a
// store.Backend is supplied, state is persisted transactionally in the
// kv_state namespace "ifc_taint" and survives process restarts; otherwise an
// in-memory map is used.
//
// Propagation rule (conservative, CaMeL-style): the output of a tool call is
// tainted by its inputs, by everything the session context has already seen,
// and by the tool's intrinsic output label (for example untrusted_web for a
// fetch tool). The session context is then raised to include that output.
type Tracker struct {
	be  store.Backend
	mu  sync.Mutex
	mem map[string]taintRecord
}

// NewTracker returns a Tracker persisted in be, or an in-memory Tracker when be
// is nil.
func NewTracker(be store.Backend) *Tracker {
	return &Tracker{be: be, mem: make(map[string]taintRecord)}
}

// Persistent reports whether the Tracker is backed by durable storage.
func (t *Tracker) Persistent() bool { return t.be != nil }

func (t *Tracker) join(ctx context.Context, key string, add LabelSet) (LabelSet, error) {
	if t.be == nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		rec := t.mem[key]
		rec.Labels = rec.Labels.Join(add)
		rec.Updates++
		t.mem[key] = rec
		return rec.Labels, nil
	}
	var out LabelSet
	err := t.be.UpdateKV(ctx, KVNamespace, key, func(cur []byte, exists bool) ([]byte, error) {
		var rec taintRecord
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &rec); err != nil {
				// Corrupt taint state must never silently reset to clean.
				return nil, fmt.Errorf("ifc: corrupt taint record %q: %w", key, err)
			}
		}
		rec.Labels = rec.Labels.Join(add)
		rec.Updates++
		out = rec.Labels
		return json.Marshal(rec)
	})
	if err != nil {
		return LabelSet{}, err
	}
	return out, nil
}

func (t *Tracker) get(ctx context.Context, key string) (LabelSet, error) {
	if t.be == nil {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.mem[key].Labels, nil
	}
	cur, exists, err := t.be.GetKV(ctx, KVNamespace, key)
	if err != nil {
		return LabelSet{}, err
	}
	if !exists || len(cur) == 0 {
		return LabelSet{}, nil
	}
	var rec taintRecord
	if err := json.Unmarshal(cur, &rec); err != nil {
		return LabelSet{}, fmt.Errorf("ifc: corrupt taint record %q: %w", key, err)
	}
	return rec.Labels, nil
}

// TaintSession joins labels into the session context (for example when the
// user pastes a secret or the planner reads an untrusted document).
func (t *Tracker) TaintSession(ctx context.Context, sessionID string, labels LabelSet) (LabelSet, error) {
	if strings.TrimSpace(sessionID) == "" {
		return LabelSet{}, fmt.Errorf("%w: session_id is required", ErrInvalidScope)
	}
	return t.join(ctx, sessionKey(sessionID), labels)
}

// RecordInput joins labels of data flowing into the tool call at scope and
// returns the accumulated input labels.
func (t *Tracker) RecordInput(ctx context.Context, scope Scope, labels LabelSet) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, scopeKey("in", scope), labels)
}

// RecordOutput computes the output labels of the tool call at scope as
// inputs ⊔ session ⊔ intrinsic, persists them, and raises the session context.
//
// The session context is raised before the per-call output record, so a crash
// between the two writes can only over-taint (safe), never under-taint.
func (t *Tracker) RecordOutput(ctx context.Context, scope Scope, intrinsic LabelSet) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	in, err := t.get(ctx, scopeKey("in", scope))
	if err != nil {
		return LabelSet{}, err
	}
	sess, err := t.get(ctx, sessionKey(scope.SessionID))
	if err != nil {
		return LabelSet{}, err
	}
	out := in.Join(sess, intrinsic)
	if _, err := t.join(ctx, sessionKey(scope.SessionID), out); err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, scopeKey("out", scope), out)
}

// Propagate is RecordInput followed by RecordOutput: it records the call's
// input labels and returns its (persisted) output labels.
func (t *Tracker) Propagate(ctx context.Context, scope Scope, inputs, intrinsic LabelSet) (LabelSet, error) {
	if _, err := t.RecordInput(ctx, scope, inputs); err != nil {
		return LabelSet{}, err
	}
	return t.RecordOutput(ctx, scope, intrinsic)
}

// SessionLabels returns the accumulated taint of the session context.
func (t *Tracker) SessionLabels(ctx context.Context, sessionID string) (LabelSet, error) {
	if strings.TrimSpace(sessionID) == "" {
		return LabelSet{}, fmt.Errorf("%w: session_id is required", ErrInvalidScope)
	}
	return t.get(ctx, sessionKey(sessionID))
}

// InputLabels returns the accumulated input labels of the call at scope.
func (t *Tracker) InputLabels(ctx context.Context, scope Scope) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	return t.get(ctx, scopeKey("in", scope))
}

// OutputLabels returns the accumulated output labels of the call at scope.
func (t *Tracker) OutputLabels(ctx context.Context, scope Scope) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	return t.get(ctx, scopeKey("out", scope))
}

// EffectiveLabels returns session ⊔ input ⊔ output for scope: the taint any
// argument produced at that call site must be assumed to carry.
func (t *Tracker) EffectiveLabels(ctx context.Context, scope Scope) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	sess, err := t.get(ctx, sessionKey(scope.SessionID))
	if err != nil {
		return LabelSet{}, err
	}
	in, err := t.get(ctx, scopeKey("in", scope))
	if err != nil {
		return LabelSet{}, err
	}
	out, err := t.get(ctx, scopeKey("out", scope))
	if err != nil {
		return LabelSet{}, err
	}
	return sess.Join(in, out), nil
}
