package ifc

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/store"
)

// KVNamespace is the store.Backend kv_state namespace used by the Tracker.
const KVNamespace = "ifc_taint"

// LabelUnattestedHarness is joined into the effective labels of every call
// made through a harness that the server has not attested. It is an
// integrity-lowering label, so by default such calls cannot reach external
// sinks until the policy explicitly allows it.
const LabelUnattestedHarness Label = "untrusted:unattested_harness"

var (
	// ErrInvalidScope is returned when a taint scope is missing required fields.
	ErrInvalidScope = errors.New("ifc: invalid taint scope")
	// ErrUnknownSession is returned for a session the server did not issue to
	// the given principal (unknown, forged or belonging to someone else).
	ErrUnknownSession = errors.New("ifc: session was not issued to this principal")
)

// SessionRef names a server-issued session of an authenticated principal.
//
// Principal must come from server-side authentication (for example the
// bearer-token principal), never from an agent-supplied header; SessionID
// must come from IssueSession.
type SessionRef struct {
	Principal string `json:"principal"`
	SessionID string `json:"session_id"`
}

// Validate requires both fields.
func (s SessionRef) Validate() error {
	switch {
	case strings.TrimSpace(s.Principal) == "":
		return fmt.Errorf("%w: authenticated principal is required", ErrInvalidScope)
	case strings.TrimSpace(s.SessionID) == "":
		return fmt.Errorf("%w: session_id is required", ErrInvalidScope)
	}
	return nil
}

// Scope identifies one tool invocation inside a principal's session.
type Scope struct {
	Principal string `json:"principal"`
	// Attested reports that the server verified the calling harness (for
	// example via a harness attestation credential). Unattested calls carry
	// LabelUnattestedHarness.
	Attested  bool   `json:"attested"`
	SessionID string `json:"session_id"`
	RunID     string `json:"run_id"`
	ToolName  string `json:"tool_name"`
}

// Session returns the scope's SessionRef.
func (s Scope) Session() SessionRef {
	return SessionRef{Principal: s.Principal, SessionID: s.SessionID}
}

// Validate requires every coordinate to be non-blank.
func (s Scope) Validate() error {
	if err := s.Session().Validate(); err != nil {
		return err
	}
	switch {
	case strings.TrimSpace(s.RunID) == "":
		return fmt.Errorf("%w: run_id is required", ErrInvalidScope)
	case strings.TrimSpace(s.ToolName) == "":
		return fmt.Errorf("%w: tool_name is required", ErrInvalidScope)
	}
	return nil
}

// Key layout. Every component is path-escaped (url.PathEscape escapes '/'),
// so no principal, session, run or tool name can collide with another tuple.
func esc(s string) string { return url.PathEscape(strings.TrimSpace(s)) }

func principalKey(p string) string      { return "v1/p/" + esc(p) }
func sessionKey(r SessionRef) string    { return principalKey(r.Principal) + "/s/" + esc(r.SessionID) }
func issuedKey(sessionID string) string { return "v1/issued/" + esc(sessionID) }
func secretsKey(p string) string        { return principalKey(p) + "/secrets" }
func scopeKey(dir string, s Scope) string {
	return sessionKey(s.Session()) + "/r/" + esc(s.RunID) + "/t/" + esc(s.ToolName) + "/" + dir
}

const maxSources = 32

type taintRecord struct {
	Labels  LabelSet `json:"labels"`
	Updates uint64   `json:"updates"`
	Sources []string `json:"sources,omitempty"`
}

type issuedRecord struct {
	Principal string `json:"principal"`
}

// kv is the minimal transactional KV the Tracker needs; store.Backend and the
// in-memory fallback both satisfy it.
type kv interface {
	GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error)
	UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error
}

type memKV struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (m *memKV) GetKV(_ context.Context, _, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.m[key]
	return slices.Clone(v), ok, nil
}

func (m *memKV) UpdateKV(_ context.Context, _, key string, fn func([]byte, bool) ([]byte, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.m[key]
	next, err := fn(slices.Clone(cur), ok)
	if err != nil {
		return err
	}
	if next == nil {
		delete(m.m, key)
		return nil
	}
	m.m[key] = next
	return nil
}

// Tracker propagates monotonic taint for authenticated principals.
//
// Taint is recorded at three levels, each a superset of the next:
//
//	principal  ⊇  session  ⊇  per-call (input/output)
//
// Every label that enters a session also raises the principal, and new
// sessions start with the principal's taint, so a tainted agent cannot
// launder taint by starting a fresh session. Sessions must be issued by the
// server (IssueSession) and are bound to one principal.
//
// Labels are only ever joined in, never removed (declassification is a
// flow-specific exemption, see Declassify), so concurrent writers never lose
// taint. Writes go principal first, then session, then per-call record: a
// crash between writes can only over-taint. With a store.Backend, state lives
// in kv_state namespace "ifc_taint" and survives restarts.
type Tracker struct {
	kv         kv
	persistent bool
}

// NewTracker returns a Tracker persisted in be, or an in-memory Tracker when be
// is nil.
func NewTracker(be store.Backend) *Tracker {
	if be == nil {
		return &Tracker{kv: &memKV{m: make(map[string][]byte)}}
	}
	return &Tracker{kv: be, persistent: true}
}

// Persistent reports whether the Tracker is backed by durable storage.
func (t *Tracker) Persistent() bool { return t.persistent }

func (t *Tracker) join(ctx context.Context, key string, add LabelSet, source string) (LabelSet, error) {
	var out LabelSet
	err := t.kv.UpdateKV(ctx, KVNamespace, key, func(cur []byte, exists bool) ([]byte, error) {
		var rec taintRecord
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &rec); err != nil {
				// Corrupt taint state must never silently reset to clean.
				return nil, fmt.Errorf("ifc: corrupt taint record %q: %w", key, err)
			}
		}
		rec.Labels = rec.Labels.Join(add)
		rec.Updates++
		if source != "" && !slices.Contains(rec.Sources, source) && len(rec.Sources) < maxSources {
			rec.Sources = append(rec.Sources, source)
			slices.Sort(rec.Sources)
		}
		out = rec.Labels
		return json.Marshal(rec)
	})
	if err != nil {
		return LabelSet{}, err
	}
	return out, nil
}

func (t *Tracker) get(ctx context.Context, key string) (LabelSet, error) {
	cur, exists, err := t.kv.GetKV(ctx, KVNamespace, key)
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

// IssueSession mints an unguessable session ID bound to principal and seeds
// it with the principal's current taint.
func (t *Tracker) IssueSession(ctx context.Context, principal string) (string, error) {
	if strings.TrimSpace(principal) == "" {
		return "", fmt.Errorf("%w: authenticated principal is required", ErrInvalidScope)
	}
	var raw [16]byte
	if _, err := crand.Read(raw[:]); err != nil {
		return "", err
	}
	sid := "ses_" + hex.EncodeToString(raw[:])
	err := t.kv.UpdateKV(ctx, KVNamespace, issuedKey(sid), func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, errors.New("ifc: session id collision")
		}
		return json.Marshal(issuedRecord{Principal: strings.TrimSpace(principal)})
	})
	if err != nil {
		return "", err
	}
	inherited, err := t.get(ctx, principalKey(principal))
	if err != nil {
		return "", err
	}
	if _, err := t.join(ctx, sessionKey(SessionRef{principal, sid}), inherited, "inherited:principal"); err != nil {
		return "", err
	}
	return sid, nil
}

// CheckSession verifies that ref names a session issued to ref.Principal.
func (t *Tracker) CheckSession(ctx context.Context, ref SessionRef) error {
	if err := ref.Validate(); err != nil {
		return err
	}
	cur, exists, err := t.kv.GetKV(ctx, KVNamespace, issuedKey(ref.SessionID))
	if err != nil {
		return err
	}
	if !exists {
		return ErrUnknownSession
	}
	var rec issuedRecord
	if err := json.Unmarshal(cur, &rec); err != nil {
		return fmt.Errorf("ifc: corrupt session record: %w", err)
	}
	if rec.Principal != strings.TrimSpace(ref.Principal) {
		return ErrUnknownSession
	}
	return nil
}

func validSource(source string) (string, error) {
	source = strings.TrimSpace(source)
	if source == "" || len(source) > 256 {
		return "", fmt.Errorf("%w: source must be 1..256 bytes", ErrInvalidScope)
	}
	return source, nil
}

// TaintPrincipal raises a principal's taint directly (for example when an
// operator marks a principal as having handled secrets).
func (t *Tracker) TaintPrincipal(ctx context.Context, principal, source string, labels LabelSet) (LabelSet, error) {
	if strings.TrimSpace(principal) == "" {
		return LabelSet{}, fmt.Errorf("%w: authenticated principal is required", ErrInvalidScope)
	}
	src, err := validSource(source)
	if err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, principalKey(principal), labels, src)
}

// RecordObservation records that the session observed data carrying labels,
// without requiring a run. This is the entry point for read-only tool calls
// (web fetches, file reads, search results): they create no mutating run but
// are the main source of untrusted taint, so callers must record them here
// before returning the data to the agent. source names the tool or origin
// (for example "web_fetch:https://example.org").
func (t *Tracker) RecordObservation(ctx context.Context, ref SessionRef, source string, labels LabelSet) (LabelSet, error) {
	src, err := validSource(source)
	if err != nil {
		return LabelSet{}, err
	}
	if err := t.CheckSession(ctx, ref); err != nil {
		return LabelSet{}, err
	}
	if _, err := t.join(ctx, principalKey(ref.Principal), labels, src); err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, sessionKey(ref), labels, src)
}

// RecordInput joins labels of data flowing into the tool call at scope and
// returns the accumulated input labels.
func (t *Tracker) RecordInput(ctx context.Context, scope Scope, labels LabelSet) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	if err := t.CheckSession(ctx, scope.Session()); err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, scopeKey("in", scope), labels, "")
}

// RecordOutput computes the output labels of the call at scope as
// inputs ⊔ principal ⊔ session ⊔ intrinsic, raises the principal and the
// session, and persists the per-call output record (in that order).
func (t *Tracker) RecordOutput(ctx context.Context, scope Scope, intrinsic LabelSet) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	if err := t.CheckSession(ctx, scope.Session()); err != nil {
		return LabelSet{}, err
	}
	in, err := t.get(ctx, scopeKey("in", scope))
	if err != nil {
		return LabelSet{}, err
	}
	ctxLabels, err := t.contextLabels(ctx, scope.Session())
	if err != nil {
		return LabelSet{}, err
	}
	out := in.Join(ctxLabels, intrinsic)
	src := "tool:" + strings.TrimSpace(scope.ToolName)
	if _, err := t.join(ctx, principalKey(scope.Principal), out, src); err != nil {
		return LabelSet{}, err
	}
	if _, err := t.join(ctx, sessionKey(scope.Session()), out, src); err != nil {
		return LabelSet{}, err
	}
	return t.join(ctx, scopeKey("out", scope), out, "")
}

// Propagate is RecordInput followed by RecordOutput.
func (t *Tracker) Propagate(ctx context.Context, scope Scope, inputs, intrinsic LabelSet) (LabelSet, error) {
	if _, err := t.RecordInput(ctx, scope, inputs); err != nil {
		return LabelSet{}, err
	}
	return t.RecordOutput(ctx, scope, intrinsic)
}

// PersistOutputFunc returns a closure that records the call's output taint;
// pass it to ifchttp.NewPersistBeforeStream so taint is durable before the first
// response byte reaches the agent.
func (t *Tracker) PersistOutputFunc(scope Scope, intrinsic LabelSet) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := t.RecordOutput(ctx, scope, intrinsic)
		return err
	}
}

// PersistObservationFunc is PersistOutputFunc for read-only observations.
func (t *Tracker) PersistObservationFunc(ref SessionRef, source string, labels LabelSet) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := t.RecordObservation(ctx, ref, source, labels)
		return err
	}
}

func (t *Tracker) contextLabels(ctx context.Context, ref SessionRef) (LabelSet, error) {
	p, err := t.get(ctx, principalKey(ref.Principal))
	if err != nil {
		return LabelSet{}, err
	}
	s, err := t.get(ctx, sessionKey(ref))
	if err != nil {
		return LabelSet{}, err
	}
	return p.Join(s), nil
}

// PrincipalLabels returns the accumulated taint of a principal.
func (t *Tracker) PrincipalLabels(ctx context.Context, principal string) (LabelSet, error) {
	if strings.TrimSpace(principal) == "" {
		return LabelSet{}, fmt.Errorf("%w: authenticated principal is required", ErrInvalidScope)
	}
	return t.get(ctx, principalKey(principal))
}

// SessionLabels returns the session's own accumulated taint (which includes
// what it inherited from the principal when issued).
func (t *Tracker) SessionLabels(ctx context.Context, ref SessionRef) (LabelSet, error) {
	if err := t.CheckSession(ctx, ref); err != nil {
		return LabelSet{}, err
	}
	return t.get(ctx, sessionKey(ref))
}

// ContextLabels returns principal ⊔ session, plus LabelUnattestedHarness
// when attested is false: the taint of anything the agent's context could
// have influenced.
func (t *Tracker) ContextLabels(ctx context.Context, ref SessionRef, attested bool) (LabelSet, error) {
	if err := t.CheckSession(ctx, ref); err != nil {
		return LabelSet{}, err
	}
	l, err := t.contextLabels(ctx, ref)
	if err != nil {
		return LabelSet{}, err
	}
	if !attested {
		l = l.Join(MustLabelSet(LabelUnattestedHarness))
	}
	return l, nil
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

// EffectiveLabels returns ContextLabels ⊔ input ⊔ output for scope: the taint
// any argument produced at that call site must be assumed to carry.
func (t *Tracker) EffectiveLabels(ctx context.Context, scope Scope) (LabelSet, error) {
	if err := scope.Validate(); err != nil {
		return LabelSet{}, err
	}
	c, err := t.ContextLabels(ctx, scope.Session(), scope.Attested)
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
	return c.Join(in, out), nil
}
