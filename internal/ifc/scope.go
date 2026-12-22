package ifc

// Disposable tainted child scopes (APPA-style quarantine).
//
// A parent session that must look at untrusted data forks a child scope.
// Observations recorded on the child raise only the child's labels: the
// principal and the parent session are never touched, so the parent keeps its
// clean label. The child can hand a result back only once, through the exit
// shape declared when it was forked:
//
//   - enum: one of a fixed list of identifier-like values chosen by the parent;
//   - bool;
//   - int: an integer in a declared [min, max] range;
//   - object: a fixed set of fields, each itself an enum, bool, int or object.
//
// The shape, including every enum vocabulary, is fixed when the child is
// forked, before the child has observed anything. Its digest is stored with
// the scope and checked at exit, and an exit that presents a different shape
// or digest is refused. A shape chosen while other child scopes of the
// principal were active may itself have been influenced by them, so their
// labels at fork time (ForkLabels) are joined into the parent when the value
// returns.
//
// While a child is active, its labels restrict every egress of its principal
// (ActivePrincipalLabels), whether or not the caller names the scope.
//
// There is no string kind. A free-form string, an extra or missing field, a
// float, a number outside the range, a value of the wrong JSON type or an
// unknown shape kind fails closed. Every exit attempt, conforming or not,
// retires the child: a failed attempt cannot be retried, so repeated probing
// cannot turn the exit into a wider channel. The capacity of a shape (its
// worst-case bits per exit) is computed at fork time and capped.
//
// What this does not cover: Seigo sees only the proxy boundary. It cannot
// prove that the harness really ran the child in a separate model context, or
// that untrusted text did not also reach the parent's model through a path
// Seigo never sees. Neural or causal taint inside the model is out of scope.

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// ScopeKVNamespace is the kv_state namespace that holds child scopes.
const ScopeKVNamespace = "ifc_appa"

// Limits on exit shapes.
const (
	MaxExitCapacityBits = 64
	MaxExitFields       = 16
	MaxExitDepth        = 4
	MaxExitEnumValues   = 256
	DefaultScopeTTL     = 15 * time.Minute
	MaxScopeTTL         = 24 * time.Hour
	// MaxActiveScopes caps one principal's concurrently active child scopes.
	MaxActiveScopes = 64
)

var (
	// ErrExitShape is returned when a declared shape is malformed or a value
	// does not conform to it.
	ErrExitShape = errors.New("ifc: exit value does not conform to the declared shape")
	// ErrInvalidShape is returned at fork time for a malformed shape.
	ErrInvalidShape = errors.New("ifc: invalid exit shape")
	// ErrScopeNotActive is returned for an unknown, foreign, exited,
	// discarded or expired child scope.
	ErrScopeNotActive = errors.New("ifc: child scope is not active")
	// ErrShapeChanged is returned when an exit presents a shape other than
	// the one fixed at fork time, or the stored shape was altered.
	ErrShapeChanged = errors.New("ifc: exit shape differs from the shape fixed at fork")
	// ErrTooManyScopes is returned when a principal already has
	// MaxActiveScopes active child scopes.
	ErrTooManyScopes = errors.New("ifc: too many active child scopes")
)

var identRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)

// ExitShape declares the only form in which a child scope may return a value.
type ExitShape struct {
	Kind   string               `json:"kind"`
	Values []string             `json:"values,omitempty"`
	Min    *int64               `json:"min,omitempty"`
	Max    *int64               `json:"max,omitempty"`
	Fields map[string]ExitShape `json:"fields,omitempty"`
}

// Exit shape kinds.
const (
	ShapeEnum   = "enum"
	ShapeBool   = "bool"
	ShapeInt    = "int"
	ShapeObject = "object"
)

// Digest is the hex SHA-256 of the shape's JSON encoding. Enum values are
// digested in declaration order.
func (s ExitShape) Digest() string {
	b, _ := json.Marshal(s) // no field can fail to marshal; map keys are sorted
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CapacityBits validates s and returns its worst-case information capacity
// in bits per exit.
func (s ExitShape) CapacityBits() (float64, error) {
	bits, err := s.capacity(0)
	if err != nil {
		return 0, err
	}
	if bits > MaxExitCapacityBits {
		return 0, fmt.Errorf("%w: capacity %.1f bits exceeds %d", ErrInvalidShape, bits, MaxExitCapacityBits)
	}
	return bits, nil
}

func (s ExitShape) capacity(depth int) (float64, error) {
	if depth > MaxExitDepth {
		return 0, fmt.Errorf("%w: nesting deeper than %d", ErrInvalidShape, MaxExitDepth)
	}
	switch s.Kind {
	case ShapeEnum:
		if len(s.Values) == 0 || len(s.Values) > MaxExitEnumValues || s.Min != nil || s.Max != nil || s.Fields != nil {
			return 0, fmt.Errorf("%w: enum needs 1..%d values and nothing else", ErrInvalidShape, MaxExitEnumValues)
		}
		seen := map[string]bool{}
		for _, v := range s.Values {
			if !identRE.MatchString(v) || seen[v] {
				return 0, fmt.Errorf("%w: enum value %q is not a unique identifier", ErrInvalidShape, v)
			}
			seen[v] = true
		}
		return math.Log2(float64(len(s.Values))), nil
	case ShapeBool:
		if s.Values != nil || s.Min != nil || s.Max != nil || s.Fields != nil {
			return 0, fmt.Errorf("%w: bool takes no parameters", ErrInvalidShape)
		}
		return 1, nil
	case ShapeInt:
		if s.Min == nil || s.Max == nil || *s.Min > *s.Max || s.Values != nil || s.Fields != nil {
			return 0, fmt.Errorf("%w: int needs min <= max and nothing else", ErrInvalidShape)
		}
		span := new(big.Int).Sub(big.NewInt(*s.Max), big.NewInt(*s.Min))
		span.Add(span, big.NewInt(1))
		f, _ := new(big.Float).SetInt(span).Float64()
		return math.Log2(f), nil
	case ShapeObject:
		if len(s.Fields) == 0 || len(s.Fields) > MaxExitFields || s.Values != nil || s.Min != nil || s.Max != nil {
			return 0, fmt.Errorf("%w: object needs 1..%d fields and nothing else", ErrInvalidShape, MaxExitFields)
		}
		total := 0.0
		for name, f := range s.Fields {
			if !identRE.MatchString(name) {
				return 0, fmt.Errorf("%w: field name %q", ErrInvalidShape, name)
			}
			b, err := f.capacity(depth + 1)
			if err != nil {
				return 0, err
			}
			total += b
		}
		return total, nil
	default:
		// There is deliberately no string kind.
		return 0, fmt.Errorf("%w: unknown kind %q (allowed: enum, bool, int, object)", ErrInvalidShape, s.Kind)
	}
}

// Conform strictly checks raw (one JSON value) against s and returns its
// canonical JSON encoding.
func (s ExitShape) Conform(raw []byte) ([]byte, error) {
	if _, err := s.CapacityBits(); err != nil {
		return nil, err
	}
	v, err := parseStrictJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrExitShape, err)
	}
	if err := s.check(v, ""); err != nil {
		return nil, err
	}
	return canonicalJSON(v)
}

func (s ExitShape) check(v any, at string) error {
	fail := func(why string) error {
		if at == "" {
			at = "/"
		}
		return fmt.Errorf("%w: %s at %s", ErrExitShape, why, at)
	}
	switch s.Kind {
	case ShapeEnum:
		str, ok := v.(string)
		if !ok {
			return fail("want an enum value")
		}
		for _, allowed := range s.Values {
			if str == allowed {
				return nil
			}
		}
		return fail("value is not a declared enum member")
	case ShapeBool:
		if _, ok := v.(bool); !ok {
			return fail("want a boolean")
		}
		return nil
	case ShapeInt:
		n, ok := v.(json.Number)
		if !ok || strings.ContainsAny(string(n), ".eE") {
			return fail("want an integer")
		}
		i, err := n.Int64()
		if err != nil || i < *s.Min || i > *s.Max {
			return fail("integer out of the declared range")
		}
		return nil
	case ShapeObject:
		obj, ok := v.(map[string]any)
		if !ok {
			return fail("want an object")
		}
		if len(obj) != len(s.Fields) {
			return fail("object must have exactly the declared fields")
		}
		names := make([]string, 0, len(s.Fields))
		for name := range s.Fields {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fv, ok := obj[name]
			if !ok {
				return fail("missing field " + name)
			}
			if err := s.Fields[name].check(fv, at+"/"+name); err != nil {
				return err
			}
		}
		return nil
	default:
		return fail("unknown shape kind")
	}
}

// Child scope states.
const (
	ScopeActive    = "active"
	ScopeExited    = "exited"
	ScopeDiscarded = "discarded"
)

// ChildScope is one disposable child scope.
type ChildScope struct {
	ID            string    `json:"id"`
	Principal     string    `json:"principal"`
	ParentSession string    `json:"parent_session"`
	Labels        LabelSet  `json:"labels"`
	Exit          ExitShape `json:"exit"`
	// ExitDigest is Exit.Digest() at fork time.
	ExitDigest string `json:"exit_digest"`
	// ForkLabels are the labels that could have influenced the choice of the
	// exit shape: the parent's context and the principal's child scopes that
	// were active at fork. They flow to the parent with the exit value.
	ForkLabels   LabelSet  `json:"fork_labels"`
	CapacityBits float64   `json:"capacity_bits"`
	State        string    `json:"state"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	ClosedAt     time.Time `json:"closed_at,omitzero"`
	CloseReason  string    `json:"close_reason,omitempty"`
	Sources      []string  `json:"sources,omitempty"`
}

// ScopeManager forks, taints and exits child scopes. With a store.Backend,
// scopes live in kv_state namespace "ifc_appa" and survive restarts.
type ScopeManager struct {
	kv      kv
	tracker *Tracker
	now     func() time.Time
}

// NewScopeManager returns a ScopeManager over be (in-memory when be is nil)
// whose parent sessions are validated by tracker.
func NewScopeManager(be store.Backend, tracker *Tracker, now func() time.Time) *ScopeManager {
	if now == nil {
		now = time.Now
	}
	var k kv = &memKV{m: map[string][]byte{}}
	if be != nil {
		k = be
	}
	return &ScopeManager{kv: k, tracker: tracker, now: now}
}

func scopeKVKey(id string) string { return "v1/scope/" + esc(id) }

func activeKVKey(principal string) string { return "v1/active/" + esc(principal) }

// updateActive edits the principal's index of active scopes (scope ID to
// expiry), pruning expired ones.
func (m *ScopeManager) updateActive(ctx context.Context, principal string, fn func(map[string]time.Time) error) error {
	return m.kv.UpdateKV(ctx, ScopeKVNamespace, activeKVKey(principal), func(cur []byte, exists bool) ([]byte, error) {
		idx := map[string]time.Time{}
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &idx); err != nil {
				return nil, fmt.Errorf("ifc: corrupt active-scope index: %w", err)
			}
		}
		for id, exp := range idx {
			if !m.now().Before(exp) {
				delete(idx, id)
			}
		}
		if err := fn(idx); err != nil {
			return nil, err
		}
		if len(idx) == 0 {
			return nil, nil
		}
		return json.Marshal(idx)
	})
}

// ActivePrincipalLabels returns the join of the labels of every active,
// unexpired child scope of principal. An error means the restrictions are
// unknown; callers must fail closed.
func (m *ScopeManager) ActivePrincipalLabels(ctx context.Context, principal string) (LabelSet, error) {
	var out LabelSet
	cur, exists, err := m.kv.GetKV(ctx, ScopeKVNamespace, activeKVKey(principal))
	if err != nil || !exists || len(cur) == 0 {
		return out, err
	}
	idx := map[string]time.Time{}
	if err := json.Unmarshal(cur, &idx); err != nil {
		return out, fmt.Errorf("ifc: corrupt active-scope index: %w", err)
	}
	for id, exp := range idx {
		if !m.now().Before(exp) {
			continue
		}
		ls, err := m.ActiveLabels(ctx, principal, id)
		if errors.Is(err, ErrScopeNotActive) {
			continue // retired, or a fork that crashed before writing its record
		}
		if err != nil {
			return LabelSet{}, err
		}
		out = out.Join(ls)
	}
	return out, nil
}

// Fork creates a child scope of parent. The child starts with the parent's
// context labels joined with initial (the labels of the data the child will
// look at). It fails when the parent session is unknown or the shape is
// invalid.
func (m *ScopeManager) Fork(ctx context.Context, parent SessionRef, initial LabelSet, shape ExitShape, ttl time.Duration) (ChildScope, error) {
	if m.tracker == nil {
		return ChildScope{}, fmt.Errorf("%w: no taint tracker", ErrInvalidScope)
	}
	if err := m.tracker.CheckSession(ctx, parent); err != nil {
		return ChildScope{}, err
	}
	bits, err := shape.CapacityBits()
	if err != nil {
		return ChildScope{}, err
	}
	if ttl <= 0 {
		ttl = DefaultScopeTTL
	}
	if ttl > MaxScopeTTL {
		return ChildScope{}, fmt.Errorf("%w: ttl above %s", ErrInvalidScope, MaxScopeTTL)
	}
	parentLabels, err := m.tracker.contextLabels(ctx, parent)
	if err != nil {
		return ChildScope{}, err
	}
	siblings, err := m.ActivePrincipalLabels(ctx, parent.Principal)
	if err != nil {
		return ChildScope{}, err
	}
	var raw [16]byte
	if _, err := crand.Read(raw[:]); err != nil {
		return ChildScope{}, err
	}
	now := m.now().UTC()
	c := ChildScope{
		ID: "scp_" + hex.EncodeToString(raw[:]), Principal: strings.TrimSpace(parent.Principal), ParentSession: parent.SessionID,
		Labels: parentLabels.Join(initial), Exit: shape, CapacityBits: bits, State: ScopeActive,
		ExitDigest: shape.Digest(), ForkLabels: parentLabels.Join(siblings),
		CreatedAt: now, ExpiresAt: now.Add(ttl), Sources: []string{"fork"},
	}
	// Index first: a scope that exists is always found by ActivePrincipalLabels.
	if err := m.updateActive(ctx, c.Principal, func(idx map[string]time.Time) error {
		if len(idx) >= MaxActiveScopes {
			return ErrTooManyScopes
		}
		idx[c.ID] = c.ExpiresAt
		return nil
	}); err != nil {
		return ChildScope{}, err
	}
	err = m.kv.UpdateKV(ctx, ScopeKVNamespace, scopeKVKey(c.ID), func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, errors.New("ifc: scope id collision")
		}
		return json.Marshal(c)
	})
	return c, err
}

// update applies fn to the active scope id owned by principal. An expired
// scope is discarded (and persisted as such) before ErrScopeNotActive.
func (m *ScopeManager) update(ctx context.Context, principal, id string, fn func(*ChildScope) error) (ChildScope, error) {
	var out ChildScope
	var fnErr error
	err := m.kv.UpdateKV(ctx, ScopeKVNamespace, scopeKVKey(id), func(cur []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, ErrScopeNotActive
		}
		var c ChildScope
		if err := json.Unmarshal(cur, &c); err != nil {
			return nil, fmt.Errorf("ifc: corrupt scope record: %w", err)
		}
		if c.Principal != strings.TrimSpace(principal) || c.State != ScopeActive {
			return nil, ErrScopeNotActive
		}
		if !m.now().Before(c.ExpiresAt) {
			c.State, c.ClosedAt, c.CloseReason = ScopeDiscarded, m.now().UTC(), "expired"
			fnErr = ErrScopeNotActive
		} else {
			fnErr = fn(&c)
		}
		if c.Exit.Digest() != c.ExitDigest && !errors.Is(fnErr, ErrShapeChanged) {
			return nil, ErrShapeChanged
		}
		out = c
		return json.Marshal(c)
	})
	if err != nil {
		return ChildScope{}, err
	}
	if out.State != ScopeActive {
		// Best effort: a stale index entry points at a retired scope, which
		// ActivePrincipalLabels ignores, and is pruned when it expires.
		_ = m.updateActive(ctx, out.Principal, func(idx map[string]time.Time) error {
			delete(idx, out.ID)
			return nil
		})
	}
	return out, fnErr
}

// Get returns the scope id if principal owns it, whatever its state.
func (m *ScopeManager) Get(ctx context.Context, principal, id string) (ChildScope, error) {
	cur, exists, err := m.kv.GetKV(ctx, ScopeKVNamespace, scopeKVKey(id))
	if err != nil {
		return ChildScope{}, err
	}
	if !exists {
		return ChildScope{}, ErrScopeNotActive
	}
	var c ChildScope
	if err := json.Unmarshal(cur, &c); err != nil {
		return ChildScope{}, fmt.Errorf("ifc: corrupt scope record: %w", err)
	}
	if c.Principal != strings.TrimSpace(principal) {
		return ChildScope{}, ErrScopeNotActive
	}
	return c, nil
}

// ActiveLabels returns the labels of an active, unexpired scope. Any other
// state is an error, so callers fail closed.
func (m *ScopeManager) ActiveLabels(ctx context.Context, principal, id string) (LabelSet, error) {
	c, err := m.Get(ctx, principal, id)
	if err != nil {
		return LabelSet{}, err
	}
	if c.State != ScopeActive || !m.now().Before(c.ExpiresAt) {
		return LabelSet{}, ErrScopeNotActive
	}
	return c.Labels, nil
}

// Observe joins labels into the child only. The principal and the parent
// session are not raised.
func (m *ScopeManager) Observe(ctx context.Context, principal, id, source string, labels LabelSet) (ChildScope, error) {
	src, err := validSource(source)
	if err != nil {
		return ChildScope{}, err
	}
	return m.update(ctx, principal, id, func(c *ChildScope) error {
		c.Labels = c.Labels.Join(labels)
		if len(c.Sources) < maxSources {
			c.Sources = append(c.Sources, src)
		}
		return nil
	})
}

// ExitClaim is the exit shape a caller believes it is using. Empty fields
// claim nothing.
type ExitClaim struct {
	Shape  *ExitShape
	Digest string
}

// Exit checks raw against the shape fixed when the child was forked. Either
// way the child is retired: exited with the canonical value, or discarded
// with ErrExitShape (nonconforming value) or ErrShapeChanged (a claim that
// disagrees with the fixed shape). Exit does not change the parent's labels;
// the caller must join ForkLabels into the parent before using the value.
func (m *ScopeManager) Exit(ctx context.Context, principal, id string, raw []byte, claims ...ExitClaim) ([]byte, ChildScope, error) {
	var value []byte
	c, err := m.update(ctx, principal, id, func(c *ChildScope) error {
		c.ClosedAt = m.now().UTC()
		changed := c.Exit.Digest() != c.ExitDigest
		for _, cl := range claims {
			changed = changed || (cl.Shape != nil && cl.Shape.Digest() != c.ExitDigest) || (cl.Digest != "" && cl.Digest != c.ExitDigest)
		}
		if changed {
			c.State, c.CloseReason = ScopeDiscarded, "exit_shape_changed"
			return ErrShapeChanged
		}
		v, err := c.Exit.Conform(raw)
		if err != nil {
			c.State, c.CloseReason = ScopeDiscarded, "nonconforming_exit"
			return err
		}
		c.State, c.CloseReason, value = ScopeExited, "exit", v
		return nil
	})
	if err != nil {
		return nil, c, err
	}
	return value, c, nil
}
