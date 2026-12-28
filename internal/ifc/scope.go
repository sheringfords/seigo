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
// What the child may ever be tainted with, its label ceiling, is fixed at fork
// too. Everything that the parent can observe about the child's labels is
// computed from the ceiling: the restriction of its own egress, the labels of
// the exit, the view of the scope and the text of a refusal. The labels that
// the child really collected are in the signed events of the scope only. If they
// were shown, their names would be a channel that no bit ledger counts. An
// observation above the ceiling retires the child as refused.
//
// While a child is active, its ceiling restricts every egress of its principal
// (ActivePrincipalLabels), whether or not the caller names the scope. The child
// can be given a credential of its own (ForkRequest.MintToken), which says which
// context a request comes from and which can do nothing to the parent.
//
// There is no string kind. A free-form string, an extra or missing field, a
// float, a number outside the range, a value of the wrong JSON type or an
// unknown shape kind fails closed. Every exit attempt, conforming or not,
// retires the child: a failed attempt cannot be retried, so repeated probing
// cannot turn the exit into a wider channel. The capacity of a shape (its
// worst-case bits per exit) is computed at fork time and capped, and every
// fork is charged to its principal's bit ledger (ledger.go).
//
// The bounded value endorses integrity only: the child's untrusted labels stay
// behind. Its other labels (confidentiality and domain) follow the value into
// the parent (ExitLabels), unless the scope was forked under an operator's
// grant that names them. That is the only declassification. A refusal and an
// expiry tell the parent something too, so they carry the same labels: a scope
// leaves the index of active scopes only after they are on the parent (settle).
//
// What this does not cover: Seigo sees only the proxy boundary. It cannot
// prove that the harness really ran the child in a separate model context, or
// that untrusted text did not also reach the parent's model through a path
// Seigo never sees. Neural or causal taint inside the model is out of scope.

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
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
	// ErrCeiling is returned for an observation whose labels are above the
	// ceiling fixed at fork time. It retires the scope.
	ErrCeiling = errors.New("ifc: labels above the ceiling fixed at fork")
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

// CapacityMillibits validates s and returns its worst-case information capacity
// per exit in thousandths of a bit, rounded up.
func (s ExitShape) CapacityMillibits() (int64, error) {
	last, err := s.LastOutcome()
	if err != nil {
		return 0, err
	}
	if last == math.MaxUint64 {
		return MaxExitCapacityBits * 1000, nil
	}
	return CeilMillibitsU64(last + 1), nil
}

// LastOutcome validates s and returns the number of the last value that Conform
// can return for it, counted from 0. That is exactly one less than the number of
// values, so that all of 2^MaxExitCapacityBits values fit. More are an error.
func (s ExitShape) LastOutcome() (uint64, error) { return s.lastOutcome(0) }

func (s ExitShape) lastOutcome(depth int) (uint64, error) {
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
		return uint64(len(s.Values)) - 1, nil
	case ShapeBool:
		if s.Values != nil || s.Min != nil || s.Max != nil || s.Fields != nil {
			return 0, fmt.Errorf("%w: bool takes no parameters", ErrInvalidShape)
		}
		return 1, nil
	case ShapeInt:
		if s.Min == nil || s.Max == nil || *s.Min > *s.Max || s.Values != nil || s.Fields != nil {
			return 0, fmt.Errorf("%w: int needs min <= max and nothing else", ErrInvalidShape)
		}
		return uint64(*s.Max) - uint64(*s.Min), nil // exact, also where the difference overflows an int64
	case ShapeObject:
		if len(s.Fields) == 0 || len(s.Fields) > MaxExitFields || s.Values != nil || s.Min != nil || s.Max != nil {
			return 0, fmt.Errorf("%w: object needs 1..%d fields and nothing else", ErrInvalidShape, MaxExitFields)
		}
		total := uint64(0)
		for name, f := range s.Fields {
			if !identRE.MatchString(name) {
				return 0, fmt.Errorf("%w: field name %q", ErrInvalidShape, name)
			}
			n, err := f.lastOutcome(depth + 1)
			if err != nil {
				return 0, err
			}
			// (total+1)*(n+1) - 1
			hi, lo := bits.Mul64(total, n)
			lo, c1 := bits.Add64(lo, total, 0)
			lo, c2 := bits.Add64(lo, n, 0)
			if hi|c1|c2 != 0 {
				return 0, fmt.Errorf("%w: more than 2^%d possible values", ErrInvalidShape, MaxExitCapacityBits)
			}
			total = lo
		}
		return total, nil
	default:
		// There is deliberately no string kind.
		return 0, fmt.Errorf("%w: unknown kind %q (allowed: enum, bool, int, object)", ErrInvalidShape, s.Kind)
	}
}

// Conform strictly checks raw (one JSON value) against s and returns its
// canonical JSON encoding. The output is rebuilt from the typed values that
// were checked, never from the input's own spelling, so the set of possible
// outputs is exactly the set that LastOutcome counts.
func (s ExitShape) Conform(raw []byte) ([]byte, error) {
	if _, err := s.LastOutcome(); err != nil {
		return nil, err
	}
	v, err := parseStrictJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrExitShape, err)
	}
	return s.rebuild(nil, v, "")
}

// rebuild appends the canonical encoding of v to out.
func (s ExitShape) rebuild(out []byte, v any, at string) ([]byte, error) {
	fail := func(why string) ([]byte, error) {
		if at == "" {
			at = "/"
		}
		return nil, fmt.Errorf("%w: %s at %s", ErrExitShape, why, at)
	}
	switch s.Kind {
	case ShapeEnum:
		str, ok := v.(string)
		if !ok {
			return fail("want an enum value")
		}
		for _, allowed := range s.Values {
			if str == allowed {
				return appendIdent(out, allowed), nil
			}
		}
		return fail("value is not a declared enum member")
	case ShapeBool:
		b, ok := v.(bool)
		if !ok {
			return fail("want a boolean")
		}
		return strconv.AppendBool(out, b), nil
	case ShapeInt:
		n, ok := v.(json.Number)
		if !ok {
			return fail("want an integer")
		}
		// One spelling per integer: "-0", "1e1" and "1.0" are refused.
		i, err := strconv.ParseInt(string(n), 10, 64)
		if err != nil || strconv.FormatInt(i, 10) != string(n) {
			return fail("want a canonical integer")
		}
		if i < *s.Min || i > *s.Max {
			return fail("integer out of the declared range")
		}
		return strconv.AppendInt(out, i, 10), nil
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
		out = append(out, '{')
		for i, name := range names {
			fv, ok := obj[name]
			if !ok {
				return fail("missing field " + name)
			}
			if i > 0 {
				out = append(out, ',')
			}
			var err error
			if out, err = s.Fields[name].rebuild(append(appendIdent(out, name), ':'), fv, at+"/"+name); err != nil {
				return nil, err
			}
		}
		return append(out, '}'), nil
	default:
		return fail("unknown shape kind")
	}
}

// appendIdent appends v as a JSON string. Declared names match identRE, which
// has no character that JSON escapes.
func appendIdent(out []byte, v string) []byte {
	return append(append(append(out, '"'), v...), '"')
}

// Child scope states.
const (
	ScopeActive    = "active"
	ScopeExited    = "exited"
	ScopeDiscarded = "discarded"
)

// ChildScope is one disposable child scope.
type ChildScope struct {
	ID            string `json:"id"`
	Principal     string `json:"principal"`
	ParentSession string `json:"parent_session"`
	// Labels is what the child has observed. Only the scope's events may show
	// it; everything else goes by Ceiling.
	Labels LabelSet `json:"labels"`
	// Ceiling bounds Labels. It is fixed at fork time. Scopes from before there
	// were ceilings have none: theirs is what they had observed (see ceiling).
	Ceiling LabelSet  `json:"ceiling,omitzero"`
	Exit    ExitShape `json:"exit"`
	// TokenSHA256 is the digest of the child's own credential, if it has one,
	// and Attested whether its principal was authenticated at fork. Token is
	// the credential itself: Fork returns it once, and it is not stored.
	TokenSHA256 string `json:"token_sha256,omitempty"`
	Attested    bool   `json:"attested,omitempty"`
	Token       string `json:"-"`
	// ExitDigest is Exit.Digest() at fork time.
	ExitDigest string `json:"exit_digest"`
	// ForkLabels are the labels that could have influenced the choice of the
	// exit shape: the parent's context and the principal's child scopes that
	// were active at fork. They flow to the parent with the exit value.
	ForkLabels LabelSet `json:"fork_labels"`
	// ExitQuantum is the distance of the moments at which the scope can end
	// (UseExitQuantum), 0 if it can end at any time.
	ExitQuantum time.Duration `json:"exit_quantum_ns,omitempty"`
	// ChargedMillibits is what the fork cost its principal's ledger. GrantID
	// and Declassify are set when an operator's grant paid for it: these
	// labels do not follow the exit value into the parent.
	ChargedMillibits int64     `json:"charged_millibits"`
	GrantID          string    `json:"grant_id,omitempty"`
	Declassify       LabelSet  `json:"declassify,omitzero"`
	State            string    `json:"state"`
	CreatedAt        time.Time `json:"created_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	ClosedAt         time.Time `json:"closed_at,omitzero"`
	CloseReason      string    `json:"close_reason,omitempty"`
	Sources          []string  `json:"sources,omitempty"`
	// Events is the scope's signed hash chain: the charge at fork and the way
	// the scope was closed. Only here and in the server log is the reason of a
	// refusal told apart.
	Events []proof.Event `json:"events,omitempty"`
}

// Close reasons of a child scope.
const (
	closeExit         = "exit"
	closeExpired      = "expired"
	closeShapeChanged = "exit_shape_changed"
	closeNonconform   = "nonconforming_exit"
	closeCeiling      = "label_above_ceiling"
	closeBlocked      = "blocked_flow"
)

// Outcome is how the scope was closed, as far as a caller may know: "exit",
// "refused" or "expired" ("" while active). The ledger charges a fork for one
// refused and one expired outcome, so the kinds of refusal look the same here.
// That a label was above the ceiling is told once, to who reported it, and is an
// outcome of its own.
func (c ChildScope) Outcome() string {
	switch c.CloseReason {
	case "", closeExit, closeExpired:
		return c.CloseReason
	}
	return "refused"
}

// CeilingLabels are the labels that the child may have, and that everybody
// but the operator must assume it has.
func (c ChildScope) CeilingLabels() LabelSet { return c.Ceiling.Join(c.Labels) }

// ExitLabels returns the labels that follow the outcome of an exit into the
// parent: those that could have influenced the choice of the shape, and all of
// the child's ceiling except integrity labels, which the bounded shape
// endorses, and labels that the operator's grant declassifies. They are known
// at fork, so they tell the parent nothing about the child.
func (c ChildScope) ExitLabels() LabelSet {
	var keep []Label
	for _, l := range c.CeilingLabels().Labels() {
		if !l.IsUntrusted() && l != LabelTrustedUser && !c.Declassify.Contains(l) {
			keep = append(keep, l)
		}
	}
	return c.ForkLabels.Join(MustLabelSet(keep...))
}

// ScopeManager forks, taints and exits child scopes. With a store.Backend,
// scopes live in kv_state namespace "ifc_appa" and survive restarts.
type ScopeManager struct {
	kv      kv
	tracker *Tracker
	now     func() time.Time

	identity     *proof.Identity // signs scope and grant events; nil: no grants
	allowanceMbt int64           // what a principal may spend without a grant
	// labelAllowanceMbt is what may be spent about one secret (UseLabelBudget).
	labelAllowanceMbt int64
	exitQuantum       time.Duration
	sleep             func(context.Context, time.Duration) error // replaced in tests
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
	return &ScopeManager{kv: k, tracker: tracker, now: now, sleep: sleepContext, allowanceMbt: DefaultBudgetBits * 1000, labelAllowanceMbt: DefaultBudgetBits * 1000}
}

func scopeKVKey(id string) string { return "v1/scope/" + esc(id) }

func activeKVKey(principal string) string { return "v1/active/" + esc(principal) }

// ActivePrincipalLabels returns the join of the ceilings of every active child
// scope of principal, and settles the scopes that have expired: from then on
// the parent has their labels. They are also in the result. Read the labels of
// the principal after this, not before, or a scope that another request settles
// in between is missed in both. An error means the restrictions are unknown;
// callers must fail closed.
func (m *ScopeManager) ActivePrincipalLabels(ctx context.Context, principal string) (LabelSet, error) {
	var out LabelSet
	cur, exists, err := m.kv.GetKV(ctx, ScopeKVNamespace, activeKVKey(principal))
	if err != nil || !exists || len(cur) == 0 {
		return out, err
	}
	rec, err := decodePrincipalRecord(cur)
	if err != nil {
		return out, err
	}
	for id := range rec.Active {
		ls, err := m.settle(ctx, principal, id, rec.Active[id])
		if err != nil {
			return LabelSet{}, err
		}
		out = out.Join(ls)
	}
	return out, nil
}

// settle ends a scope that is closed or has expired: its ExitLabels go to the
// parent first, then it is closed, and then it leaves the index. A crash in
// between is repeated by the next caller, and can only taint twice. It returns
// the labels that restrict the principal because of this scope: its ceiling
// while it is active, and the ones that it left to the parent afterwards.
func (m *ScopeManager) settle(ctx context.Context, principal, id string, expires time.Time) (LabelSet, error) {
	drop := func() error {
		return m.updatePrincipal(ctx, principal, func(rec *principalRecord) error {
			delete(rec.Active, id)
			return nil
		})
	}
	c, err := m.Get(ctx, principal, id)
	if errors.Is(err, ErrScopeNotActive) { // a fork that is not finished, or crashed
		if m.now().Before(expires) {
			return LabelSet{}, nil
		}
		return LabelSet{}, drop()
	}
	if err != nil {
		return LabelSet{}, err
	}
	if c.State == ScopeActive && m.now().Before(c.ExpiresAt) {
		return c.CeilingLabels(), nil
	}
	carried := c.ExitLabels()
	if !carried.IsEmpty() {
		if _, err := m.tracker.RecordObservation(ctx, SessionRef{Principal: c.Principal, SessionID: c.ParentSession}, "appa_exit", carried); err != nil {
			return LabelSet{}, err
		}
	}
	if err := m.expire(ctx, id); err != nil {
		return LabelSet{}, err
	}
	return carried, drop()
}

// expire closes the scope id, whose ExitLabels the parent has. A scope that is
// closed already stays as it is.
func (m *ScopeManager) expire(ctx context.Context, id string) error {
	return m.kv.UpdateKV(ctx, ScopeKVNamespace, scopeKVKey(id), func(cur []byte, exists bool) ([]byte, error) {
		var c ChildScope
		if !exists {
			return nil, ErrScopeNotActive
		}
		if err := json.Unmarshal(cur, &c); err != nil {
			return nil, fmt.Errorf("ifc: corrupt scope record: %w", err)
		}
		if c.State != ScopeActive {
			return cur, nil
		}
		c.State, c.ClosedAt, c.CloseReason = ScopeDiscarded, m.now().UTC(), closeExpired
		if err := m.closeEvent(&c, ErrScopeNotActive); err != nil {
			return nil, err
		}
		return json.Marshal(c)
	})
}

func (m *ScopeManager) closeEvent(c *ChildScope, why error) error {
	details := map[string]any{"state": c.State, "reason": c.CloseReason, "labels": c.Labels.String(), "ceiling": c.CeilingLabels().String(), "exit_labels": c.ExitLabels().String()}
	if why != nil {
		details["detail"] = why.Error()
	}
	return m.scopeEvent(c, "ifc_appa_close", "child scope closed", details)
}

// ForkRequest describes a new child scope.
type ForkRequest struct {
	// Initial are the labels of the data the child will look at. It starts with
	// these and the parent's context labels.
	Initial LabelSet
	// Ceiling adds the labels that the child may still observe later.
	Ceiling LabelSet
	Exit    ExitShape
	TTL     time.Duration // 0: DefaultScopeTTL
	// GrantID names the operator's grant that pays for the fork, and whose
	// labels the exit declassifies.
	GrantID string
	// MintToken gives the child a credential of its own (ChildScope.Token).
	// Attested says that the principal was authenticated.
	MintToken, Attested bool
}

// Fork is ForkScope for a child without a ceiling above its initial labels.
func (m *ScopeManager) Fork(ctx context.Context, parent SessionRef, initial LabelSet, shape ExitShape, ttl time.Duration, grantID ...string) (ChildScope, error) {
	req := ForkRequest{Initial: initial, Exit: shape, TTL: ttl}
	if len(grantID) > 0 {
		req.GrantID = grantID[0]
	}
	return m.ForkScope(ctx, parent, req)
}

// ForkScope creates a child scope of parent. It fails when the parent session
// is unknown, the shape is invalid, or the principal's ledger cannot pay for
// the outcomes that the scope can have.
func (m *ScopeManager) ForkScope(ctx context.Context, parent SessionRef, req ForkRequest) (ChildScope, error) {
	shape, ttl := req.Exit, req.TTL
	if m.tracker == nil {
		return ChildScope{}, fmt.Errorf("%w: no taint tracker", ErrInvalidScope)
	}
	if err := m.tracker.CheckSession(ctx, parent); err != nil {
		return ChildScope{}, err
	}
	last, err := shape.LastOutcome()
	if err != nil {
		return ChildScope{}, err
	}
	if ttl <= 0 {
		ttl = DefaultScopeTTL
	}
	if ttl > MaxScopeTTL {
		return ChildScope{}, fmt.Errorf("%w: ttl above %s", ErrInvalidScope, MaxScopeTTL)
	}
	siblings, err := m.ActivePrincipalLabels(ctx, parent.Principal)
	if err != nil {
		return ChildScope{}, err
	}
	parentLabels, err := m.tracker.contextLabels(ctx, parent)
	if err != nil {
		return ChildScope{}, err
	}
	var raw [48]byte // the public ID, and the secret of the token
	if _, err := crand.Read(raw[:]); err != nil {
		return ChildScope{}, err
	}
	now := m.now().UTC()
	c := ChildScope{
		ID: scopeIDPrefix + hex.EncodeToString(raw[:scopeIDBytes]), Principal: strings.TrimSpace(parent.Principal), ParentSession: parent.SessionID,
		Labels: parentLabels.Join(req.Initial), Ceiling: parentLabels.Join(req.Initial, req.Ceiling), Exit: shape, State: ScopeActive,
		ExitDigest: shape.Digest(), ForkLabels: parentLabels.Join(siblings),
		CreatedAt: now, ExpiresAt: now.Add(ttl), Sources: []string{"fork"},
		ExitQuantum: m.exitQuantum, ChargedMillibits: forkCharge(last, m.ticks(ttl)), GrantID: req.GrantID, Attested: req.Attested,
	}
	if req.MintToken {
		c.Token = ChildTokenPrefix + hex.EncodeToString(raw[:])
		c.TokenSHA256 = tokenDigest(c.Token)
	}
	// Index and charge first, in one write: a scope that exists is always
	// found by ActivePrincipalLabels and has always been paid for.
	var spent, granted int64
	var full bool
	forkCost := c.ChargedMillibits
	if err := m.updatePrincipal(ctx, c.Principal, func(rec *principalRecord) error {
		c.ChargedMillibits = forkCost // this function can run again
		if rec.contended(now) {
			c.ChargedMillibits += slotCharge
		}
		// Whether the ledger can pay is decided first: the parent can work that
		// out beforehand, so this refusal tells it nothing about its children.
		acct, err := m.account(rec, c.Principal, c.GrantID, c.Ceiling, c.ChargedMillibits)
		if err != nil {
			return err
		}
		if full = len(rec.Active) >= MaxActiveScopes; full {
			rec.book(acct, slotCharge)
			return nil
		}
		rec.book(acct, c.ChargedMillibits)
		c.Declassify = acct.declassify
		spent, granted = rec.SpentMbt, m.granted(rec, c.Principal)
		rec.opened(c.ID, c.ExpiresAt)
		return nil
	}); err != nil {
		return ChildScope{}, err
	}
	if full {
		return ChildScope{}, ErrTooManyScopes
	}
	if err := m.scopeEvent(&c, "ifc_appa_charge", "fork charged to the APPA bit ledger", map[string]any{
		"charged_millibits": c.ChargedMillibits, "spent_millibits": spent, "granted_millibits": granted, "grant_id": c.GrantID,
		"exit_digest": c.ExitDigest, "outcomes": outcomeCount(last), "moments": m.ticks(ttl), "declassify": c.Declassify.String(), "ceiling": c.Ceiling.String(), "own_credential": c.TokenSHA256 != "",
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

const (
	scopeIDPrefix = "scp_"
	scopeIDBytes  = 16
	// ChildTokenPrefix starts the credential of a child scope.
	ChildTokenPrefix = "sct_"
)

func tokenDigest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ByToken returns the active, unexpired scope whose credential token is.
func (m *ScopeManager) ByToken(ctx context.Context, token string) (ChildScope, error) {
	raw, ok := strings.CutPrefix(token, ChildTokenPrefix)
	if !ok || len(raw) <= 2*scopeIDBytes {
		return ChildScope{}, ErrScopeNotActive
	}
	c, err := m.load(ctx, scopeIDPrefix+raw[:2*scopeIDBytes])
	if err != nil {
		return ChildScope{}, err
	}
	if c.TokenSHA256 == "" || subtle.ConstantTimeCompare([]byte(tokenDigest(token)), []byte(c.TokenSHA256)) != 1 || !m.active(c) {
		return ChildScope{}, ErrScopeNotActive
	}
	return c, nil
}

func (m *ScopeManager) active(c ChildScope) bool {
	return c.State == ScopeActive && m.now().Before(c.ExpiresAt)
}

// update applies fn to the active scope id owned by principal. A scope that fn
// closes, or that has expired, is settled before update returns: the parent has
// its ExitLabels, whatever the outcome. If that fails, so does update, and the
// scope stays in the index for the next caller to settle.
func (m *ScopeManager) update(ctx context.Context, principal, id string, fn func(*ChildScope) error) (ChildScope, error) {
	var out ChildScope
	var fnErr error
	expired := false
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
			out, expired = c, true
			return cur, nil
		}
		fnErr = fn(&c)
		if c.Exit.Digest() != c.ExitDigest && !errors.Is(fnErr, ErrShapeChanged) {
			return nil, ErrShapeChanged
		}
		if c.State != ScopeActive {
			if err := m.closeEvent(&c, fnErr); err != nil {
				return nil, err
			}
		}
		out = c
		return json.Marshal(c)
	})
	if err != nil {
		return ChildScope{}, err
	}
	if out.State != ScopeActive || expired {
		if _, err := m.settle(ctx, out.Principal, out.ID, out.ExpiresAt); err != nil {
			return ChildScope{}, err
		}
	}
	if expired {
		return ChildScope{}, ErrScopeNotActive
	}
	return out, fnErr
}

// Get returns the scope id if principal owns it, whatever its state.
func (m *ScopeManager) Get(ctx context.Context, principal, id string) (ChildScope, error) {
	c, err := m.load(ctx, id)
	if err != nil {
		return ChildScope{}, err
	}
	if c.Principal != strings.TrimSpace(principal) {
		return ChildScope{}, ErrScopeNotActive
	}
	return c, nil
}

func (m *ScopeManager) load(ctx context.Context, id string) (ChildScope, error) {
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
	return c, nil
}

// Active returns an active, unexpired scope of principal. Any other state is an
// error, so callers fail closed.
func (m *ScopeManager) Active(ctx context.Context, principal, id string) (ChildScope, error) {
	c, err := m.Get(ctx, principal, id)
	if err == nil && !m.active(c) {
		err = ErrScopeNotActive
	}
	if err != nil {
		return ChildScope{}, err
	}
	return c, nil
}

// Refuse retires an active scope whose child tried something it must not do.
// The parent sees the same as after a refused exit.
func (m *ScopeManager) Refuse(ctx context.Context, principal, id string) error {
	if err := m.untilTick(ctx, principal, id); err != nil {
		return err
	}
	_, err := m.update(ctx, principal, id, func(c *ChildScope) error {
		c.State, c.CloseReason, c.ClosedAt = ScopeDiscarded, closeBlocked, m.now().UTC()
		return nil
	})
	return err
}

// Observe joins labels into the child only. The principal and the parent
// session are not raised. Labels above the ceiling retire the child with
// ErrCeiling.
func (m *ScopeManager) Observe(ctx context.Context, principal, id, source string, labels LabelSet) (ChildScope, error) {
	src, err := validSource(source)
	if err != nil {
		return ChildScope{}, err
	}
	if c, err := m.Get(ctx, principal, id); err != nil {
		return ChildScope{}, err
	} else if !labels.FlowsTo(c.CeilingLabels()) { // this ends the scope
		if err := m.untilTick(ctx, principal, id); err != nil {
			return ChildScope{}, err
		}
	}
	return m.update(ctx, principal, id, func(c *ChildScope) error {
		if !labels.FlowsTo(c.CeilingLabels()) {
			c.State, c.CloseReason, c.ClosedAt = ScopeDiscarded, closeCeiling, m.now().UTC()
			return fmt.Errorf("%w: %s", ErrCeiling, labels)
		}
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
// disagrees with the fixed shape). When Exit returns, the parent session has
// the scope's ExitLabels.
func (m *ScopeManager) Exit(ctx context.Context, principal, id string, raw []byte, claims ...ExitClaim) ([]byte, ChildScope, error) {
	if err := m.untilTick(ctx, principal, id); err != nil {
		return nil, ChildScope{}, err
	}
	var value []byte
	c, err := m.update(ctx, principal, id, func(c *ChildScope) error {
		c.ClosedAt = m.now().UTC()
		changed := c.Exit.Digest() != c.ExitDigest
		for _, cl := range claims {
			changed = changed || (cl.Shape != nil && cl.Shape.Digest() != c.ExitDigest) || (cl.Digest != "" && cl.Digest != c.ExitDigest)
		}
		if changed {
			c.State, c.CloseReason = ScopeDiscarded, closeShapeChanged
			return ErrShapeChanged
		}
		v, err := c.Exit.Conform(raw)
		if err != nil {
			c.State, c.CloseReason = ScopeDiscarded, closeNonconform
			return err
		}
		c.State, c.CloseReason, value = ScopeExited, closeExit, v
		return nil
	})
	if err != nil {
		return nil, c, err
	}
	return value, c, nil
}
