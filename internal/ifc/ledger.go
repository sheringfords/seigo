package ifc

// The APPA bit ledger. The cap on one exit shape bounds one exit; without a
// ledger, a principal that forks again and again leaks without bound. So every
// fork is charged, before the child exists, for the exact number of outcomes
// that its parent can tell apart: each value of the shape, "refused" and
// "expired". A charge is never given back, not even when the child is
// discarded unused: that too is an outcome. A principal starts with a fixed
// allowance, and only a grant signed by the server for an authenticated
// operator adds to it.
//
// The bound counts outcomes. It does not cover the time at which a scope is
// closed, nor the label names that the harness reports for a child: the
// harness is trusted to label observations by their source, not to copy text
// from them.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

const (
	// DefaultBudgetBits is what a principal may spend without a grant, for
	// good. It was chosen by measurement (TestDefaultBudgetScenarios): it holds
	// 30 ordinary child scopes, and leaves half of a 256-bit secret unknown to
	// a parent that spends all of it on exfiltration. It does not protect a
	// secret of 128 bits or fewer.
	DefaultBudgetBits = 128
	// MaxGrantBits bounds one grant, and the configured allowance.
	MaxGrantBits = 1 << 20
	// DefaultGrantTTL and MaxGrantTTL bound the life of a declassifying grant.
	DefaultGrantTTL = 24 * time.Hour
	MaxGrantTTL     = 30 * 24 * time.Hour
	maxGrants       = 1024
	// EventBudgetGrant is the type of the signed event that is a grant.
	EventBudgetGrant = "ifc_budget_grant"
)

var (
	// ErrBudgetExhausted is returned when a fork costs more than what is left.
	ErrBudgetExhausted = errors.New("ifc: APPA bit budget exhausted")
	// ErrGrant is returned for a grant that is malformed, unknown, expired, of
	// another principal, or not signed by this server.
	ErrGrant = errors.New("ifc: invalid budget grant")
	// ErrGrantExists is returned when the grant ID was used for another grant.
	ErrGrantExists = errors.New("ifc: grant id already used for a different grant")
)

// extraOutcomes are "refused" and "expired".
var extraOutcomes = big.NewInt(2)

// forkCharge returns log2(outcomes+2) in thousandths of a bit, rounded up.
// It is exact: the smallest m with 2^m >= (outcomes+2)^1000.
func forkCharge(outcomes *big.Int) int64 {
	n := new(big.Int).Add(outcomes, extraOutcomes)
	n.Exp(n, big.NewInt(1000), nil)
	return int64(n.Sub(n, big.NewInt(1)).BitLen())
}

// Grant is an operator's addition to a principal's ledger. Without Declassify
// it raises the allowance. With Declassify it is a separate budget: forks that
// name the grant draw on it, and their exits drop these labels.
type Grant struct {
	ID         string   `json:"grant_id"`
	Principal  string   `json:"principal"`
	Bits       int64    `json:"bits"`
	Declassify LabelSet `json:"declassify,omitzero"`
	Reason     string   `json:"reason"`
	// ExpiresAt is set on declassifying grants only.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

type grantRecord struct {
	Event    proof.Event `json:"event"`
	SpentMbt int64       `json:"spent_millibits"`
}

// principalRecord is everything about one principal that must change together:
// the index of active scopes (ID to expiry) and the ledger.
type principalRecord struct {
	Version  int                     `json:"version"`
	Active   map[string]time.Time    `json:"active"`
	SpentMbt int64                   `json:"spent_millibits"`
	Grants   map[string]*grantRecord `json:"grants,omitempty"`
}

func decodePrincipalRecord(raw []byte) (*principalRecord, error) {
	rec := &principalRecord{Version: 2, Active: map[string]time.Time{}, Grants: map[string]*grantRecord{}}
	if len(raw) == 0 {
		return rec, nil
	}
	var probe map[string]json.RawMessage
	err := json.Unmarshal(raw, &probe)
	if err == nil {
		if _, ok := probe["version"]; ok {
			err = json.Unmarshal(raw, rec)
		} else {
			err = json.Unmarshal(raw, &rec.Active) // written before the ledger existed
		}
	}
	if err == nil && (rec.Version != 2 || rec.SpentMbt < 0) {
		err = errors.New("unknown version or negative amount")
	}
	if err != nil {
		return nil, fmt.Errorf("ifc: corrupt active-scope record: %w", err)
	}
	if rec.Active == nil {
		rec.Active = map[string]time.Time{}
	}
	if rec.Grants == nil {
		rec.Grants = map[string]*grantRecord{}
	}
	return rec, nil
}

// updatePrincipal edits the principal's record in one atomic write, dropping
// expired scopes from the index first. The spent amounts may only grow.
func (m *ScopeManager) updatePrincipal(ctx context.Context, principal string, fn func(*principalRecord) error) error {
	return m.kv.UpdateKV(ctx, ScopeKVNamespace, activeKVKey(principal), func(cur []byte, _ bool) ([]byte, error) {
		rec, err := decodePrincipalRecord(cur)
		if err != nil {
			return nil, err
		}
		for id, exp := range rec.Active {
			if !m.now().Before(exp) {
				delete(rec.Active, id)
			}
		}
		if err := fn(rec); err != nil {
			return nil, err
		}
		return json.Marshal(rec)
	})
}

// UseLedger sets the key that signs scope events and grants, and the number of
// bits a principal may spend without a grant. Call it before serving.
func (m *ScopeManager) UseLedger(id *proof.Identity, allowanceBits int64) {
	m.identity, m.allowanceMbt = id, allowanceBits*1000
}

// charge books cost and returns the labels that the paying grant declassifies.
func (m *ScopeManager) charge(rec *principalRecord, principal, grantID string, cost int64) (LabelSet, error) {
	if grantID == "" {
		if granted := m.granted(rec, principal); cost > granted-rec.SpentMbt {
			return LabelSet{}, fmt.Errorf("%w: the fork costs %d millibits and %d of %d are spent", ErrBudgetExhausted, cost, rec.SpentMbt, granted)
		}
		rec.SpentMbt += cost
		return LabelSet{}, nil
	}
	gr := rec.Grants[grantID]
	if gr == nil {
		return LabelSet{}, fmt.Errorf("%w: unknown grant", ErrGrant)
	}
	g, err := m.openGrant(gr.Event, principal, grantID)
	if err != nil {
		return LabelSet{}, err
	}
	if g.Declassify.IsEmpty() || !m.now().Before(g.ExpiresAt) {
		return LabelSet{}, fmt.Errorf("%w: it has expired or is not a declassifying grant", ErrGrant)
	}
	if gr.SpentMbt < 0 || cost > g.Bits*1000-gr.SpentMbt {
		return LabelSet{}, fmt.Errorf("%w: the fork costs %d millibits and %d of the grant's %d are spent", ErrBudgetExhausted, cost, gr.SpentMbt, g.Bits*1000)
	}
	gr.SpentMbt += cost
	return g.Declassify, nil
}

// granted is the allowance plus every plain grant with a valid signature.
func (m *ScopeManager) granted(rec *principalRecord, principal string) int64 {
	total := m.allowanceMbt
	for id, gr := range rec.Grants {
		if g, err := m.openGrant(gr.Event, principal, id); err == nil && g.Declassify.IsEmpty() {
			total += g.Bits * 1000
		}
	}
	return total
}

// openGrant reads a grant back from its signed event. The database alone
// cannot make or change one.
func (m *ScopeManager) openGrant(ev proof.Event, principal, id string) (Grant, error) {
	var g Grant
	if m.identity == nil {
		return g, fmt.Errorf("%w: no signing identity", ErrGrant)
	}
	digest, err := proof.EventDigest(ev)
	sig, sigErr := base64.StdEncoding.DecodeString(ev.Signature)
	if err != nil || sigErr != nil || ev.EventType != EventBudgetGrant || ev.EventHash != hex.EncodeToString(digest) ||
		!ed25519.Verify(m.identity.PublicKey, digest, sig) {
		return g, fmt.Errorf("%w: signature", ErrGrant)
	}
	text, _ := ev.Details["grant"].(string)
	if json.Unmarshal([]byte(text), &g) != nil || g.Principal != strings.TrimSpace(principal) || g.ID != id || g.Bits <= 0 || g.Bits > MaxGrantBits {
		return g, fmt.Errorf("%w: contents", ErrGrant)
	}
	return g, nil
}

// AddGrant signs g for the operator actor and books it. ttl applies to a
// declassifying grant only. Repeating a grant ID with the same contents adds
// nothing and returns the first event.
func (m *ScopeManager) AddGrant(ctx context.Context, actor string, g Grant, ttl time.Duration) (proof.Event, error) {
	g.Principal, g.Reason = strings.TrimSpace(g.Principal), strings.TrimSpace(g.Reason)
	switch {
	case m.identity == nil:
		return proof.Event{}, fmt.Errorf("%w: no signing identity", ErrGrant)
	case !identRE.MatchString(g.ID), g.Principal == "", g.Reason == "", len(g.Reason) > 500:
		return proof.Event{}, fmt.Errorf("%w: it needs a grant_id, a principal and a reason of at most 500 bytes", ErrGrant)
	case g.Bits <= 0 || g.Bits > MaxGrantBits:
		return proof.Event{}, fmt.Errorf("%w: bits must be 1..%d", ErrGrant, MaxGrantBits)
	case g.Declassify.IsEmpty() && ttl != 0, ttl < 0, ttl > MaxGrantTTL:
		return proof.Event{}, fmt.Errorf("%w: only a declassifying grant expires, after at most %s", ErrGrant, MaxGrantTTL)
	case g.Declassify.HasUntrusted() || g.Declassify.Contains(LabelTrustedUser):
		return proof.Event{}, fmt.Errorf("%w: integrity labels need no declassification", ErrGrant)
	}
	now := m.now().UTC()
	g.ExpiresAt = time.Time{}
	if !g.Declassify.IsEmpty() {
		if ttl == 0 {
			ttl = DefaultGrantTTL
		}
		g.ExpiresAt = now.Add(ttl)
	}
	text, err := json.Marshal(g)
	if err != nil {
		return proof.Event{}, err
	}
	var out proof.Event
	err = m.updatePrincipal(ctx, g.Principal, func(rec *principalRecord) error {
		if old := rec.Grants[g.ID]; old != nil {
			prev, err := m.openGrant(old.Event, g.Principal, g.ID)
			if err != nil || prev.Bits != g.Bits || !prev.Declassify.Equal(g.Declassify) || prev.Reason != g.Reason {
				return ErrGrantExists
			}
			out = old.Event
			return nil
		}
		if len(rec.Grants) >= maxGrants {
			return fmt.Errorf("%w: the principal already has %d grants", ErrGrant, maxGrants)
		}
		out, err = m.identity.SignEvent(proof.Event{
			Seq: 1, RunID: "ifc-grant:" + g.ID, ActionName: "ifc:appa", IdempotencyKey: g.ID, EventType: EventBudgetGrant,
			TimestampUTC: now.Format(time.RFC3339Nano), Actor: actor, Summary: "operator granted an APPA bit budget",
			Details: map[string]any{"grant": string(text)},
		})
		if err != nil {
			return err
		}
		rec.Grants[g.ID] = &grantRecord{Event: out}
		return nil
	})
	return out, err
}

// Budget is a principal's ledger, in thousandths of a bit.
type Budget struct {
	Principal string        `json:"principal"`
	Granted   int64         `json:"granted_millibits"`
	Spent     int64         `json:"spent_millibits"`
	Grants    []GrantBudget `json:"declassifying_grants"`
}

// GrantBudget is a declassifying grant and what was drawn on it.
type GrantBudget struct {
	Grant
	Spent int64 `json:"spent_millibits"`
}

// Budget returns the principal's ledger.
func (m *ScopeManager) Budget(ctx context.Context, principal string) (Budget, error) {
	cur, _, err := m.kv.GetKV(ctx, ScopeKVNamespace, activeKVKey(principal))
	if err != nil {
		return Budget{}, err
	}
	rec, err := decodePrincipalRecord(cur)
	if err != nil {
		return Budget{}, err
	}
	b := Budget{Principal: principal, Granted: m.granted(rec, principal), Spent: rec.SpentMbt, Grants: []GrantBudget{}}
	for id, gr := range rec.Grants {
		if g, err := m.openGrant(gr.Event, principal, id); err == nil && !g.Declassify.IsEmpty() {
			b.Grants = append(b.Grants, GrantBudget{Grant: g, Spent: gr.SpentMbt})
		}
	}
	slices.SortFunc(b.Grants, func(x, y GrantBudget) int { return strings.Compare(x.ID, y.ID) })
	return b, nil
}

// scopeEvent appends a signed event to the scope's hash chain.
func (m *ScopeManager) scopeEvent(c *ChildScope, kind, summary string, details map[string]any) error {
	if m.identity == nil {
		return nil
	}
	ev := proof.Event{Seq: len(c.Events) + 1, RunID: c.ID, ActionName: "ifc:appa", IdempotencyKey: c.ID, EventType: kind,
		TimestampUTC: m.now().UTC().Format(time.RFC3339Nano), Actor: c.Principal, Summary: summary, Details: details}
	if n := len(c.Events); n > 0 {
		ev.PreviousEventHash = c.Events[n-1].EventHash
	}
	ev, err := m.identity.SignEvent(ev)
	if err == nil {
		c.Events = append(c.Events, ev)
	}
	return err
}
