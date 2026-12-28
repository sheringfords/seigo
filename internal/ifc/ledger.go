package ifc

// The APPA bit ledger. The cap on one exit shape bounds one exit; without a
// ledger, a principal that forks again and again leaks without bound. So every
// fork is charged, before the child exists, for the exact number of outcomes
// that its parent can tell apart: each value of the shape, "refused", "expired"
// and the answer that a label was above the ceiling. A charge is never given back, not even when the child is
// discarded unused: that too is an outcome. A principal starts with a fixed
// allowance, and only a grant signed by the server for an authenticated
// operator adds to it.
//
// Each confidential label that the child may carry has a budget of its own as
// well (LabelSpent). What one secret has used up says nothing about another, and
// a grant that adds to the allowance does not let more out about any one secret
// unless it names that secret.
//
// A fork that is refused because every slot is taken tells the parent whether
// its children have ended, so an answer that depends on that is charged too
// (slotCharge).
//
// The bound counts outcomes. The time at which a scope is closed counts only
// with an exit quantum (UseExitQuantum): then a scope ends at one of a fixed
// number of moments, and the fork pays for them. Without one, time is not
// covered. Label names are not a way around it: what a child may be labelled
// with is fixed at fork (ChildScope.Ceiling), and nothing shows the parent what
// the child was labelled with in fact.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

const (
	// DefaultBudgetBits is what a principal may spend without a grant, for
	// good. It was chosen by measurement (TestDefaultBudgetScenarios): it holds
	// 20 ordinary child scopes, and leaves half of a 128-bit secret unknown to
	// a parent that spends all of it on exfiltration. Agents that live longer
	// need grants or a larger allowance.
	DefaultBudgetBits = 64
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

const (
	// extraOutcomes are "refused", "expired" and the answer ifc_label_ceiling.
	extraOutcomes = 3
	// slotCharge is for the answer whether a slot was free: one of two.
	slotCharge = 1000
	// fullCharge is for 2^64 outcomes and the extra ones.
	fullCharge = MaxExitCapacityBits*1000 + 1
)

// forkCharge returns what a fork costs in thousandths of a bit, never too
// little. last is one less than the number of values of the exit shape
// (ExitShape.LastOutcome), and ticks the number of moments at which the scope
// can end, as far as the parent can tell them apart.
func forkCharge(last, ticks uint64) int64 {
	cost := int64(fullCharge)
	if n, carry := bits.Add64(last, 1+extraOutcomes, 0); carry == 0 {
		cost = CeilMillibitsU64(n)
	}
	return cost + CeilMillibitsU64(ticks)
}

// outcomeCount writes the number of outcomes that forkCharge counts, for the
// signed event.
func outcomeCount(last uint64) string {
	n, carry := bits.Add64(last, 1+extraOutcomes, 0)
	if carry == 0 {
		return strconv.FormatUint(n, 10)
	}
	return "1844674407370955161" + strconv.FormatUint(6+n, 10) // 2^64 + n, n < extraOutcomes+1
}

// Grant is an operator's addition to a principal's ledger. Without Declassify
// it raises the allowance. With Declassify it is a separate budget: forks that
// name the grant draw on it, and their exits drop these labels.
type Grant struct {
	ID         string   `json:"grant_id"`
	Principal  string   `json:"principal"`
	Bits       int64    `json:"bits"`
	Declassify LabelSet `json:"declassify,omitzero"`
	// Labels are the secrets whose own budgets a grant without Declassify raises
	// as well.
	Labels LabelSet `json:"labels,omitzero"`
	Reason string   `json:"reason"`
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
	// LabelSpent is what the forks cost whose child may carry the label and
	// whose grant does not declassify it.
	LabelSpent map[Label]int64 `json:"label_spent_millibits,omitempty"`
	// EarlierMbt was spent before there were budgets of labels. Any label may
	// have been the reason, so it counts for each.
	EarlierMbt int64 `json:"earlier_millibits,omitempty"`
	// Latest are the latest expiry times of the principal's scopes, open or
	// not, at most MaxActiveScopes of them, in ascending order.
	Latest []time.Time `json:"latest,omitempty"`
}

const principalRecordVersion = 3

// contended reports whether the answer to a fork can depend on what the
// children did: so many scopes are not past their time that the parent cannot
// know whether one of them has given up its slot.
func (rec *principalRecord) contended(now time.Time) bool {
	return len(rec.Active) >= MaxActiveScopes || len(rec.Latest) >= MaxActiveScopes && now.Before(rec.Latest[0])
}

// opened enters a new scope in the index.
func (rec *principalRecord) opened(id string, expires time.Time) {
	rec.Active[id] = expires
	rec.Latest = append(rec.Latest, expires)
	slices.SortFunc(rec.Latest, time.Time.Compare)
	rec.Latest = rec.Latest[max(0, len(rec.Latest)-MaxActiveScopes):]
}

func decodePrincipalRecord(raw []byte) (*principalRecord, error) {
	rec := &principalRecord{Version: principalRecordVersion, Active: map[string]time.Time{}, Grants: map[string]*grantRecord{}, LabelSpent: map[Label]int64{}}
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
	if err == nil && rec.Version == 2 { // written before labels had budgets
		rec.Version, rec.EarlierMbt = principalRecordVersion, rec.SpentMbt
		rec.Latest = slices.SortedFunc(maps.Values(rec.Active), time.Time.Compare)
	}
	negative := rec.SpentMbt < 0 || rec.EarlierMbt < 0
	for _, n := range rec.LabelSpent {
		negative = negative || n < 0
	}
	if err == nil && (rec.Version != principalRecordVersion || negative) {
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
	if rec.LabelSpent == nil {
		rec.LabelSpent = map[Label]int64{}
	}
	return rec, nil
}

// updatePrincipal edits the principal's record in one atomic write. The spent
// amounts may only grow. An expired scope stays in the index until settle has
// given its labels to the parent.
func (m *ScopeManager) updatePrincipal(ctx context.Context, principal string, fn func(*principalRecord) error) error {
	return m.kv.UpdateKV(ctx, ScopeKVNamespace, activeKVKey(principal), func(cur []byte, _ bool) ([]byte, error) {
		rec, err := decodePrincipalRecord(cur)
		if err != nil {
			return nil, err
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
	m.identity, m.allowanceMbt, m.labelAllowanceMbt = id, allowanceBits*1000, allowanceBits*1000
}

// UseLabelBudget sets how many bits may leave about one secret, whichever forks
// they leave through. The default is the allowance.
func (m *ScopeManager) UseLabelBudget(bits int64) { m.labelAllowanceMbt = bits * 1000 }

// UseExitQuantum makes every scope end at a multiple of q after its fork, or
// when it expires, and charges the fork for the number of these moments. An exit
// waits for the next one. 0 turns it off.
func (m *ScopeManager) UseExitQuantum(q time.Duration) { m.exitQuantum = q }

// ticks is the number of moments at which a scope that lives for ttl can end.
func (m *ScopeManager) ticks(ttl time.Duration) uint64 {
	if m.exitQuantum <= 0 {
		return 1
	}
	return uint64((ttl + m.exitQuantum - 1) / m.exitQuantum)
}

// untilTick waits for the next moment at which the scope id may end. A scope that has
// ended, or whose time is up, needs no wait.
func (m *ScopeManager) untilTick(ctx context.Context, principal, id string) error {
	c, err := m.Get(ctx, principal, id)
	if err != nil {
		return err
	}
	if c.ExitQuantum <= 0 || !m.active(c) {
		return nil
	}
	now := m.now()
	q := c.ExitQuantum
	tick := c.CreatedAt.Add((now.Sub(c.CreatedAt) + q - 1) / q * q)
	if tick.After(c.ExpiresAt) {
		tick = c.ExpiresAt
	}
	return m.sleep(ctx, tick.Sub(now))
}

// account is where the cost of an answer to a fork is booked: the allowance or
// a grant, and the budget of every secret that the child may bring back.
type account struct {
	spent      *int64
	secrets    []Label
	declassify LabelSet // what the grant declassifies
}

func (rec *principalRecord) book(a account, cost int64) {
	*a.spent += cost
	for _, l := range a.secrets {
		rec.LabelSpent[l] += cost
	}
}

// account finds the account of a fork and checks that it can pay cost.
func (m *ScopeManager) account(rec *principalRecord, principal, grantID string, ceiling LabelSet, cost int64) (account, error) {
	a := account{spent: &rec.SpentMbt}
	if grantID != "" {
		gr, declassify, err := m.payingGrant(rec, principal, grantID, cost)
		if err != nil {
			return account{}, err
		}
		a.spent, a.declassify = &gr.SpentMbt, declassify
	} else if granted := m.granted(rec, principal); cost > granted-rec.SpentMbt {
		return account{}, fmt.Errorf("%w: the fork costs %d millibits and %d of %d are spent", ErrBudgetExhausted, cost, rec.SpentMbt, granted)
	}
	for _, l := range ceiling.Labels() {
		if !l.IsConfidential() || a.declassify.Contains(l) {
			continue
		}
		if spent, granted := rec.EarlierMbt+rec.LabelSpent[l], m.grantedFor(rec, principal, l); cost > granted-spent {
			return account{}, fmt.Errorf("%w: the fork costs %d millibits and %d of the %d for label %s are spent", ErrBudgetExhausted, cost, spent, granted, l)
		}
		a.secrets = append(a.secrets, l)
	}
	return a, nil
}

// payingGrant returns a valid declassifying grant that can pay cost.
func (m *ScopeManager) payingGrant(rec *principalRecord, principal, grantID string, cost int64) (*grantRecord, LabelSet, error) {
	gr := rec.Grants[grantID]
	if gr == nil {
		return nil, LabelSet{}, fmt.Errorf("%w: unknown grant", ErrGrant)
	}
	g, err := m.openGrant(gr.Event, principal, grantID)
	if err != nil {
		return nil, LabelSet{}, err
	}
	if g.Declassify.IsEmpty() || !m.now().Before(g.ExpiresAt) {
		return nil, LabelSet{}, fmt.Errorf("%w: it has expired or is not a declassifying grant", ErrGrant)
	}
	if gr.SpentMbt < 0 || cost > g.Bits*1000-gr.SpentMbt {
		return nil, LabelSet{}, fmt.Errorf("%w: the fork costs %d millibits and %d of the grant's %d are spent", ErrBudgetExhausted, cost, gr.SpentMbt, g.Bits*1000)
	}
	return gr, g.Declassify, nil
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

// grantedFor is the budget of one secret: that of every label, and the plain
// grants that name it.
func (m *ScopeManager) grantedFor(rec *principalRecord, principal string, l Label) int64 {
	total := m.labelAllowanceMbt
	for id, gr := range rec.Grants {
		if g, err := m.openGrant(gr.Event, principal, id); err == nil && g.Declassify.IsEmpty() && g.Labels.Contains(l) {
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
	case !g.Labels.IsEmpty() && !g.Declassify.IsEmpty():
		return proof.Event{}, fmt.Errorf("%w: labels and declassify exclude each other", ErrGrant)
	}
	for _, l := range g.Labels.Labels() {
		if !l.IsConfidential() {
			return proof.Event{}, fmt.Errorf("%w: only secrets have a budget, not %s", ErrGrant, l)
		}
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
			if err != nil || prev.Bits != g.Bits || !prev.Declassify.Equal(g.Declassify) || !prev.Labels.Equal(g.Labels) || prev.Reason != g.Reason {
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
	// Labels are the budgets of the secrets that forks were charged for.
	// PerLabel is the budget of every other one.
	Labels   []LabelBudget `json:"labels"`
	PerLabel int64         `json:"per_label_millibits"`
	// Earlier is the part of Spent that counts for every label: it was spent
	// before labels had budgets.
	Earlier int64 `json:"earlier_millibits,omitempty"`
}

// LabelBudget is what may leave about one secret, and what was spent of it.
type LabelBudget struct {
	Label   Label `json:"label"`
	Granted int64 `json:"granted_millibits"`
	Spent   int64 `json:"spent_millibits"`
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
	b := Budget{Principal: principal, Granted: m.granted(rec, principal), Spent: rec.SpentMbt, Grants: []GrantBudget{},
		Labels: []LabelBudget{}, PerLabel: m.labelAllowanceMbt, Earlier: rec.EarlierMbt}
	for _, l := range slices.Sorted(maps.Keys(rec.LabelSpent)) {
		b.Labels = append(b.Labels, LabelBudget{Label: l, Granted: m.grantedFor(rec, principal, l), Spent: rec.EarlierMbt + rec.LabelSpent[l]})
	}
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
