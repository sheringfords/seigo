package ifc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// B1-1: "-0" used to conform to an int shape and keep its spelling, so a shape
// of k ints counted as 0 bits returned k bits.
func TestExitHasOneSpellingPerInteger(t *testing.T) {
	zero := ExitShape{Kind: ShapeInt, Min: i64(0), Max: i64(0)}
	for _, raw := range []string{"-0", "0.0", "-0.0", "0e0", "0E5", "00", "+0", `"0"`} {
		if v, err := zero.Conform([]byte(raw)); !errors.Is(err, ErrExitShape) {
			t.Errorf("%s: got %s, %v", raw, v, err)
		}
	}
	if v, err := zero.Conform([]byte(" 0\n")); err != nil || string(v) != "0" {
		t.Fatalf("control: %s %v", v, err)
	}
	fields := map[string]ExitShape{}
	for i := range MaxExitFields {
		fields[fmt.Sprintf("f%02d", i)] = zero
	}
	wide := ExitShape{Kind: ShapeObject, Fields: fields}
	if n, err := wide.LastOutcome(); err != nil || n != 0 {
		t.Fatalf("last outcome = %v %v", n, err)
	}
	obj := map[string]json.RawMessage{}
	for i := range MaxExitFields {
		obj[fmt.Sprintf("f%02d", i)] = json.RawMessage([]string{"0", "-0"}[i%2])
	}
	raw, _ := json.Marshal(obj)
	if v, err := wide.Conform(raw); !errors.Is(err, ErrExitShape) {
		t.Fatalf("a 0-bit shape returned %s, %v", v, err)
	}
}

// randomShape builds a small shape, with ranges around the points where
// integers have more than one JSON spelling.
func randomShape(r *rand.Rand, depth int) ExitShape {
	switch k := r.Intn(4); {
	case k == 0:
		return ExitShape{Kind: ShapeBool}
	case k == 1:
		return ExitShape{Kind: ShapeEnum, Values: []string{"a", "true", "0", "-0", "null"}[:1+r.Intn(5)]}
	case k == 2 || depth >= 2:
		lo := int64(r.Intn(5) - 3)
		return ExitShape{Kind: ShapeInt, Min: i64(lo), Max: i64(lo + int64(r.Intn(4)))}
	default:
		f := map[string]ExitShape{}
		for i := range 1 + r.Intn(3) {
			f[string(rune('a'+i))] = randomShape(r, depth+1)
		}
		return ExitShape{Kind: ShapeObject, Fields: f}
	}
}

// randomInput writes a value that is near the shape, in a random spelling.
func randomInput(r *rand.Rand, s ExitShape) string {
	ws := []string{"", " ", "\n\t"}[r.Intn(3)]
	switch s.Kind {
	case ShapeBool:
		return ws + []string{"true", "false", "true", "false", "1", "null"}[r.Intn(6)]
	case ShapeEnum:
		v := s.Values[r.Intn(len(s.Values))]
		if r.Intn(3) == 0 {
			return ws + fmt.Sprintf(`"\u%04x%s"`, v[0], v[1:])
		}
		return ws + `"` + v + `"`
	case ShapeInt:
		n := *s.Min + r.Int63n(*s.Max-*s.Min+1)
		return ws + fmt.Sprintf([]string{"%d", "%d", "%d", "%d", "-%d", "%d.0", "%de0", "0%d"}[r.Intn(8)], n)
	}
	names := make([]string, 0, len(s.Fields))
	for name := range s.Fields {
		names = append(names, name)
	}
	r.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
	parts := make([]string, len(names))
	for i, name := range names {
		parts[i] = ws + `"` + name + `":` + randomInput(r, s.Fields[name])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// The outputs that Conform can produce are never more than LastOutcome counts,
// whatever the input's spelling.
func TestConformOutputsNeverExceedOutcomes(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	full := 0
	for range 150 {
		s := randomShape(r, 0)
		last, err := s.LastOutcome()
		if err != nil {
			t.Fatal(err)
		}
		want := int64(last) + 1
		if want > 200 {
			continue
		}
		seen := map[string]bool{}
		for range 1200 {
			in := randomInput(r, s)
			out, err := s.Conform([]byte(in))
			if err != nil {
				continue
			}
			seen[string(out)] = true
			if again, err := s.Conform(out); err != nil || string(again) != string(out) {
				t.Fatalf("%s is not a fixed point: %s %v", out, again, err)
			}
		}
		if int64(len(seen)) > want {
			t.Fatalf("shape %+v: %d distinct outputs, counted %d", s, len(seen), want)
		}
		if int64(len(seen)) == want {
			full++
		}
	}
	if full < 40 {
		t.Fatalf("only %d shapes were exhausted; the test is too weak", full)
	}
}

// B1-2: the cap is exact, not rounded through float64.
func TestExitCapIsExact(t *testing.T) {
	maxI := int64(math.MaxInt64)
	b := ExitShape{Kind: ShapeBool}
	obj := func(lo, hi int64) ExitShape {
		return ExitShape{Kind: ShapeObject, Fields: map[string]ExitShape{"a": {Kind: ShapeInt, Min: &lo, Max: &hi}, "b": b}}
	}
	for _, lo := range []int64{-1, -1024} {
		if n, err := obj(lo, maxI).LastOutcome(); !errors.Is(err, ErrInvalidShape) {
			t.Errorf("min %d: %v values accepted (%v)", lo, n, err)
		}
	}
	for _, ok := range []ExitShape{obj(0, maxI), {Kind: ShapeInt, Min: i64(math.MinInt64), Max: &maxI}} {
		if n, err := ok.LastOutcome(); err != nil || n != math.MaxUint64 {
			t.Errorf("exactly 2^64 values: %v %v", n, err)
		}
	}
}

// The charge of a fork, against its definition: the smallest m with
// 2^(m/1000) >= values + 3.
func TestForkChargeIsRoundedUpExactly(t *testing.T) {
	for values, want := range map[uint64]int64{1: 2000, 2: 2322, 4: 2808, 5: 3000, 253: 8000, 254: 8006} {
		if got := forkCharge(values-1, 1); got != want {
			t.Errorf("%d values cost %d, want %d", values, got, want)
		}
	}
	for last, text := range map[uint64]string{
		math.MaxUint64: "18446744073709551619", math.MaxUint64 - 3: "18446744073709551616", math.MaxUint64 - 4: "18446744073709551615", 1: "5",
	} {
		n := new(big.Int).Add(new(big.Int).SetUint64(last), big.NewInt(1+extraOutcomes))
		if got := outcomeCount(last); got != text || n.String() != text {
			t.Errorf("last %d: counted as %s, want %s", last, got, n)
		}
		if got, want := forkCharge(last, 1), exactMillibits(n); got < want || got > want+2 {
			t.Errorf("last %d costs %d, exactly %d", last, got, want)
		}
	}
	// A value, "refused" or "above the ceiling" at one of the moments, or
	// "expired" at the end.
	for _, values := range []uint64{1, 2, 11} {
		for _, ticks := range []uint64{1, 2, 90} {
			all := new(big.Int).SetUint64((values+2)*ticks + 1)
			if got := forkCharge(values-1, ticks); got < exactMillibits(all) {
				t.Errorf("%d values at %d moments cost %d, too little for %s outcomes", values, ticks, got, all)
			}
		}
	}
}

// boolCost is what a fork with a bool exit is charged: log2(5) bits.
const boolCost = 2322

type ledgerEnv struct {
	m      *ScopeManager
	parent SessionRef
	now    time.Time
	mu     sync.Mutex
}

func newLedgerEnv(t *testing.T, bits int64) *ledgerEnv {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &ledgerEnv{now: time.Unix(1_800_000_000, 0)}
	tr := NewTracker(nil)
	e.m = NewScopeManager(nil, tr, func() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now })
	e.m.UseLedger(id, bits)
	sid, err := tr.IssueSession(context.Background(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	e.parent = SessionRef{Principal: "agent", SessionID: sid}
	return e
}

func (e *ledgerEnv) fork(grant ...string) (ChildScope, error) {
	return e.m.Fork(context.Background(), e.parent, LabelSet{}, ExitShape{Kind: ShapeBool}, time.Minute, grant...)
}

// B1-3: forks add up, no outcome gives bits back, and only a grant adds any.
func TestLedgerIsCumulativeAndNeverRefunds(t *testing.T) {
	ctx := context.Background()
	e := newLedgerEnv(t, 7) // a bool costs log2(2+3) = 2.322 bits
	ends := []func(ChildScope){
		func(c ChildScope) { _, _, _ = e.m.Exit(ctx, "agent", c.ID, []byte("true")) },
		func(c ChildScope) { _, _, _ = e.m.Exit(ctx, "agent", c.ID, []byte(`"no"`)) },
		func(ChildScope) { e.now = e.now.Add(time.Hour) },
	}
	for i, end := range ends {
		c, err := e.fork()
		if err != nil {
			t.Fatal(err)
		}
		end(c)
		if b, err := e.m.Budget(ctx, "agent"); err != nil || b.Spent != int64(i+1)*boolCost || b.Granted != 7000 {
			t.Fatalf("after end %d: %+v %v", i, b, err)
		}
	}
	if _, err := e.fork(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("fork beyond the budget: %v", err)
	}
	g := Grant{ID: "g1", Principal: "agent", Bits: 3, Reason: "one more"}
	ev, err := e.m.AddGrant(ctx, "boss", g, 0)
	if err != nil || ev.EventType != EventBudgetGrant || ev.Actor != "boss" {
		t.Fatalf("grant: %+v %v", ev, err)
	}
	if again, err := e.m.AddGrant(ctx, "boss", g, 0); err != nil || again.EventHash != ev.EventHash {
		t.Fatalf("repeated grant: %+v %v", again, err)
	}
	g.Bits = 4
	if _, err := e.m.AddGrant(ctx, "boss", g, 0); !errors.Is(err, ErrGrantExists) {
		t.Fatalf("changed grant under the same id: %v", err)
	}
	c, err := e.fork()
	if err != nil {
		t.Fatalf("fork after the grant: %v", err)
	}
	if len(c.Events) != 1 || c.Events[0].EventType != "ifc_appa_charge" || c.Events[0].Details["charged_millibits"] != int64(boolCost) {
		t.Fatalf("no signed charge: %+v", c.Events)
	}
	if _, err := e.fork(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("the grant was counted twice: %v", err)
	}
}

func TestLedgerHoldsUnderConcurrentForks(t *testing.T) {
	e := newLedgerEnv(t, 12)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := e.fork(); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrBudgetExhausted) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 5 {
		t.Fatalf("%d forks of 2.322 bits passed a budget of 12", ok.Load())
	}
}

// Confidentiality follows the value unless a grant names the label; the grant
// is a budget of its own, expires, and cannot be made in the database.
func TestDeclassifyingGrant(t *testing.T) {
	ctx := context.Background()
	e := newLedgerEnv(t, 100)
	custom, _ := SecretLabel("payroll")
	domain, _ := DomainLabel("hr")
	child := MustLabelSet(LabelUntrustedWeb, LabelSecret, custom, domain)
	exit := func(grant ...string) LabelSet {
		t.Helper()
		req := ForkRequest{Ceiling: child, Exit: ExitShape{Kind: ShapeBool}, TTL: time.Minute}
		if len(grant) > 0 {
			req.GrantID = grant[0]
		}
		c, err := e.m.ForkScope(ctx, e.parent, req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.m.Observe(ctx, "agent", c.ID, "x", child); err != nil {
			t.Fatal(err)
		}
		_, c, err = e.m.Exit(ctx, "agent", c.ID, []byte("true"))
		if err != nil {
			t.Fatal(err)
		}
		return c.ExitLabels()
	}
	add := func(g Grant, ttl time.Duration) error { _, err := e.m.AddGrant(ctx, "boss", g, ttl); return err }
	if err := add(Grant{ID: "d", Principal: "agent", Bits: 5, Declassify: MustLabelSet(LabelSecret), Reason: "ok"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := add(Grant{ID: "plain", Principal: "agent", Bits: 5, Reason: "ok"}, 0); err != nil {
		t.Fatal(err)
	}
	if got := exit("d"); !got.Equal(MustLabelSet(custom, domain)) {
		t.Fatalf("the grant named only %q: %v", LabelSecret, got)
	}
	if got := exit(); !got.Equal(MustLabelSet(LabelSecret, custom, domain)) {
		t.Fatalf("without a grant: %v", got)
	}
	if b, _ := e.m.Budget(ctx, "agent"); b.Spent != boolCost || len(b.Grants) != 1 || b.Grants[0].Spent != boolCost {
		t.Fatalf("budget = %+v", b)
	}
	for _, id := range []string{"plain", "missing"} {
		if _, err := e.fork(id); !errors.Is(err, ErrGrant) {
			t.Fatalf("grant %q: %v", id, err)
		}
	}
	if _, err := e.fork("d"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.fork("d"); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("the grant's own budget: %v", err)
	}

	// Raise the grant in the database, with a matching event hash: the
	// signature still covers the old contents.
	forge := func(id string) {
		if err := e.m.updatePrincipal(ctx, "agent", func(rec *principalRecord) error {
			ev := &rec.Grants[id].Event
			text := ev.Details["grant"].(string)
			ev.Details["grant"] = strings.Replace(text, `"bits":5`, `"bits":500`, 1)
			if ev.Details["grant"] == text {
				t.Fatalf("no bits in %s", text)
			}
			digest, err := proof.EventDigest(*ev)
			ev.EventHash = hex.EncodeToString(digest)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	forge("d")
	if _, err := e.fork("d"); !errors.Is(err, ErrGrant) {
		t.Fatalf("altered grant: %v", err)
	}
	before, _ := e.m.Budget(ctx, "agent")
	forge("plain")
	if after, _ := e.m.Budget(ctx, "agent"); after.Granted != before.Granted-5000 {
		t.Fatalf("altered plain grant still counts: %+v", after)
	}

	if err := add(Grant{ID: "short", Principal: "agent", Bits: 4, Declassify: MustLabelSet(LabelSecret), Reason: "ok"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Minute)
	if _, err := e.fork("short"); !errors.Is(err, ErrGrant) {
		t.Fatalf("expired grant: %v", err)
	}
	for name, g := range map[string]Grant{
		"no reason": {ID: "x", Principal: "agent", Bits: 1}, "no bits": {ID: "x", Principal: "agent", Reason: "r"},
		"no id": {Principal: "agent", Bits: 1, Reason: "r"}, "huge": {ID: "x", Principal: "agent", Bits: MaxGrantBits + 1, Reason: "r"},
		"integrity": {ID: "x", Principal: "agent", Bits: 1, Reason: "r", Declassify: MustLabelSet(LabelUntrustedWeb)},
	} {
		if err := add(g, 0); !errors.Is(err, ErrGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A record written before the ledger existed is a plain map of active scopes.
func TestLedgerReadsTheOldIndex(t *testing.T) {
	ctx := context.Background()
	e := newLedgerEnv(t, 100)
	c, err := e.m.Fork(ctx, e.parent, MustLabelSet(LabelSecret), ExitShape{Kind: ShapeBool}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(map[string]time.Time{c.ID: c.ExpiresAt})
	if err := e.m.kv.UpdateKV(ctx, ScopeKVNamespace, activeKVKey("agent"), func([]byte, bool) ([]byte, error) { return old, nil }); err != nil {
		t.Fatal(err)
	}
	if ls, err := e.m.ActivePrincipalLabels(ctx, "agent"); err != nil || !ls.Contains(LabelSecret) {
		t.Fatalf("labels = %v %v", ls, err)
	}
	if _, err := e.fork(); err != nil {
		t.Fatal(err)
	}
	if ls, err := e.m.ActivePrincipalLabels(ctx, "agent"); err != nil || !ls.Contains(LabelSecret) {
		t.Fatalf("after an update: labels = %v %v", ls, err)
	}
}

func bigLedger(t *testing.T, labelBits int64) (*ledgerEnv, func(ceiling ...Label) error) {
	t.Helper()
	e := newLedgerEnv(t, 1000)
	e.m.UseLabelBudget(labelBits)
	return e, func(ceiling ...Label) error {
		_, err := e.m.ForkScope(context.Background(), e.parent, ForkRequest{Ceiling: MustLabelSet(ceiling...), Exit: ExitShape{Kind: ShapeBool}, TTL: time.Minute})
		return err
	}
}

// What was let out about one secret is not taken from another, an exhausted
// secret stops only the forks that may carry it, and the allowance alone cannot
// let more out about it.
func TestPerSecretLabelBudgetIsolation(t *testing.T) {
	ctx := context.Background()
	payroll, _ := SecretLabel("payroll")
	keys, _ := SecretLabel("keys")
	e, fork := bigLedger(t, 5) // two forks of a bool
	spent := func(l Label) int64 {
		t.Helper()
		b, err := e.m.Budget(ctx, "agent")
		if err != nil {
			t.Fatal(err)
		}
		for _, lb := range b.Labels {
			if lb.Label == l {
				return lb.Spent
			}
		}
		return 0
	}
	for range 2 {
		if err := fork(payroll, LabelUntrustedWeb); err != nil {
			t.Fatal(err)
		}
	}
	if p, k, w := spent(payroll), spent(keys), spent(LabelUntrustedWeb); p != 2*boolCost || k != 0 || w != 0 {
		t.Fatalf("spent: payroll %d, keys %d, web %d", p, k, w)
	}
	before, _ := e.m.Budget(ctx, "agent")
	for _, ceiling := range [][]Label{{payroll}, {keys, payroll}} {
		if err := fork(ceiling...); !errors.Is(err, ErrBudgetExhausted) || !strings.Contains(err.Error(), "payroll") {
			t.Fatalf("ceiling %v: %v", ceiling, err)
		}
	}
	if after, _ := e.m.Budget(ctx, "agent"); after.Spent != before.Spent || spent(keys) != 0 {
		t.Fatalf("a refused fork was charged: %+v, then %+v", before, after)
	}
	if err := errors.Join(fork(keys), fork(), fork(LabelUntrustedWeb)); err != nil {
		t.Fatalf("forks that cannot carry payroll: %v", err)
	}
	if p, k := spent(payroll), spent(keys); p != 2*boolCost || k != boolCost {
		t.Fatalf("spent: payroll %d, keys %d", p, k)
	}

	add := func(g Grant) error { _, err := e.m.AddGrant(ctx, "boss", g, 0); return err }
	if err := add(Grant{ID: "more", Principal: "agent", Bits: 100, Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := fork(payroll); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("a grant that does not name the secret paid for it: %v", err)
	}
	if err := add(Grant{ID: "payroll", Principal: "agent", Bits: 3, Labels: MustLabelSet(payroll), Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := fork(payroll); err != nil {
		t.Fatalf("after a grant that names the secret: %v", err)
	}
	if err := errors.Join(fork(keys), fork(keys)); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("the grant for payroll paid for keys: %v", err)
	}
	// A declassifying grant pays for the secrets that it names, and only them.
	if _, err := e.m.AddGrant(ctx, "boss", Grant{ID: "d", Principal: "agent", Bits: 10, Declassify: MustLabelSet(keys), Reason: "r"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	viaGrant := func(ceiling ...Label) error {
		_, err := e.m.ForkScope(ctx, e.parent, ForkRequest{Ceiling: MustLabelSet(ceiling...), Exit: ExitShape{Kind: ShapeBool}, GrantID: "d"})
		return err
	}
	if err := viaGrant(keys); err != nil || spent(keys) != 2*boolCost {
		t.Fatalf("declassified: %v, keys %d", err, spent(keys))
	}
	if err := viaGrant(keys, payroll); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("the grant for keys let payroll out: %v", err)
	}
	for name, g := range map[string]Grant{
		"both":         {ID: "x", Principal: "agent", Bits: 1, Reason: "r", Labels: MustLabelSet(keys), Declassify: MustLabelSet(keys)},
		"not a secret": {ID: "x", Principal: "agent", Bits: 1, Reason: "r", Labels: MustLabelSet(LabelUntrustedWeb)},
		"changed":      {ID: "payroll", Principal: "agent", Bits: 3, Reason: "r", Labels: MustLabelSet(keys)},
	} {
		if err := add(g); !errors.Is(err, ErrGrant) && !errors.Is(err, ErrGrantExists) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What was spent before labels had budgets counts for each of them.
func TestLedgerReadsVersion2(t *testing.T) {
	secret, _ := SecretLabel("old")
	e, fork := bigLedger(t, 5)
	old := []byte(`{"version":2,"active":{},"spent_millibits":3000}`)
	if err := e.m.kv.UpdateKV(context.Background(), ScopeKVNamespace, activeKVKey("agent"), func([]byte, bool) ([]byte, error) { return old, nil }); err != nil {
		t.Fatal(err)
	}
	if err := fork(secret); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("3 bits were spent already: %v", err)
	}
	if err := fork(); err != nil {
		t.Fatal(err)
	}
	if b, err := e.m.Budget(context.Background(), "agent"); err != nil || b.Spent != 3000+boolCost || b.Earlier != 3000 {
		t.Fatalf("budget = %+v %v", b, err)
	}
}

// The answer to a fork at the limit of open scopes depends on whether a child
// has ended, so both answers cost a bit. Below the limit they do not.
func TestSlotAnswersAreCharged(t *testing.T) {
	ctx := context.Background()
	e, fork := bigLedger(t, 1000)
	total := func() int64 { b, _ := e.m.Budget(ctx, "agent"); return b.Spent }
	var last ChildScope
	for range MaxActiveScopes {
		c, err := e.fork()
		if err != nil {
			t.Fatal(err)
		}
		last = c
	}
	if total() != MaxActiveScopes*boolCost {
		t.Fatalf("spent %d", total())
	}
	if err := fork(); !errors.Is(err, ErrTooManyScopes) {
		t.Fatal(err)
	}
	if total() != MaxActiveScopes*boolCost+slotCharge {
		t.Fatalf("a refusal for want of a slot: spent %d", total())
	}
	if err := e.m.Refuse(ctx, "agent", last.ID); err != nil {
		t.Fatal(err)
	}
	c, err := e.fork()
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(MaxActiveScopes+1)*boolCost + 2*slotCharge; total() != want || c.ChargedMillibits != boolCost+slotCharge {
		t.Fatalf("the fork that found a slot: spent %d, want %d; %+v", total(), want, c.ChargedMillibits)
	}
	e.now = e.now.Add(2 * time.Minute) // every scope is past its time
	if c, err := e.fork(); err != nil || c.ChargedMillibits != boolCost {
		t.Fatalf("with nothing open: %+v %v", c.ChargedMillibits, err)
	}
	// Without the bit for the answer, the refusal is that of the budget.
	poor := newLedgerEnv(t, 0)
	poor.m.UseLedger(poor.m.identity, (MaxActiveScopes*boolCost+999+boolCost)/1000)
	for range MaxActiveScopes {
		if _, err := poor.fork(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := poor.fork(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("an answer about the slots that nobody paid for: %v", err)
	}
}

// With a quantum a scope ends only at a multiple of it, whichever way it ends,
// and the fork pays for the moments.
func TestExitQuantum(t *testing.T) {
	ctx := context.Background()
	e := newLedgerEnv(t, 1000)
	e.m.UseExitQuantum(10 * time.Second)
	e.m.sleep = func(ctx context.Context, d time.Duration) error { e.now = e.now.Add(d); return ctx.Err() }
	ends := map[string]func(ChildScope) error{
		"exit":    func(c ChildScope) error { _, _, err := e.m.Exit(ctx, "agent", c.ID, []byte("true")); return err },
		"refused": func(c ChildScope) error { _, _, err := e.m.Exit(ctx, "agent", c.ID, []byte("7")); return err },
		"blocked": func(c ChildScope) error { return e.m.Refuse(ctx, "agent", c.ID) },
		"ceiling": func(c ChildScope) error {
			_, err := e.m.Observe(ctx, "agent", c.ID, "x", MustLabelSet(LabelSecret))
			return err
		},
	}
	for name, end := range ends {
		c, err := e.fork()
		if err != nil {
			t.Fatal(err)
		}
		if want := boolCost + CeilMillibitsU64(6); c.ChargedMillibits != want {
			t.Fatalf("%s: a minute in steps of 10s costs %d, want %d", name, c.ChargedMillibits, want)
		}
		e.now = e.now.Add(13 * time.Second)
		if _, err := e.m.Observe(ctx, "agent", c.ID, "x", LabelSet{}); err != nil || !e.now.Equal(c.CreatedAt.Add(13*time.Second)) {
			t.Fatalf("%s: an observation waited: %v", name, err)
		}
		_ = end(c)
		if got, err := e.m.Get(ctx, "agent", c.ID); err != nil || got.State == ScopeActive || !got.ClosedAt.Equal(c.CreatedAt.Add(20*time.Second)) {
			t.Fatalf("%s: closed at %v of %v: %v", name, got.ClosedAt, c.CreatedAt, err)
		}
	}
	// The last moment is the expiry, and by then there is nothing left to end.
	c, err := e.fork()
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(55 * time.Second)
	if _, _, err := e.m.Exit(ctx, "agent", c.ID, []byte("true")); !errors.Is(err, ErrScopeNotActive) {
		t.Fatalf("an exit after the last moment: %v", err)
	}
	if got, _ := e.m.Get(ctx, "agent", c.ID); got.Outcome() != closeExpired {
		t.Fatalf("outcome %q", got.Outcome())
	}
}
