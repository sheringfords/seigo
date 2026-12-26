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
	if n, err := wide.Outcomes(); err != nil || n.Int64() != 1 {
		t.Fatalf("outcomes = %v %v", n, err)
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

// The outputs that Conform can produce are never more than Outcomes counts,
// whatever the input's spelling.
func TestConformOutputsNeverExceedOutcomes(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	full := 0
	for range 150 {
		s := randomShape(r, 0)
		want, err := s.Outcomes()
		if err != nil {
			t.Fatal(err)
		}
		if want.Cmp(big.NewInt(200)) > 0 {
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
		if int64(len(seen)) > want.Int64() {
			t.Fatalf("shape %+v: %d distinct outputs, counted %s", s, len(seen), want)
		}
		if int64(len(seen)) == want.Int64() {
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
		if n, err := obj(lo, maxI).Outcomes(); !errors.Is(err, ErrInvalidShape) {
			t.Errorf("min %d: %v values accepted (%v)", lo, n, err)
		}
	}
	for _, ok := range []ExitShape{obj(0, maxI), {Kind: ShapeInt, Min: i64(math.MinInt64), Max: &maxI}} {
		if n, err := ok.Outcomes(); err != nil || n.Cmp(maxOutcomes) != 0 {
			t.Errorf("exactly 2^64 values: %v %v", n, err)
		}
	}
}

func TestForkChargeIsRoundedUpExactly(t *testing.T) {
	for n, want := range map[int64]int64{1: 1585, 2: 2000, 4: 2585, 6: 3000, 254: 8000, 255: 8006} {
		if got := forkCharge(big.NewInt(n)); got != want {
			t.Errorf("%d outcomes cost %d, want %d", n, got, want)
		}
	}
	if got := forkCharge(maxOutcomes); got != 64001 {
		t.Errorf("2^64 outcomes cost %d", got)
	}
}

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
	e := newLedgerEnv(t, 6) // a bool costs log2(2+2) = 2 bits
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
		if b, err := e.m.Budget(ctx, "agent"); err != nil || b.Spent != int64(i+1)*2000 || b.Granted != 6000 {
			t.Fatalf("after end %d: %+v %v", i, b, err)
		}
	}
	if _, err := e.fork(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("fork beyond the budget: %v", err)
	}
	g := Grant{ID: "g1", Principal: "agent", Bits: 2, Reason: "one more"}
	ev, err := e.m.AddGrant(ctx, "boss", g, 0)
	if err != nil || ev.EventType != EventBudgetGrant || ev.Actor != "boss" {
		t.Fatalf("grant: %+v %v", ev, err)
	}
	if again, err := e.m.AddGrant(ctx, "boss", g, 0); err != nil || again.EventHash != ev.EventHash {
		t.Fatalf("repeated grant: %+v %v", again, err)
	}
	g.Bits = 3
	if _, err := e.m.AddGrant(ctx, "boss", g, 0); !errors.Is(err, ErrGrantExists) {
		t.Fatalf("changed grant under the same id: %v", err)
	}
	c, err := e.fork()
	if err != nil {
		t.Fatalf("fork after the grant: %v", err)
	}
	if len(c.Events) != 1 || c.Events[0].EventType != "ifc_appa_charge" || c.Events[0].Details["charged_millibits"] != int64(2000) {
		t.Fatalf("no signed charge: %+v", c.Events)
	}
	if _, err := e.fork(); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("the grant was counted twice: %v", err)
	}
}

func TestLedgerHoldsUnderConcurrentForks(t *testing.T) {
	e := newLedgerEnv(t, 10)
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
		t.Fatalf("%d forks of 2 bits passed a budget of 10", ok.Load())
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
	if err := add(Grant{ID: "d", Principal: "agent", Bits: 4, Declassify: MustLabelSet(LabelSecret), Reason: "ok"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := add(Grant{ID: "plain", Principal: "agent", Bits: 4, Reason: "ok"}, 0); err != nil {
		t.Fatal(err)
	}
	if got := exit("d"); !got.Equal(MustLabelSet(custom, domain)) {
		t.Fatalf("the grant named only %q: %v", LabelSecret, got)
	}
	if got := exit(); !got.Equal(MustLabelSet(LabelSecret, custom, domain)) {
		t.Fatalf("without a grant: %v", got)
	}
	if b, _ := e.m.Budget(ctx, "agent"); b.Spent != 2000 || len(b.Grants) != 1 || b.Grants[0].Spent != 2000 {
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
			ev.Details["grant"] = strings.Replace(text, `"bits":4`, `"bits":400`, 1)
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
	if after, _ := e.m.Budget(ctx, "agent"); after.Granted != before.Granted-4000 {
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
