package lease

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func dec(s string) *model.Decimal { d := model.MustDecimal(s); return &d }

func payRoot() Lease {
	return Lease{AllowedActions: []string{"pay", "refund"}, MaxCalls: 5, ResourcePrefix: "acct/1", MaxAmount: *dec("50"), MaxTotalAmount: *dec("100"), Currency: "eur",
		MaxTotalTokens: 1000, BoundWorkload: "spiffe://x/agent", Caveats: []Caveat{{Type: "transport", Value: "http"}}, ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)}
}

func payCall(amount string) AuthContext {
	tokens := int64(100)
	return AuthContext{Action: "pay", ResourceKey: "acct/1/x", Transport: "http", WorkloadID: "spiffe://x/agent", Amount: dec(amount), Currency: "EUR", Tokens: &tokens}
}

// onEachManager runs a test with leases in memory, in SQLite and in PostgreSQL.
func onEachManager(t *testing.T, test func(t *testing.T, m *Manager)) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Run("in memory", func(t *testing.T) { test(t, NewManager(id)) })
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) { test(t, NewManagerWithBackend(id, open())) })
}

// Whoever has the key can sign a child that allows more than its parent. It is
// refused when it is used, whatever it widens.
func TestForgedChildIsRefusedAtUse(t *testing.T) {
	onEachManager(t, func(t *testing.T, m *Manager) {
		root, err := m.Issue(t.Context(), payRoot())
		if err != nil {
			t.Fatal(err)
		}
		forge := func(id string, change func(*Lease)) *Lease {
			child := *root
			child.ID, child.ParentLeaseID, child.Ancestors = id, root.ID, []string{root.ID}
			change(&child)
			if err := m.sign(t.Context(), &child); err != nil {
				t.Fatal(err)
			}
			return &child
		}
		for name, change := range map[string]func(*Lease){
			"actions":        func(l *Lease) { l.AllowedActions = []string{"pay", "drop"} },
			"calls":          func(l *Lease) { l.MaxCalls = 6 },
			"resource":       func(l *Lease) { l.ResourcePrefix = "acct" },
			"no resource":    func(l *Lease) { l.ResourcePrefix = "" },
			"amount":         func(l *Lease) { l.MaxAmount = *dec("50.01") },
			"no amount":      func(l *Lease) { l.MaxAmount = model.Decimal{} },
			"total amount":   func(l *Lease) { l.MaxTotalAmount = *dec("100.00000000000000000001") },
			"no total":       func(l *Lease) { l.MaxTotalAmount = model.Decimal{} },
			"tokens":         func(l *Lease) { l.MaxTotalTokens = 1001 },
			"no tokens":      func(l *Lease) { l.MaxTotalTokens = 0 },
			"no currency":    func(l *Lease) { l.Currency = "" },
			"longer":         func(l *Lease) { l.ExpiresAt = time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339Nano) },
			"workload":       func(l *Lease) { l.BoundWorkload = "" },
			"other caveats":  func(l *Lease) { l.Caveats = nil },
			"fine IFC":       func(l *Lease) { l.AllowFineGrainedIFC = true },
			"negative total": func(l *Lease) { l.MaxTotalAmount = *dec("-1") },
		} {
			if err := m.AuthorizeAndConsumeWithContext(t.Context(), forge("lease_forged_"+name, change), payCall("10")); err == nil {
				t.Errorf("%s: a child that allows more than its parent was accepted", name)
			} else if name != "negative total" && !errors.Is(err, ErrPrivilegeEscalation) {
				t.Errorf("%s: %v", name, err)
			}
		}
		if err := m.AuthorizeAndConsumeWithContext(t.Context(), forge("lease_same", func(*Lease) {}), payCall("10")); err != nil {
			t.Errorf("a child with the limits of its parent: %v", err)
		}
	})
}

// changedRow gives back a changed row, as somebody with access to the database, or a
// broken disk, would leave it.
type changedRow struct {
	*store.Store
	id     string
	change func(*store.LeaseRow)
}

func (c *changedRow) GetLease(ctx context.Context, id string) (*store.LeaseRow, bool, error) {
	row, ok, err := c.Store.GetLease(ctx, id)
	if row != nil && id == c.id {
		c.change(row)
	}
	return row, ok, err
}

func TestChangedRowIsRefusedAtUse(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	be := &changedRow{Store: st}
	m := NewManagerWithBackend(id, be)
	root, err := m.Issue(context.Background(), payRoot())
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.Issue(context.Background(), payRoot())
	if err != nil {
		t.Fatal(err)
	}
	spec := *root
	spec.ID, spec.MaxCalls = "", 3
	child, err := m.Attenuate(t.Context(), root, spec)
	if err != nil {
		t.Fatal(err)
	}
	body := func(change func(*Lease)) func(*store.LeaseRow) {
		return func(r *store.LeaseRow) {
			var l Lease
			if err := json.Unmarshal([]byte(r.LeaseJSON), &l); err != nil {
				t.Error(err)
			}
			change(&l)
			raw, _ := json.Marshal(l)
			r.LeaseJSON = string(raw)
		}
	}
	otherRaw, _ := json.Marshal(other)
	for name, c := range map[string]struct {
		id     string
		change func(*store.LeaseRow)
	}{
		"more calls for the root":       {root.ID, func(r *store.LeaseRow) { r.MaxCalls = 500 }},
		"more calls for the child":      {child.ID, func(r *store.LeaseRow) { r.MaxCalls = 500 }},
		"a longer life for the root":    {root.ID, func(r *store.LeaseRow) { r.ExpiresAt = "2099-01-01T00:00:00Z" }},
		"a higher total in the root":    {root.ID, body(func(l *Lease) { l.MaxTotalAmount = *dec("900") })},
		"a lower amount in the root":    {root.ID, body(func(l *Lease) { l.MaxAmount = *dec("1") })},
		"another lease in place of the": {root.ID, func(r *store.LeaseRow) { r.LeaseJSON = string(otherRaw) }},
		"no lease in the root":          {root.ID, func(r *store.LeaseRow) { r.LeaseJSON = "{}" }},
	} {
		be.id, be.change = c.id, c.change
		if err := m.AuthorizeAndConsumeWithContext(t.Context(), child, payCall("10")); !errors.Is(err, ErrLeaseCorrupt) {
			t.Errorf("%s: %v, want ErrLeaseCorrupt", name, err)
		}
	}
	be.id = ""
	if err := m.AuthorizeAndConsumeWithContext(t.Context(), child, payCall("10")); err != nil {
		t.Errorf("unchanged: %v", err)
	}
}

func TestLeaseTotalsAndCurrency(t *testing.T) {
	onEachManager(t, func(t *testing.T, m *Manager) {
		root, err := m.Issue(t.Context(), payRoot())
		if err != nil {
			t.Fatal(err)
		}
		if root.Currency != "EUR" {
			t.Errorf("the currency is %q", root.Currency)
		}
		refused := func(name string, l *Lease, change func(*AuthContext), want error) {
			t.Helper()
			c := payCall("10")
			change(&c)
			if err := m.AuthorizeAndConsumeWithContext(t.Context(), l, c); !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", name, err, want)
			}
		}
		refused("another currency", root, func(c *AuthContext) { c.Currency = "USD" }, ErrLeaseScopeDenied)
		refused("no currency", root, func(c *AuthContext) { c.Currency = "" }, ErrLeaseScopeDenied)
		refused("no amount", root, func(c *AuthContext) { c.Amount = nil }, ErrLeaseScopeDenied)
		refused("no tokens", root, func(c *AuthContext) { c.Tokens = nil }, ErrLeaseScopeDenied)
		refused("tokens below zero", root, func(c *AuthContext) { *c.Tokens = -5 }, ErrLeaseScopeDenied)
		refused("over the amount of one call", root, func(c *AuthContext) { c.Amount = dec("50.00000000000000000001") }, ErrLeaseScopeDenied)

		// Two holders of one dispatch are charged once, and the last one gives it back.
		hold := func(h string) store.LeaseHold { return store.LeaseHold{Key: "run/1", Holder: h} }
		for _, h := range []string{"a", "b"} {
			if err := m.Reserve(t.Context(), root, payCall("50"), hold(h)); err != nil {
				t.Fatal(err)
			}
		}
		spec := *root
		spec.ID, spec.MaxCalls, spec.MaxTotalAmount, spec.MaxTotalTokens = "", 2, *dec("60"), 500
		if _, err := m.Attenuate(t.Context(), root, spec); !errors.Is(err, ErrPrivilegeEscalation) {
			t.Errorf("a child got more than its parent has left: %v", err)
		}
		if err := m.Reserve(t.Context(), root, payCall("50"), store.LeaseHold{Key: "run/2", Holder: "a"}); err != nil {
			t.Fatal(err)
		}
		refused("over the total", root, func(c *AuthContext) { c.Amount = dec("0.01") }, ErrLeaseTotal)
		for _, h := range []string{"a", "b"} {
			if err := m.Settle(t.Context(), hold(h), false); err != nil {
				t.Fatal(err)
			}
		}
		// What a child spends counts for its parent.
		child, err := m.Attenuate(t.Context(), root, func() Lease { s := spec; s.MaxTotalAmount = *dec("50"); return s }())
		if err != nil {
			t.Fatal(err)
		}
		if err := m.AuthorizeAndConsumeWithContext(t.Context(), child, payCall("30.5")); err != nil {
			t.Fatal(err)
		}
		refused("over the total of the parent", root, func(c *AuthContext) { c.Amount = dec("19.51") }, ErrLeaseTotal)
		if err := m.AuthorizeAndConsumeWithContext(t.Context(), root, payCall("19.5")); err != nil {
			t.Errorf("exactly the rest: %v", err)
		}
	})
}

func TestTokenTotalUnderConcurrency(t *testing.T) {
	onEachManager(t, func(t *testing.T, m *Manager) {
		spec := payRoot()
		spec.MaxCalls = 100
		root, err := m.Issue(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		var ok atomic.Int32
		var wg sync.WaitGroup
		for range 24 {
			wg.Go(func() {
				switch err := m.AuthorizeAndConsumeWithContext(t.Context(), root, payCall("0.1")); {
				case err == nil:
					ok.Add(1)
				case !errors.Is(err, ErrLeaseTotal):
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if ok.Load() != 10 {
			t.Fatalf("%d calls of 100 tokens each went through, of 1000 tokens", ok.Load())
		}
	})
}

func TestIssueRefusesUnclearTotals(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(id)
	for name, change := range map[string]func(*Lease){
		"a total without a currency": func(l *Lease) { l.Currency = "" },
		"an unknown currency":        func(l *Lease) { l.Currency = "EURO" },
		"a currency that is no more": func(l *Lease) { l.Currency = "DEM" },
		"a negative amount":          func(l *Lease) { l.MaxAmount = *dec("-1") },
		"a negative total":           func(l *Lease) { l.MaxTotalAmount = *dec("-0.01") },
		"negative tokens":            func(l *Lease) { l.MaxTotalTokens = -1 },
	} {
		spec := payRoot()
		change(&spec)
		if _, err := m.Issue(t.Context(), spec); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
