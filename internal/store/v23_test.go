package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
)

// Concurrent calls cannot exceed a total, on the lease or on an ancestor, and what
// was not sent comes back to the last digit.
func TestLeaseTotalsUnderConcurrency(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		ctx := t.Context()
		const now, later = "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
		for _, id := range []string{"root", "left", "right"} {
			if err := st.InsertLease(ctx, LeaseRow{LeaseID: id, LeaseJSON: "{}", MaxCalls: 1000, ExpiresAt: later, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
		}
		// The root allows 1.00 for both children together, which is ten calls of 0.1.
		// With float64 the tenth sum is 0.9999999999999999, and an eleventh call is close.
		totals := map[string]LeaseSpend{"root": {Amount: model.MustDecimal("1.00"), Tokens: 1 << 60}, "left": {Amount: model.MustDecimal("0.8")}, "right": {Amount: model.MustDecimal("0.8")}}
		charge := func(leaf string) LeaseCharge {
			return LeaseCharge{LeaseID: leaf, AncestorIDs: []string{"root"}, Spend: LeaseSpend{Amount: model.MustDecimal("0.1"), Tokens: 7}, Totals: totals}
		}
		used := func(id string) LeaseSpend {
			row, _, err := st.GetLease(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return row.Used
		}
		var wg sync.WaitGroup
		var ok atomic.Int32
		var holds [40]LeaseHold
		for i := range holds {
			wg.Go(func() {
				h := LeaseHold{fmt.Sprint("k", i), "h"}
				err := st.ReserveLeaseCall(ctx, h, charge([]string{"left", "right"}[i%2]), now)
				switch {
				case err == nil:
					holds[i] = h
					ok.Add(1)
				case !errors.Is(err, ErrLeaseTotal):
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if ok.Load() != 10 || used("root") != (LeaseSpend{model.MustDecimal("1"), 70}) {
			t.Fatalf("%d calls went through, and the root has spent %+v", ok.Load(), used("root"))
		}
		if l, r := used("left"), used("right"); l.Amount.Add(r.Amount) != model.MustDecimal("1") || l.Tokens+r.Tokens != 0 {
			t.Fatalf("the children have spent %+v and %+v", l, r)
		}
		for _, h := range holds {
			if h.Key == "" {
				continue
			}
			for range 2 { // the second time changes nothing
				if err := st.SettleLeaseCall(ctx, h, false, now); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, id := range []string{"root", "left", "right"} {
			if used(id) != (LeaseSpend{}) {
				t.Errorf("%s still has %+v", id, used(id))
			}
		}
	})
}

func TestLeaseTotalsRefuse(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		const now = "2026-01-01T00:00:00Z"
		if err := st.InsertLease(t.Context(), LeaseRow{LeaseID: "l", LeaseJSON: "{}", MaxCalls: 100, ExpiresAt: "2099-01-01T00:00:00Z", UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		limit := LeaseSpend{Amount: model.MustDecimal("9007199254740993"), Tokens: 100}
		reserve := func(hold LeaseHold, amount string, tokens int64) error {
			return st.ReserveLeaseCall(t.Context(), hold, LeaseCharge{LeaseID: "l", Spend: LeaseSpend{model.MustDecimal(amount), tokens}, Totals: map[string]LeaseSpend{"l": limit}}, now)
		}
		for i, c := range []struct {
			amount string
			tokens int64
			want   error
		}{
			{"9007199254740992", 60, nil},
			{"2", 0, ErrLeaseTotal}, // a float64 has no 2^53+1
			{"-1", 0, ErrLeaseTotal},
			{"0", -1, ErrLeaseTotal},
			{"0", 41, ErrLeaseTotal},
			{"0", 1<<63 - 1, ErrLeaseTotal}, // the sum would not fit into an int64
			{"1", 40, nil},
			{"0.00000000000000000001", 0, ErrLeaseTotal},
			{"0", 0, nil},
		} {
			if err := reserve(LeaseHold{fmt.Sprint(i), "h"}, c.amount, c.tokens); !errors.Is(err, c.want) {
				t.Errorf("%s and %d tokens: %v, want %v", c.amount, c.tokens, err, c.want)
			}
		}
		// The same dispatch again is not charged again.
		if err := reserve(LeaseHold{"0", "other"}, "9007199254740992", 60); err != nil {
			t.Error(err)
		}
	})
}

// What a lease has spent can be read again up to the longest total that there is.
func TestLongestLeaseTotal(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		const now = "2026-01-01T00:00:00Z"
		if err := st.InsertLease(t.Context(), LeaseRow{LeaseID: "l", LeaseJSON: "{}", MaxCalls: 100, ExpiresAt: "2099-01-01T00:00:00Z", UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		nines := strings.Repeat("9", 500)
		limit, tiny := model.MustDecimal(nines+"."+nines), model.MustDecimal("0."+strings.Repeat("0", 499)+"1")
		for i, c := range []struct {
			amount model.Decimal
			want   error
		}{{limit.Sub(tiny), nil}, {tiny.Add(tiny), ErrLeaseTotal}, {tiny, nil}, {tiny, ErrLeaseTotal}} {
			err := st.ReserveLeaseCall(t.Context(), LeaseHold{fmt.Sprint(i), "h"}, LeaseCharge{LeaseID: "l", Spend: LeaseSpend{Amount: c.amount}, Totals: map[string]LeaseSpend{"l": {Amount: limit}}}, now)
			if !errors.Is(err, c.want) {
				t.Errorf("call %d: %v, want %v", i, err, c.want)
			}
		}
		if row, ok, err := st.GetLease(t.Context(), "l"); err != nil || !ok || row.Used.Amount != limit {
			t.Errorf("the row cannot be read: %v", err)
		}
	})
}

// Which other run stands in the way of a second one with the same effect.
func TestRegisterEffect(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := func(d time.Duration) time.Time { return time.Date(2026, 1, 1, 0, 0, 10, 0, time.UTC).Add(d) }
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		register := func(run, tenant, digest string, now time.Time) string {
			t.Helper()
			other, err := st.RegisterEffect(t.Context(), EffectIdentity{RunID: run, TenantID: tenant, Digest: digest, Now: now, Window: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			return other
		}
		for name, c := range map[string]struct {
			moves       []string
			disposition string
			soon, late  bool // stands in the way within the window, and after it
		}{
			"new":               {[]string{StatePending}, "", true, false},
			"to try again":      {[]string{StatePending, StateRetryableConflict}, "", true, false},
			"waits":             {[]string{StatePending, StateAwaitingApproval}, "", true, true},
			"on its way":        {[]string{StatePending, StateDispatched}, "", true, true},
			"unknown":           {[]string{StatePending, StateDispatched, StateUncertain}, "", true, true},
			"reported":          {[]string{StatePending, StateDispatched, StateReported}, "", true, false},
			"failed":            {[]string{StatePending, StateDispatched, StateFailed}, "", false, false},
			"denied":            {[]string{StatePending, StateAwaitingApproval, StateFailed}, "", false, false},
			"found succeeded":   {[]string{StatePending, StateDispatched, StateUncertain}, DispositionSucceeded, true, false},
			"found failed":      {[]string{StatePending, StateDispatched, StateUncertain}, DispositionFailed, false, false},
			"found rolled back": {[]string{StatePending, StateDispatched, StateUncertain}, DispositionRolledBack, false, false},
		} {
			for _, id := range []string{"-1", "-2", "-3", "-4"} {
				awakeRun(t, st, name+id, "")
			}
			if o := register(name+"-1", "acme", name, at(0)); o != "" {
				t.Fatalf("%s: the first run meets %q", name, o)
			}
			moveRun(t, st, name+"-1", c.moves...)
			if c.disposition != "" {
				run, err := st.GetRunByID(t.Context(), name+"-1")
				if err != nil {
					t.Fatal(err)
				}
				run.ReconciliationDisposition, run.ReconciliationReason, run.ReconciliationActor = c.disposition, "r", "op"
				seenAt := run.UpdatedAt
				run.ReconciledAt, run.UpdatedAt = awakeAt(5), awakeAt(5)
				if err := st.Reconcile(t.Context(), id, *run, seenAt, proof.Event{RunID: run.ID, EventType: proof.EventReconciled, TimestampUTC: awakeAt(5), Actor: "op"}); err != nil {
					t.Fatal(err)
				}
			}
			want := func(on bool) string {
				if on {
					return name + "-1"
				}
				return ""
			}
			if o := register(name+"-2", "acme", name, at(time.Minute)); o != want(c.soon) {
				t.Errorf("%s: within the window the second run meets %q", name, o)
			}
			if o := register(name+"-3", "globex", name, at(time.Minute)); o != "" {
				t.Errorf("%s: another tenant meets %q", name, o)
			}
			if o := register(name+"-4", "acme", name+" of another invoice", at(time.Minute)); o != "" {
				t.Errorf("%s: another effect meets %q", name, o)
			}
			moveRun(t, st, name+"-2", StatePending, StateFailed)
			awakeRun(t, st, name+"-5", "")
			if o := register(name+"-5", "acme", name, at(2*time.Hour)); o != want(c.late) {
				t.Errorf("%s: after the window a later run meets %q", name, o)
			}
		}

		// Of two that were not sent the first goes on, however often they ask.
		awakeRun(t, st, "a", "")
		awakeRun(t, st, "b", "")
		for range 2 {
			if a, b := register("a", "acme", "pair", at(0)), register("b", "acme", "pair", at(0)); a != "" || b != "a" {
				t.Fatalf("a meets %q and b %q", a, b)
			}
		}
		// Once a person has sent the second one, the first has to wait as well.
		moveRun(t, st, "b", StatePending, StateDispatched)
		if a := register("a", "acme", "pair", at(0)); a != "b" {
			t.Fatalf("a meets %q after b was sent", a)
		}
		// Who comes back after the window stands behind those that came since.
		awakeRun(t, st, "c", "")
		awakeRun(t, st, "d", "")
		if c, d, again := register("c", "acme", "late", at(0)), register("d", "acme", "late", at(2*time.Hour)), register("c", "acme", "late", at(2*time.Hour)); c != "" || d != "" || again != "d" {
			t.Fatalf("c meets %q, d %q, and c again %q", c, d, again)
		}
		if _, err := st.RegisterEffect(context.Background(), EffectIdentity{RunID: "a", Digest: "d", Now: at(0)}); err == nil {
			t.Error("an identity without a window was taken")
		}
	})
}

// Of many runs with one effect that start at the same time, one goes on.
func TestRegisterEffectUnderConcurrency(t *testing.T) {
	onEachAwakeStore(t, func(t *testing.T, st awakeStore) {
		const runs = 24
		for i := range runs {
			awakeRun(t, st, fmt.Sprint("r", i), "")
		}
		var free atomic.Int32
		var wg sync.WaitGroup
		for i := range runs {
			wg.Go(func() {
				other, err := st.RegisterEffect(t.Context(), EffectIdentity{RunID: fmt.Sprint("r", i), TenantID: "acme", Digest: "same", Now: time.Now(), Window: time.Hour})
				if err != nil {
					t.Error(err)
				}
				if other == "" {
					free.Add(1)
				}
			})
		}
		wg.Wait()
		if free.Load() != 1 {
			t.Fatalf("%d of %d runs go on", free.Load(), runs)
		}
	})
}
