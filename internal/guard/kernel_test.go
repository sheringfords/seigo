package guard_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestGuardKernel_WildcardTxQuarantine_DottedShadow_FenceBeforeLease_Renewer(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}

	k := guard.New(st, id)

	// 1. M-f: Fence is acquired BEFORE lease is charged — a transient 409 must NOT burn lease budget!
	l, err := k.Leases.Issue(t.Context(), lease.Lease{
		AllowedActions: []string{"pay"},
		ResourcePrefix: "acct:",
		MaxCalls:       1,
		MaxAmount:      model.MustDecimal("50"),
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	lJSON, _ := json.Marshal(l)

	// Hold lock on acct:1.
	holderTok, err := k.Concurrency.Acquire(t.Context(), "acct:1", "holder-run", "holder", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	req := guard.Request{
		AgentID:     "worker-1",
		ActionName:  "pay",
		ResourceKey: "acct:1",
		// What the call touches is the server's word, never the resource key.
		DefaultResource: "acct:1",
		RawLease:        string(lJSON),
	}
	gp := config.GuardPolicy{AmountField: "payment.amount"}

	// While acct:1 is locked -> ErrResourceConflict, and lease budget (1) must remain UNSPENT!
	if _, err := k.CheckExecutionAndAcquire(req, gp, map[string]any{"payment": map[string]any{"amount": 25.0}}); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("expected ErrResourceConflict while locked, got %v", err)
	}
	// Release lock -> same 1-call lease MUST succeed now!
	if err := k.Concurrency.Abort(t.Context(), holderTok); err != nil {
		t.Fatal(err)
	}

	// 2. H-3: Literal dotted key shadowing nested payment.amount MUST fail closed (and release fence!).
	shadowParams := map[string]any{
		"payment.amount": 1.0,
		"payment":        map[string]any{"amount": 99999.0},
	}
	if _, err := k.CheckExecutionAndAcquire(req, gp, shadowParams); !errors.Is(err, guard.ErrLeaseDenied) {
		t.Fatalf("expected ErrLeaseDenied on shadowed dotted key, got %v", err)
	}

	// Valid nested amount=25 succeeds now (proving fence was aborted on shadow denial AND lease still had 1 call!).
	tok, err := k.CheckExecutionAndAcquire(req, gp, map[string]any{"payment": map[string]any{"amount": 25.0}})
	if err != nil {
		t.Fatalf("expected valid nested amount to succeed, got %v", err)
	}
	if err := k.CommitFence(t.Context(), tok); err != nil {
		t.Fatalf("commit fence: %v", err)
	}

	// 3. H-4: Tx quarantine blocks TxID without blocking unrelated agents; "*" wildcard blocks everyone.
	if _, err := k.Airlock.Quarantine(t.Context(), "tx_bad_1", "bad saga"); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent", TxID: "tx_bad_1"}, config.GuardPolicy{}); !errors.Is(err, guard.ErrQuarantined) {
		t.Fatalf("expected tx quarantine to block tx_bad_1, got %v", err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent", TxID: "tx_good_2"}, config.GuardPolicy{}); err != nil {
		t.Fatalf("unrelated tx should be allowed, got %v", err)
	}
	if _, err := k.Airlock.Quarantine(t.Context(), "*", "emergency stop"); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent"}, config.GuardPolicy{}); !errors.Is(err, guard.ErrQuarantined) {
		t.Fatalf("expected wildcard * quarantine to block all agents, got %v", err)
	}

	// 4. M-g: StartLeaseRenewer calls Lost when RenewDispatchLease reports lost lease.
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_renew_lost", ActionName: "a", IdempotencyKey: "k_rl", State: "PENDING", CreatedAt: now, UpdatedAt: now,
	})
	gen, _, _ := st.ClaimDispatchLease(context.Background(), "run_renew_lost", "PENDING", "owner-A", time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano), now)
	// Simulate recovery transitioning run out of DISPATCHED so lease is lost.
	_, _ = st.ClaimTransition(context.Background(), "run_renew_lost", "DISPATCHED", "UNCERTAIN", 0, "lost", now)

	var lostCalled atomic.Bool
	done := make(chan struct{})
	stop := guard.StartLeaseRenewer(context.Background(), guard.Renewal{Store: st, RunID: "run_renew_lost", Owner: "owner-A", Generation: gen, TTL: 150 * time.Millisecond, Lost: func() {
		if lostCalled.CompareAndSwap(false, true) {
			close(done)
		}
	}})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected Lost callback to fire when dispatch lease was lost")
	}
	stop()
}

// B2-2: under a lease with max_amount, a call whose amount is absent, not a
// number, or also stated in the query string is refused, and the lease keeps
// its budget.
func TestLeaseAmountFailsClosed(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	k := guard.New(st, id)
	const post = "http:bank:post:/refunds"
	actions := []string{post, post + "?amount=9000", post + "?note=x&AMOUNT=1", post + "?a=%zz", post + "?note=x"}
	issue := func(maxAmount string) string {
		l, err := k.Leases.Issue(t.Context(), lease.Lease{AllowedActions: actions, MaxCalls: 2, MaxAmount: model.MustDecimal(maxAmount),
			ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(l)
		return string(raw)
	}
	limited, free := issue("50"), issue("0")
	gp := config.GuardPolicy{AmountField: "payment.amount"}
	call := func(raw, action string, params map[string]any) error {
		_, err := k.CheckExecutionAndAcquire(guard.Request{AgentID: "w", ActionName: action, RawLease: raw}, gp, params)
		return err
	}
	pay := func(v any) map[string]any { return map[string]any{"payment": map[string]any{"amount": v}} }
	for name, c := range map[string]struct {
		action string
		params map[string]any
	}{
		"no body":      {post, nil},
		"absent":       {post, map[string]any{"total": 9000.0}},
		"null":         {post, pay(nil)},
		"text":         {post, pay("a lot")},
		"over":         {post, pay(51.0)},
		"in the query": {actions[1], pay(1.0)},
		"query case":   {actions[2], pay(1.0)},
		"broken query": {actions[3], pay(1.0)},
	} {
		if err := call(limited, c.action, c.params); !errors.Is(err, guard.ErrLeaseDenied) {
			t.Errorf("%s: %v, want ErrLeaseDenied", name, err)
		}
	}
	for _, a := range []string{post, actions[4]} { // both calls of the budget are left
		if err := call(limited, a, pay(50.0)); err != nil {
			t.Errorf("control %s: %v", a, err)
		}
	}
	if err := call(free, actions[1], nil); err != nil {
		t.Errorf("a lease without a limit needs no amount: %v", err)
	}
}

// A lease for one currency and a number of tokens needs both in the call, and takes
// neither from the query string.
func TestLeaseCurrencyAndTokensFailClosed(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := guard.New(st, id)
	const post = "http:llm:post:/chat"
	actions := []string{post, post + "?currency=USD", post + "?limit=9"}
	l, err := k.Leases.Issue(t.Context(), lease.Lease{AllowedActions: actions, MaxCalls: 50, MaxTotalAmount: model.MustDecimal("0.3"), Currency: "EUR", MaxTotalTokens: 300,
		ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(l)
	call := func(action string, change map[string]any) error {
		params := map[string]any{"amount": 0.1, "currency": "eur", "limit": 100.0}
		for name, v := range change {
			if params[name] = v; v == nil {
				delete(params, name)
			}
		}
		_, err := k.CheckExecutionAndAcquire(guard.Request{AgentID: "w", ActionName: action, RawLease: string(raw)}, config.GuardPolicy{TokenField: "limit"}, params)
		return err
	}
	for name, c := range map[string]struct {
		action string
		change map[string]any
	}{
		"another currency":      {post, map[string]any{"currency": "USD"}},
		"no currency":           {post, map[string]any{"currency": nil}},
		"no text":               {post, map[string]any{"currency": 978.0}},
		"no such currency":      {post, map[string]any{"currency": "XXX"}},
		"currency in the query": {actions[1], nil},
		"no tokens":             {post, map[string]any{"limit": nil}},
		"half a token":          {post, map[string]any{"limit": 0.5}},
		"tokens below zero":     {post, map[string]any{"limit": -1.0}},
		"too many to count":     {post, map[string]any{"limit": "1e30"}},
		"tokens in the query":   {actions[2], nil},
	} {
		if err := call(c.action, c.change); !errors.Is(err, guard.ErrLeaseDenied) {
			t.Errorf("%s: %v, want ErrLeaseDenied", name, err)
		}
	}
	// 0.1 + 0.1 + 0.1 is 0.3 and not 0.30000000000000004.
	for i := range 3 {
		if err := call(post, nil); err != nil {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if err := call(post, map[string]any{"amount": 0.0, "limit": 0.0}); err != nil {
		t.Errorf("a call that costs nothing: %v", err)
	}
	if err := call(post, map[string]any{"limit": 0.0, "amount": json.Number("0.00000000000000000001")}); !errors.Is(err, guard.ErrLeaseDenied) {
		t.Errorf("over the total: %v", err)
	}
}
