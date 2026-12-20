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
	l, err := k.Leases.Issue(lease.Lease{
		AllowedActions: []string{"pay"},
		ResourcePrefix: "acct:",
		MaxCalls:       1,
		MaxAmount:      50,
		ExpiresAt:      time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	lJSON, _ := json.Marshal(l)

	// Hold lock on acct:1.
	holderTok, err := k.Concurrency.Acquire("acct:1", "holder-run", "holder", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	req := guard.Request{
		AgentID:     "worker-1",
		ActionName:  "pay",
		ResourceKey: "acct:1",
		RawLease:    string(lJSON),
	}
	gp := config.GuardPolicy{AmountField: "payment.amount"}

	// While acct:1 is locked -> ErrResourceConflict, and lease budget (1) must remain UNSPENT!
	if _, err := k.CheckExecutionAndAcquire(req, gp, map[string]any{"payment": map[string]any{"amount": 25.0}}); !errors.Is(err, guard.ErrResourceConflict) {
		t.Fatalf("expected ErrResourceConflict while locked, got %v", err)
	}
	// Release lock -> same 1-call lease MUST succeed now!
	if err := k.Concurrency.Abort(holderTok); err != nil {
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
	if err := k.CommitFence(tok); err != nil {
		t.Fatalf("commit fence: %v", err)
	}

	// 3. H-4: Tx quarantine blocks TxID without blocking unrelated agents; "*" wildcard blocks everyone.
	if _, err := k.Airlock.Quarantine("tx_bad_1", "bad saga"); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent", TxID: "tx_bad_1"}, config.GuardPolicy{}); !errors.Is(err, guard.ErrQuarantined) {
		t.Fatalf("expected tx quarantine to block tx_bad_1, got %v", err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent", TxID: "tx_good_2"}, config.GuardPolicy{}); err != nil {
		t.Fatalf("unrelated tx should be allowed, got %v", err)
	}
	if _, err := k.Airlock.Quarantine("*", "emergency stop"); err != nil {
		t.Fatal(err)
	}
	if err := k.CheckIdentityAndEpoch(guard.Request{AgentID: "clean-agent"}, config.GuardPolicy{}); !errors.Is(err, guard.ErrQuarantined) {
		t.Fatalf("expected wildcard * quarantine to block all agents, got %v", err)
	}

	// 4. M-g: StartLeaseRenewerWithFence calls onLeaseLost when RenewDispatchLease reports lost lease.
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	_ = st.CreateRun(context.Background(), store.RunRecord{
		ID: "run_renew_lost", ActionName: "a", IdempotencyKey: "k_rl", State: "PENDING", CreatedAt: now, UpdatedAt: now,
	})
	gen, _, _ := st.ClaimDispatchLease(context.Background(), "run_renew_lost", "PENDING", "owner-A", time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano), now)
	// Simulate recovery transitioning run out of DISPATCHED so lease is lost.
	_, _ = st.ClaimTransition(context.Background(), "run_renew_lost", "DISPATCHED", "UNCERTAIN", 0, "lost", now)

	var lostCalled atomic.Bool
	done := make(chan struct{})
	stop := guard.StartLeaseRenewerWithFence(context.Background(), st, "run_renew_lost", "owner-A", gen, 150*time.Millisecond, nil, nil, func() {
		if lostCalled.CompareAndSwap(false, true) {
			close(done)
		}
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected onLeaseLost callback to fire when dispatch lease was lost")
	}
	stop()
}
