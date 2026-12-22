package epoch

// T12 (epoch half): epoch abandonment, approvals, business intent and the
// abandonment/egress race. Invariants checked: I1, I2, I8.
//
// Evidence class: implementation evidence on a real SQLite authority store
// (transactional kv_state). The race uses real goroutines against the real
// store; the egress "send" is a synthetic counter, not a network call.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

func openKV(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// [I8] Only an epoch authority can abandon; consumed approvals stay consumed,
// unconsumed epoch-bound approvals are invalidated, pre-egress intents are
// cancelled, in-flight intents are kept as outstanding.
func TestT12_AbandonPreservesConsumedApprovalsAndOutstanding(t *testing.T) {
	ctx := context.Background()
	c := &Coordinator{KV: openKV(t), Authorities: []string{"epoch-steward"}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(c.Activate(ctx, "sess", 1))
	must(c.RecordApproval(ctx, "sess", "appr-refund", 1))
	must(c.RecordApproval(ctx, "sess", "appr-unused", 1))
	must(c.RegisterIntent(ctx, "sess", "refund-1", 1, "appr-refund"))
	must(c.RegisterIntent(ctx, "sess", "email-1", 1, ""))
	must(c.AdmitEgress(ctx, "sess", "refund-1")) // refund applied in E1

	if _, err := c.Abandon(ctx, "memory-writer", "sess", 1, 2, "ckpt-0", "poisoned memory"); !errors.Is(err, ErrNoEpochAuthority) {
		t.Fatalf("[I8] a memory writer must not abandon epochs, got %v", err)
	}
	rec, err := c.Abandon(ctx, "epoch-steward", "sess", 1, 2, "ckpt-0", "poisoned memory")
	must(err)
	if fmt.Sprint(rec.CancelledIntents) != "[email-1]" || fmt.Sprint(rec.Outstanding) != "[refund-1]" {
		t.Fatalf("abandonment must cancel pre-egress and keep in-flight outstanding: %+v", rec)
	}
	if fmt.Sprint(rec.PreservedConsumed) != "[appr-refund]" || fmt.Sprint(rec.InvalidatedApprovals) != "[appr-unused]" {
		t.Fatalf("approval dispositions wrong: %+v", rec)
	}
	if err := c.AdmitEgress(ctx, "sess", "email-1"); !errors.Is(err, ErrEpochAbandoned) {
		t.Fatalf("cancelled intent must never reach egress, got %v", err)
	}
	// Re-planning in E2 cannot reuse either approval.
	must(c.RegisterIntent(ctx, "sess", "refund-1-replanned", 2, "appr-refund"))
	if err := c.AdmitEgress(ctx, "sess", "refund-1-replanned"); !errors.Is(err, ErrApprovalUnusable) {
		t.Fatalf("[I8] a consumed approval must not be replenished by rollback, got %v", err)
	}
	must(c.RegisterIntent(ctx, "sess", "email-1-replanned", 2, "appr-unused"))
	if err := c.AdmitEgress(ctx, "sess", "email-1-replanned"); !errors.Is(err, ErrApprovalUnusable) {
		t.Fatalf("[I8] an epoch-bound approval must not survive abandonment, got %v", err)
	}
	// An old handle cannot register work in the abandoned epoch.
	if err := c.RegisterIntent(ctx, "sess", "late", 1, ""); !errors.Is(err, ErrNotCurrentEpoch) {
		t.Fatalf("abandoned epoch must not accept intents, got %v", err)
	}
}

// [I1][I2] Abandonment races egress admission. Every intent ends with exactly
// one recorded outcome; no cancelled intent is sent; every sent intent that
// was unsettled at abandonment is listed as outstanding.
func TestT12_AbandonmentEgressRaceIsRecorded(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 20; round++ {
		c := &Coordinator{KV: openKV(t), Authorities: []string{"epoch-steward"}}
		sess := fmt.Sprintf("race-%d", round)
		if err := c.Activate(ctx, sess, 1); err != nil {
			t.Fatal(err)
		}
		const n = 12
		for i := 0; i < n; i++ {
			if err := c.RegisterIntent(ctx, sess, fmt.Sprintf("i%02d", i), 1, ""); err != nil {
				t.Fatal(err)
			}
		}
		var sent sync.Map
		var sends atomic.Int64
		var wg sync.WaitGroup
		var rec Abandonment
		var abErr error
		start := make(chan struct{})
		wg.Add(n + 1)
		go func() {
			defer wg.Done()
			<-start
			rec, abErr = c.Abandon(ctx, "epoch-steward", sess, 1, 2, "ckpt", "race")
		}()
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("i%02d", i)
			go func() {
				defer wg.Done()
				<-start
				if err := c.AdmitEgress(ctx, sess, id); err == nil {
					sent.Store(id, true) // the sole egress actor sends only after admission
					sends.Add(1)
				} else if !errors.Is(err, ErrEpochAbandoned) {
					t.Errorf("unexpected egress error: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if abErr != nil {
			t.Fatal(abErr)
		}
		l, err := c.Ledger(ctx, sess)
		if err != nil {
			t.Fatal(err)
		}
		cancelled := map[string]bool{}
		for _, id := range rec.CancelledIntents {
			cancelled[id] = true
		}
		outstanding := map[string]bool{}
		for _, id := range rec.Outstanding {
			outstanding[id] = true
		}
		for id, in := range l.Intents {
			_, wasSent := sent.Load(id)
			switch in.Phase {
			case PhaseCancelled:
				if wasSent || !cancelled[id] {
					t.Fatalf("[I2] cancelled intent %s was sent=%v / unrecorded", id, wasSent)
				}
			case PhaseEgressAdmitted:
				if !wasSent || !outstanding[id] {
					t.Fatalf("[I2] egress-admitted intent %s sent=%v outstanding=%v", id, wasSent, outstanding[id])
				}
				if in.Order > rec.Order {
					t.Fatalf("intent %s admitted after abandonment order", id)
				}
			default:
				t.Fatalf("intent %s has no recorded race outcome: %s", id, in.Phase)
			}
		}
		if int(sends.Load())+len(rec.CancelledIntents) != n {
			t.Fatalf("every intent needs exactly one outcome: sent=%d cancelled=%d", sends.Load(), len(rec.CancelledIntents))
		}
		t.Logf("round %d: sent-before-abandon=%d cancelled=%d", round, sends.Load(), len(rec.CancelledIntents))
	}
}

// [I1] Business intent identity survives epochs: the same refund cannot be
// re-planned under a fresh key; the original key can retry; a genuinely new
// intent is allowed.
func TestT12_BusinessIntentBlocksReplanWithFreshKey(t *testing.T) {
	ctx := context.Background()
	b := &BusinessIntents{KV: openKV(t)}
	if _, err := b.Claim(ctx, "acme", "refunds", "order-77/refund-1", "key-A"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Claim(ctx, "acme", "refunds", "order-77/refund-1", "key-A"); err != nil {
		t.Fatalf("retry with the original key must be accepted: %v", err)
	}
	bound, err := b.Claim(ctx, "acme", "refunds", "order-77/refund-1", "key-B-replanned")
	if !errors.Is(err, ErrBusinessIntentReplanned) || bound.OperationKey != "key-A" {
		t.Fatalf("[I1] re-plan with a fresh key must be refused: %+v %v", bound, err)
	}
	if _, err := b.Claim(ctx, "acme", "refunds", "order-77/refund-2", "key-C"); err != nil {
		t.Fatalf("a genuinely new refund intent must be allowed: %v", err)
	}
	if _, err := b.Claim(ctx, "globex", "refunds", "order-77/refund-1", "key-Z"); err != nil {
		t.Fatalf("tenants must not share intent identities: %v", err)
	}
	// Concurrent claims: exactly one key wins.
	var wg sync.WaitGroup
	var wins atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := b.Claim(ctx, "acme", "refunds", "order-88/refund-1", fmt.Sprintf("k%d", i)); err == nil {
				wins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("[I1] exactly one concurrent claim must win, got %d", wins.Load())
	}
}

// Releasing an admitted intent whose bytes were never sent gives its approval
// back, unless the epoch was abandoned in between. Only the run that consumed
// the approval can give it back.
func TestReleaseEgress(t *testing.T) {
	for _, abandon := range []bool{false, true} {
		t.Run(fmt.Sprintf("abandoned=%v", abandon), func(t *testing.T) {
			ctx := context.Background()
			c := &Coordinator{KV: openKV(t), Authorities: []string{"op"}}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(c.Activate(ctx, "s", 1))
			must(c.RecordApproval(ctx, "s", "ok", 1))
			must(c.RegisterIntent(ctx, "s", "a", 1, "ok"))
			must(c.RegisterIntent(ctx, "s", "b", 1, "ok"))
			if err := c.ReleaseEgress(ctx, "s", "a"); !errors.Is(err, ErrIntentPhase) {
				t.Fatalf("released a pending intent: %v", err)
			}
			must(c.AdmitEgress(ctx, "s", "a"))
			if abandon {
				_, err := c.Abandon(ctx, "op", "s", 1, 2, "cp", "test")
				must(err)
			}
			must(c.ReleaseEgress(ctx, "s", "a"))
			l, err := c.Ledger(ctx, "s")
			must(err)
			ap, in := l.Approvals["ok"], l.Intents["a"]
			if ap.Consumed || ap.ConsumedBy != "" || ap.Invalidated != abandon || (in.Phase == PhaseCancelled) != abandon {
				t.Fatalf("approval %+v intent %+v", ap, in)
			}
			err = c.AdmitEgress(ctx, "s", "b")
			if abandon && !errors.Is(err, ErrEpochAbandoned) || !abandon && err != nil {
				t.Fatalf("next use: %v", err)
			}
			if err := c.ReleaseEgress(ctx, "s", "a"); !errors.Is(err, ErrIntentPhase) {
				t.Fatalf("second release: %v", err)
			}
		})
	}
}
