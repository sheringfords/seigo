package store

import (
	"context"
	"testing"
	"time"
)

// Round 5 B1-M1: a PENDING run whose creator crashed is recovered to
// RETRYABLE_CONFLICT after the stale window, never before, and never from any
// other state.
func TestRecoverStalePending(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	mk := func(id, state string, age time.Duration) RunRecord {
		ts := now.Add(-age).Format(time.RFC3339Nano)
		r := RunRecord{ID: id, ActionName: "a.b", IdempotencyKey: "k-" + id, Inputs: map[string]string{}, InputHash: "h", State: state, CreatedAt: ts, UpdatedAt: ts}
		if _, _, err := st.CreateRunIfNotExists(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	fresh := mk("fresh", StatePending, time.Second)
	if ok, err := RecoverStalePending(ctx, st, &fresh, time.Minute, now); ok || err != nil || fresh.State != StatePending {
		t.Fatalf("fresh PENDING must not be recovered: ok=%v err=%v state=%s", ok, err, fresh.State)
	}
	stale := mk("stale", StatePending, time.Hour)
	if ok, err := RecoverStalePending(ctx, st, &stale, time.Minute, now); !ok || err != nil || stale.State != StateRetryableConflict {
		t.Fatalf("stale PENDING must be recovered: ok=%v err=%v state=%s", ok, err, stale.State)
	}
	// Losing the CAS race (state already moved on) is a no-op.
	lost := stale
	lost.State = StatePending
	lost.UpdatedAt = now.Add(-time.Hour).Format(time.RFC3339Nano)
	if ok, err := RecoverStalePending(ctx, st, &lost, time.Minute, now); ok || err != nil || lost.State != StateRetryableConflict {
		t.Fatalf("CAS loser must observe the winner: ok=%v err=%v state=%s", ok, err, lost.State)
	}
	waiting := mk("waiting", StateAwaitingApproval, time.Hour)
	if ok, _ := RecoverStalePending(ctx, st, &waiting, time.Minute, now); ok {
		t.Fatal("only PENDING may be recovered")
	}
}
