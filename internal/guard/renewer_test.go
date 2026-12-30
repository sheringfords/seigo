package guard_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

// renewals answers the renewals of a lease. No other method is called.
type renewals struct {
	store.Backend
	answer func(n int64, r store.Renew) (time.Duration, bool, error)
	n      atomic.Int64
}

func (s *renewals) RenewDispatchLease(ctx context.Context, r store.Renew) (time.Duration, bool, error) {
	if ctx.Err() != nil {
		return 0, false, ctx.Err()
	}
	return s.answer(s.n.Add(1), r)
}

// A renewal that fails is no renewal. The call is cut off when the last lease that is
// known to be stored has passed, not earlier and not never.
func TestLostWhenNoRenewalIsStored(t *testing.T) {
	down := errors.New("the database is down")
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	const lease = 600 * time.Millisecond
	for name, c := range map[string]struct {
		answer   func(n int64, r store.Renew) (time.Duration, bool, error)
		lost     bool
		from, to time.Duration // since the claim
	}{
		"every renewal fails":     {func(int64, store.Renew) (time.Duration, bool, error) { return 0, false, down }, true, lease - 50*time.Millisecond, lease + time.Second},
		"every renewal hangs":     {func(int64, store.Renew) (time.Duration, bool, error) { <-hang; return 0, false, down }, true, lease - 50*time.Millisecond, lease + time.Second},
		"the claim is gone":       {func(int64, store.Renew) (time.Duration, bool, error) { return 0, false, nil }, true, 0, lease - 50*time.Millisecond},
		"every renewal is stored": {func(_ int64, r store.Renew) (time.Duration, bool, error) { return r.For, true, nil }, false, 0, 0},
		"one fails and the next is stored": {func(n int64, r store.Renew) (time.Duration, bool, error) {
			if n%2 == 1 {
				return 0, false, down
			}
			return r.For, true, nil
		}, false, 0, 0},
		// The attempt ends, so the store gives less than was asked for, and then nothing.
		"the store gives less": {func(n int64, r store.Renew) (time.Duration, bool, error) {
			if n == 1 {
				return 300 * time.Millisecond, true, nil
			}
			return 0, false, down
		}, true, 250 * time.Millisecond, 550 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int64
			lost := make(chan time.Duration, 10)
			begun := time.Now()
			stop := guard.StartLeaseRenewer(t.Context(), guard.Renewal{Store: &renewals{answer: c.answer}, RunID: "r", Owner: "o", Generation: 1,
				TTL: lease, Every: 100 * time.Millisecond, Until: begun.Add(lease), Lost: func() {
					calls.Add(1)
					lost <- time.Since(begun)
				}})
			select {
			case at := <-lost:
				if !c.lost || at < c.from || at > c.to {
					t.Errorf("lost after %s", at)
				}
			case <-time.After(2 * lease):
				if c.lost {
					t.Error("the call goes on without a lease")
				}
			}
			if name != "every renewal hangs" {
				stop()
			}
			time.Sleep(lease / 3)
			if n := calls.Load(); n > 1 || n == 1 && !c.lost {
				t.Errorf("Lost was called %d times", n)
			}
		})
	}

	// Whoever is done with the call is not told that it lost the claim.
	var told atomic.Bool
	stop := guard.StartLeaseRenewer(t.Context(), guard.Renewal{Store: &renewals{answer: func(int64, store.Renew) (time.Duration, bool, error) { return 0, false, down }},
		RunID: "r", Owner: "o", Generation: 1, TTL: 200 * time.Millisecond, Until: time.Now().Add(200 * time.Millisecond), Lost: func() { told.Store(true) }})
	stop()
	time.Sleep(300 * time.Millisecond)
	if told.Load() {
		t.Error("Lost was called after stop")
	}
}
