package store

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testLeader(t *testing.T, backend Backend, name string, ttl time.Duration) *Leader {
	t.Helper()
	leader, err := NewLeader(backend, name, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return leader
}
func TestLeaderSQLiteContentionAndDurableEpoch(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	first, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	leaders := []*Leader{}
	for i := range 12 {
		backend := Backend(first)
		if i%2 == 1 {
			backend = second
		}
		leaders = append(leaders, testLeader(t, backend, "reconcile", time.Minute))
	}
	var winner atomic.Int32
	winner.Store(-1)
	var count atomic.Int32
	var wg sync.WaitGroup
	for i, leader := range leaders {
		wg.Go(func() {
			token, ok, err := leader.TryAcquire(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				if token.Epoch != 1 {
					t.Errorf("initial epoch %d", token.Epoch)
				}
				count.Add(1)
				winner.Store(int32(i))
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("leaders acquired=%d", count.Load())
	}
	leader := leaders[winner.Load()]
	renewed, err := leader.Renew(ctx)
	if err != nil || renewed.Epoch != 1 {
		t.Fatalf("renew: %v", err)
	}
	if err := leader.Release(ctx); err != nil {
		t.Fatal(err)
	}
	successor := testLeader(t, second, "reconcile", time.Minute)
	next, ok, err := successor.TryAcquire(ctx)
	if err != nil || !ok || next.Epoch != 2 {
		t.Fatalf("successor epoch=%d acquired=%v err=%v", next.Epoch, ok, err)
	}
	defer successor.Release(ctx)
	if _, err := leader.Renew(ctx); !errors.Is(err, ErrLeadershipLost) {
		t.Fatalf("released leader renewed: %v", err)
	}
	independent := testLeader(t, first, "lease-expiry", time.Minute)
	if _, ok, err := independent.TryAcquire(ctx); err != nil || !ok {
		t.Fatalf("independent scope blocked: %v", err)
	}
	if err := independent.Release(ctx); err != nil {
		t.Fatal(err)
	}
}
func TestLeaderExpiryAndStaleRelease(t *testing.T) {
	ctx := context.Background()
	backend, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	now := time.Now().UTC()
	a := testLeader(t, backend, "expiry", time.Second)
	b := testLeader(t, backend, "expiry", time.Second)
	a.now = func() time.Time { return now }
	b.now = a.now
	initial, ok, err := a.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	next, ok, err := b.TryAcquire(ctx)
	if err != nil || !ok || next.Epoch != initial.Epoch+1 {
		t.Fatalf("takeover: %v", err)
	}
	if err := a.Release(ctx); !errors.Is(err, ErrLeadershipLost) {
		t.Fatalf("stale release: %v", err)
	}
	if _, err := b.Renew(ctx); err != nil {
		t.Fatalf("stale release changed successor: %v", err)
	}
	now = now.Add(2 * time.Second)
	if _, err := b.Renew(ctx); !errors.Is(err, ErrLeadershipLost) {
		t.Fatalf("expired renewal accepted: %v", err)
	}
	again, ok, err := a.TryAcquire(ctx)
	if err != nil || !ok || again.Epoch != 3 {
		t.Fatalf("reacquisition: epoch=%d, %v", again.Epoch, err)
	}
	defer a.Release(ctx)
}
func TestLeaderLoopRenewsLongSweepAndCancels(t *testing.T) {
	backend, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	leader := testLeader(t, backend, "loop", 300*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan Leadership, 1)
	stopped := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- LeaderLoop(ctx, leader, 10*time.Millisecond, func(ctx context.Context, token Leadership) error {
			started <- token
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		})
	}()
	var token Leadership
	select {
	case token = <-started:
	case <-ctx.Done():
		t.Fatal("sweep never started")
	}
	// Wait until renewal advances the durable deadline beyond the initial one.
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		current, exists, err := backend.GetLeaderLease(ctx, "loop")
		if err != nil || !exists {
			t.Fatalf("lease missing: %v", err)
		}
		if current.ExpiresAt.After(token.ExpiresAt.Add(100 * time.Millisecond)) {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("long-running sweep not renewed")
		case <-ticker.C:
		}
	}
	contender := testLeader(t, backend, "loop", 300*time.Millisecond)
	if _, ok, err := contender.TryAcquire(ctx); err != nil || ok {
		t.Fatalf("second leader during live sweep: acquired=%v err=%v", ok, err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("loop cancellation: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("work not canceled before loop return")
	}
	if _, ok, err := contender.TryAcquire(context.Background()); err != nil || !ok {
		t.Fatalf("shutdown did not release: %v", err)
	}
	defer contender.Release(context.Background())
}
func TestLeaderLoopFailureReleasesLease(t *testing.T) {
	backend, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	leader := testLeader(t, backend, "failed", time.Second)
	failure := errors.New("reconciliation unavailable")
	if err := LeaderLoop(context.Background(), leader, time.Millisecond, func(context.Context, Leadership) error { return failure }); !errors.Is(err, failure) {
		t.Fatalf("work error lost: %v", err)
	}
	next := testLeader(t, backend, "failed", time.Second)
	token, ok, err := next.TryAcquire(context.Background())
	if err != nil || !ok || token.Epoch != 2 {
		t.Fatalf("failed loop retained lease: %v", err)
	}
	defer next.Release(context.Background())
}
func TestLeaderPostgresSessionLockAndFailover(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	backend, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	// A detached dedicated advisory-lock connection must not starve a 1-slot pool.
	name := "mesh-test-" + time.Now().Format("150405.000000000")
	a := testLeader(t, backend, name, 150*time.Millisecond)
	b := testLeader(t, backend, name, 150*time.Millisecond)
	token, ok, err := a.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatalf("postgres acquire: %v", err)
	}
	defer a.Release(context.Background())
	if _, ok, err := b.TryAcquire(ctx); err != nil || ok {
		t.Fatalf("postgres simultaneous leader: %v", err)
	}
	if _, err := a.Renew(ctx); err != nil {
		t.Fatalf("postgres renewal: %v", err)
	}
	// PgBouncer-safe mode does not hijack a session connection; verify a.conn is nil
	// and that failover occurs cleanly once the 150ms TTL elapses without renewal.
	if a.conn != nil {
		t.Fatal("expected PgBouncer-safe relational leader lease without hijacked session conn")
	}
	var next Leadership
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for {
		next, ok, err = b.TryAcquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-timer.C:
		}
	}
	defer b.Release(context.Background())
	if next.Epoch != token.Epoch+1 {
		t.Fatalf("postgres fencing epoch=%d", next.Epoch)
	}
	if _, err := a.Renew(ctx); err == nil {
		t.Fatal("disconnected leader renewed")
	}
	if err := b.Release(ctx); err != nil {
		t.Fatal(err)
	}
	final := testLeader(t, backend, name, time.Second)
	last, ok, err := final.TryAcquire(ctx)
	if err != nil || !ok || last.Epoch != next.Epoch+1 {
		t.Fatalf("advisory unlock/reacquire: %v", err)
	}
	defer final.Release(context.Background())
}

// Simulate a driver which stalls beyond the renewal deadline. Work cancellation
// must not depend on that driver returning or on advisory-lock cleanup finishing.
type blockedRenewBackend struct {
	Backend
	calls   atomic.Int32
	entered chan struct{}
	unblock chan struct{}
}

func (b *blockedRenewBackend) UpdateKV(ctx context.Context, namespace, key string, fn func([]byte, bool) ([]byte, error)) error {
	if namespace == leaderNamespace && b.calls.Add(1) == 2 {
		close(b.entered)
		<-b.unblock
		return errors.New("renewal storage unavailable")
	}
	return b.Backend.UpdateKV(ctx, namespace, key, fn)
}
func TestLeaderLoopExpiryCancelsWorkDuringBlockedRenewal(t *testing.T) {
	backend, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	blocked := &blockedRenewBackend{Backend: backend, entered: make(chan struct{}), unblock: make(chan struct{})}
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(blocked.unblock) }) }
	defer unblock()
	leader := testLeader(t, blocked, "blocked-renewal", 500*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- LeaderLoop(ctx, leader, time.Second, func(ctx context.Context, _ Leadership) error { <-ctx.Done(); close(stopped); return ctx.Err() })
	}()
	select {
	case <-blocked.entered:
	case <-ctx.Done():
		t.Fatal("renewal did not start")
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("expiry did not cancel work independently of blocked storage")
	}
	unblock()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("renewal failure reported success")
		}
	case <-ctx.Done():
		t.Fatal("loop did not join canceled work")
	}
}

func TestLeaderLoopUsesLocalDeadlineDespiteServerClockSkew(t *testing.T) {
	for _, skew := range []time.Duration{-time.Hour, time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			backend, err := Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer backend.Close()
			leader := testLeader(t, backend, "skew", 300*time.Millisecond)
			leader.now = func() time.Time { return time.Now().Add(skew) }
			before := time.Now()
			token, ok, err := leader.TryAcquire(context.Background())
			if err != nil || !ok {
				t.Fatal(err)
			}
			deadline := leader.renewDeadline()
			if deadline.Before(before.Add(leader.ttl)) || deadline.After(time.Now().Add(leader.ttl)) {
				t.Fatal("deadline used server wall clock", deadline)
			}
			if token.ExpiresAt.Sub(deadline) < skew-time.Second || token.ExpiresAt.Sub(deadline) > skew+time.Second {
				t.Fatal("fixture did not skew server clock")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
			defer cancel()
			started := time.Now()
			err = runLeader(ctx, leader, time.Second, token, func(ctx context.Context, _ Leadership) error { <-ctx.Done(); return ctx.Err() })
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) < 150*time.Millisecond {
				t.Fatalf("clock skew canceled live lease: %v", err)
			}
		})
	}
}
