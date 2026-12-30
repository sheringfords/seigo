package concurrency_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/store"
)

func lines(o concurrency.QueueOptions) *concurrency.Controller {
	c := concurrency.NewController()
	c.UseQueue(withDefaults(o))
	return c
}

func withDefaults(o concurrency.QueueOptions) concurrency.QueueOptions {
	if o.Depth == 0 {
		o.Depth = 1000
	}
	if o.PerTenant == 0 {
		o.PerTenant = 1000
	}
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	return o
}

func by(n int) concurrency.Claimant {
	return concurrency.Claimant{RunID: fmt.Sprint("run-", n), AgentID: fmt.Sprint("agent-", n)}
}

func locks(keys ...string) (out []concurrency.LockRequest) {
	for _, k := range keys {
		out = append(out, concurrency.LockRequest{ResourceKey: k})
	}
	return out
}

func mustAcquire(t *testing.T, c *concurrency.Controller, who concurrency.Claimant, ttl time.Duration, keys ...string) []concurrency.FenceToken {
	t.Helper()
	toks, err := c.AcquireAll(t.Context(), who, locks(keys...), ttl)
	if err != nil {
		t.Fatal(err)
	}
	return toks
}

func waiting(t *testing.T, c *concurrency.Controller, want int) {
	t.Helper()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		n, _ := c.QueueLoad()
		if n == want {
			return
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%d calls wait, want %d", n, want)
		}
	}
}

// Twenty writers of one key are served in the order in which they came, and each gets
// the next fence epoch.
func TestQueueIsFIFO(t *testing.T) {
	serve := func(t *testing.T, controllers ...*concurrency.Controller) {
		const writers = 20
		for _, c := range controllers {
			c.UseQueue(withDefaults(concurrency.QueueOptions{Timeout: time.Minute}))
		}
		held := mustAcquire(t, controllers[0], by(0), time.Minute, "k")
		var mu sync.Mutex
		var order []int
		epochs := []uint64{held[0].FenceEpoch}
		var wg sync.WaitGroup
		for i := 1; i < writers; i++ {
			c := controllers[i%len(controllers)]
			before, _ := c.QueueLoad()
			wg.Go(func() {
				toks, err := c.AcquireAll(t.Context(), by(i), locks("k"), time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				order, epochs = append(order, i), append(epochs, toks[0].FenceEpoch)
				mu.Unlock()
				if v, err := c.Commit(t.Context(), toks[0]); err != nil || v != toks[0].FenceEpoch {
					t.Errorf("commit: version %d, %v", v, err)
				}
			})
			waiting(t, c, before+1)
		}
		if _, err := controllers[0].Commit(t.Context(), held[0]); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		if len(controllers) == 1 && !slices.IsSorted(order) {
			t.Errorf("served in the order %v", order)
		}
		for i, e := range epochs {
			if e != uint64(i+1) {
				t.Fatalf("fence epochs %v", epochs)
			}
		}
		if len(epochs) != writers {
			t.Fatalf("%d of %d writers were served", len(epochs), writers)
		}
		for _, c := range controllers {
			waiting(t, c, 0)
		}
	}
	t.Run("memory", func(t *testing.T) { serve(t, concurrency.NewController()) })
	t.Run("sqlite", func(t *testing.T) {
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		serve(t, concurrency.NewControllerWithBackend(st))
	})
	// Two servers share the lock. Each serves its own line in order.
	t.Run("postgres", func(t *testing.T) {
		dsn := store.TestPostgres(t)
		var cs []*concurrency.Controller
		for range 2 {
			be, err := store.OpenPostgres(t.Context(), dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			cs = append(cs, concurrency.NewControllerWithBackend(be))
		}
		serve(t, cs...)
	})
}

// A release on one server wakes the line of another one before that looks again by
// itself.
func TestReleaseWakesAnotherServer(t *testing.T) {
	dsn := store.TestPostgres(t)
	var cs [2]*concurrency.Controller
	for i := range cs {
		be, err := store.OpenPostgres(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		cs[i] = concurrency.NewControllerWithBackend(be)
		cs[i].UseQueue(withDefaults(concurrency.QueueOptions{}))
		if i == 1 {
			// It never looks again: only the notification can wake it.
			never := make(chan time.Time)
			cs[i].UseClock(time.Now, func(time.Duration) <-chan time.Time { return never })
		}
	}
	held := mustAcquire(t, cs[0], by(0), time.Minute, "k")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	got := make(chan error, 1)
	go func() {
		_, err := cs[1].AcquireAll(ctx, by(1), locks("k"), time.Minute)
		got <- err
	}()
	waiting(t, cs[1], 1)
	time.Sleep(time.Second) // until it listens
	if err := cs[0].Abort(ctx, held[0]); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

func TestQueueLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Depth: 3, PerTenant: 4, Timeout: time.Minute})
		tenant := func(name string, n int) concurrency.Claimant {
			w := by(n)
			w.Tenant = name
			return w
		}
		for i := range 6 {
			mustAcquire(t, c, tenant("other", i), time.Minute, fmt.Sprint("k", i))
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		wait := func(who concurrency.Claimant, key string) {
			go func() { _, _ = c.AcquireAll(ctx, who, locks(key), time.Minute) }()
			synctest.Wait()
		}
		refused := func(who concurrency.Claimant, key string) {
			t.Helper()
			begun := time.Now()
			if _, err := c.AcquireAll(ctx, who, locks(key), time.Minute); !errors.Is(err, concurrency.ErrQueueShed) || time.Since(begun) != 0 {
				t.Fatalf("after %s: %v", time.Since(begun), err)
			}
		}
		for i := range 3 {
			wait(tenant("noisy", i), "k0")
		}
		refused(tenant("calm", 0), "k0") // the line is full
		wait(tenant("noisy", 3), "k1")
		refused(tenant("noisy", 4), "k2") // four calls of this tenant wait
		wait(tenant("calm", 1), "k1")     // which costs nobody else a place
		wait(tenant("calm", 2), "k2")
		if n, shed := c.QueueLoad(); n != 6 || shed != 2 {
			t.Fatalf("%d wait, %d turned away", n, shed)
		}
		// A lock that is free is not waited for.
		mustAcquire(t, c, tenant("noisy", 5), time.Minute, "free")
		cancel()
		synctest.Wait()
		if n, _ := c.QueueLoad(); n != 0 {
			t.Fatalf("%d still wait", n)
		}
	})
}

// A caller that leaves gives up its place at once, wherever it stands in the line, and
// those behind it move up.
func TestQueueForgetsWhoLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Depth: 3, Timeout: time.Minute})
		held := mustAcquire(t, c, by(0), time.Minute, "k")
		type result struct {
			n   int
			err error
		}
		results := make(chan result, 10)
		start := func(n int) context.CancelFunc {
			ctx, cancel := context.WithCancel(t.Context())
			go func() {
				toks, err := c.AcquireAll(ctx, by(n), locks("k"), time.Minute)
				results <- result{n, err}
				if err == nil {
					_, _ = c.Commit(ctx, toks[0])
				}
			}()
			synctest.Wait()
			return cancel
		}
		first := start(1)
		middle := start(2)
		defer start(3)()
		for i, leave := range []func(){middle, first} {
			leave()
			synctest.Wait()
			if got := <-results; got.n != 2-i || !errors.Is(got.err, context.Canceled) {
				t.Fatalf("%+v", got)
			}
			if n, _ := c.QueueLoad(); n != 2 {
				t.Fatalf("%d wait", n)
			}
			defer start(4 + i)() // the place is free again
		}
		if _, err := c.Commit(t.Context(), held[0]); err != nil {
			t.Fatal(err)
		}
		for _, want := range []int{3, 4, 5} {
			if got := <-results; got.n != want || got.err != nil {
				t.Fatalf("%+v, want number %d", got, want)
			}
		}
	})
}

// cancelledWrite is a store whose caller leaves in the middle of a write.
type cancelledWrite struct {
	store.Backend
	during func()
}

func (b *cancelledWrite) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if b.during != nil {
		b.during()
	}
	return b.Backend.UpdateKV(ctx, ns, key, fn)
}

// A caller that leaves while its lock is written does not leave the lock behind.
func TestLockOfACallerThatLeftIsFree(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	be := &cancelledWrite{Backend: st}
	c := concurrency.NewControllerWithBackend(be)
	c.UseQueue(withDefaults(concurrency.QueueOptions{}))
	ctx, cancel := context.WithCancel(t.Context())
	be.during = cancel
	if _, err := c.AcquireAll(ctx, by(1), locks("k"), time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	be.during = nil
	if _, err := concurrency.NewControllerWithBackend(st).Acquire(t.Context(), "k", "run-2", "b", 0, time.Minute); err != nil {
		t.Fatal(err)
	}
}

// Two calls that need the same two locks, and name them in opposite orders, never wait
// for each other.
func TestLocksAreTakenInOneOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: time.Hour})
		var wg sync.WaitGroup
		begun := time.Now()
		const calls = 200
		for i := range calls {
			keys := []string{"A", "B"}
			if i%2 == 1 {
				keys = []string{"B", "A"}
			}
			wg.Go(func() {
				toks, err := c.AcquireAll(t.Context(), by(i), locks(keys...), time.Minute)
				if err != nil {
					t.Error(err)
					return
				}
				if toks[0].ResourceKey != keys[0] || toks[1].ResourceKey != keys[1] {
					t.Errorf("asked for %v and got %s, %s", keys, toks[0].ResourceKey, toks[1].ResourceKey)
				}
				time.Sleep(time.Millisecond)
				for _, tok := range toks {
					if _, err := c.Commit(t.Context(), tok); err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
		if took := time.Since(begun); took != calls*time.Millisecond {
			t.Errorf("%d calls of 1ms took %s", calls, took)
		}
		if a, b := c.Version(t.Context(), "A"), c.Version(t.Context(), "B"); a != calls || b != calls {
			t.Errorf("versions %d and %d", a, b)
		}
	})
	// The order is there without a queue as well.
	c := concurrency.NewController()
	if _, err := c.AcquireAll(t.Context(), by(1), locks("B", "A", "B"), time.Minute); err == nil {
		t.Error("one lock was taken twice")
	}
	mustAcquire(t, c, by(1), time.Minute, "B")
	if _, err := c.AcquireAll(t.Context(), by(2), locks("B", "A"), time.Minute); !errors.Is(err, concurrency.ErrResourceConflict) || errors.Is(err, concurrency.ErrQueueShed) {
		t.Fatal(err)
	}
	mustAcquire(t, c, by(3), time.Minute, "A") // given back
}

// The first lock lasts its whole time once the second one is there, however long that
// took.
func TestFirstLockOutlastsTheWaitForTheSecond(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: time.Minute})
		mustAcquire(t, c, by(0), 20*time.Second, "B")
		toks := mustAcquire(t, c, by(1), 30*time.Second, "A", "B") // after 20 s
		time.Sleep(25 * time.Second)
		for _, tok := range toks {
			if err := c.ValidateFence(t.Context(), tok); err != nil {
				t.Error(err)
			}
		}
	})
}

// A holder that crashed gives up nothing. The line goes on when the lock ends, and what
// the holder does afterwards does not count.
func TestQueueGoesOnWhenALockEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: time.Minute})
		dead := mustAcquire(t, c, by(0), 30*time.Second, "k")
		begun := time.Now()
		next := mustAcquire(t, c, by(1), 30*time.Second, "k")
		if took := time.Since(begun); took != 30*time.Second || next[0].FenceEpoch != dead[0].FenceEpoch+1 {
			t.Fatalf("after %s with epoch %d", took, next[0].FenceEpoch)
		}
		if _, err := c.Commit(t.Context(), dead[0]); !errors.Is(err, concurrency.ErrInvalidFence) {
			t.Fatalf("a commit of the dead holder: %v", err)
		}
		if err := c.Abort(t.Context(), dead[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Commit(t.Context(), next[0]); err != nil {
			t.Fatal(err)
		}
	})
}

// The first in line has the lock at the moment when it is given back, long before it
// would have ended.
func TestReleaseCallsTheFirstInLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: time.Minute})
		for i, giveBack := range []func(context.Context, concurrency.FenceToken) error{c.Abort, func(ctx context.Context, tok concurrency.FenceToken) error { _, err := c.Commit(ctx, tok); return err }} {
			held := mustAcquire(t, c, by(2*i), 30*time.Second, "k")
			begun := time.Now()
			time.AfterFunc(time.Second, func() {
				if err := giveBack(t.Context(), held[0]); err != nil {
					t.Error(err)
				}
			})
			next := mustAcquire(t, c, by(2*i+1), 30*time.Second, "k")
			if took := time.Since(begun); took != time.Second {
				t.Errorf("after %s", took)
			}
			if err := c.Abort(t.Context(), next[0]); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestQueueTimeoutAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: 3 * time.Second})
		mustAcquire(t, c, by(0), time.Minute, "A")
		mustAcquire(t, c, by(1), 2*time.Second, "B")
		begun := time.Now()
		// Two seconds for one lock leave one for the other, and the first is given back.
		_, err := c.AcquireAll(t.Context(), by(2), locks("B", "C", "A"), time.Minute)
		if !errors.Is(err, concurrency.ErrQueueShed) || time.Since(begun) != 3*time.Second {
			t.Fatalf("after %s: %v", time.Since(begun), err)
		}
		mustAcquire(t, c, by(3), time.Minute, "B", "C")

		stopped := make(chan error, 1)
		go func() {
			_, err := c.AcquireAll(t.Context(), by(4), locks("A"), time.Minute)
			stopped <- err
		}()
		synctest.Wait()
		begun = time.Now()
		c.StopQueue()
		c.StopQueue()
		if err := <-stopped; !errors.Is(err, concurrency.ErrQueueShed) || time.Since(begun) != 0 {
			t.Fatalf("after %s: %v", time.Since(begun), err)
		}
		if _, err := c.AcquireAll(t.Context(), by(5), locks("A"), time.Minute); !errors.Is(err, concurrency.ErrQueueShed) || time.Since(begun) != 0 {
			t.Fatalf("after %s: %v", time.Since(begun), err)
		}
		mustAcquire(t, c, by(6), time.Minute, "free")
	})
}

// A line that stands is cut at the turn of a call. Who is served still comes in order,
// and the lock is never left idle.
func TestQueueWithCoDel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lines(concurrency.QueueOptions{Timeout: time.Minute, Shedder: func() concurrency.Shedder {
			return admission.NewCoDel(5*time.Millisecond, 100*time.Millisecond)
		}})
		var mu sync.Mutex
		var served []int
		shed := 0
		var wg sync.WaitGroup
		// Each call takes 10 ms and one comes every 5 ms, for 2 seconds.
		for i := range 400 {
			wg.Go(func() {
				toks, err := c.AcquireAll(t.Context(), by(i), locks("k"), time.Minute)
				mu.Lock()
				if err != nil {
					shed++
					mu.Unlock()
					if !errors.Is(err, concurrency.ErrQueueShed) {
						t.Error(err)
					}
					return
				}
				served = append(served, i)
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
				_, _ = c.Commit(t.Context(), toks[0])
			})
			time.Sleep(5 * time.Millisecond)
		}
		n, _ := c.QueueLoad()
		wg.Wait()
		if !slices.IsSorted(served) || len(served) < 200 {
			t.Errorf("%d served: %v", len(served), served)
		}
		if shed == 0 || n >= 200 {
			t.Errorf("%d turned away, %d waiting at the end of the storm", shed, n)
		}
		t.Logf("%d served, %d turned away, %d waiting at the end of the storm", len(served), shed, n)
	})
}

// flakyBus tells of releases, but its first connections break at once.
type flakyBus struct {
	store.Backend
	breaks int
	names  chan string

	mu               sync.Mutex
	connected, ended int
}

func (b *flakyBus) NotifyLock(_ context.Context, name string) error {
	b.names <- name
	return nil
}

func (b *flakyBus) ListenLocks(ctx context.Context, free func(string)) error {
	b.mu.Lock()
	b.connected++
	broken := b.connected <= b.breaks
	b.mu.Unlock()
	if broken {
		return errors.New("connection reset")
	}
	defer func() {
		b.mu.Lock()
		b.ended++
		b.mu.Unlock()
	}()
	for {
		select {
		case name := <-b.names:
			free(name)
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (b *flakyBus) counts() (connected, ended int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.connected, b.ended
}

// A server that lost its connection listens again while the same call still waits, and
// stops when nobody waits.
func TestListensAgainAfterABrokenConnection(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bus := &flakyBus{Backend: st, breaks: 2, names: make(chan string, 10)}
	c := concurrency.NewControllerWithBackend(bus)
	// No timer of the line ever fires, so only the bus can wake the call.
	c.UseClock(time.Now, func(time.Duration) <-chan time.Time { return nil })
	c.UseQueue(withDefaults(concurrency.QueueOptions{}))
	other := concurrency.NewControllerWithBackend(bus)
	other.UseQueue(withDefaults(concurrency.QueueOptions{}))
	held := mustAcquire(t, other, by(0), time.Minute, "k")

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	got := make(chan error, 1)
	go func() {
		toks, err := c.AcquireAll(ctx, by(1), locks("k"), time.Minute)
		if err == nil {
			err = c.Abort(ctx, toks[0])
		}
		got <- err
	}()
	waiting(t, c, 1)
	for n := 0; n != 3 && ctx.Err() == nil; n, _ = bus.counts() {
		time.Sleep(time.Millisecond)
	}
	if _, err := other.Commit(ctx, held[0]); err != nil {
		t.Fatal(err)
	}
	if err := <-got; err != nil {
		t.Fatalf("nobody woke the call: %v", err)
	}
	for ended := 0; ended == 0; _, ended = bus.counts() {
		if ctx.Err() != nil {
			t.Fatal("it still listens although nobody waits")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // longer than the first pause
	if n, ended := bus.counts(); n != 3 || ended != 1 {
		t.Fatalf("%d connections, %d ended", n, ended)
	}
}

type callerKey struct{}

// callerBus notes whether it was asked with the context of the caller.
type callerBus struct {
	store.Backend
	asked, ended bool
}

func (b *callerBus) NotifyLock(ctx context.Context, _ string) error {
	b.asked, b.ended = ctx.Value(callerKey{}) != nil, ctx.Err() != nil
	return nil
}

func (b *callerBus) ListenLocks(ctx context.Context, _ func(string)) error {
	<-ctx.Done()
	return ctx.Err()
}

// The context says whose connections the store uses. The others hear of the lock
// also when the caller has gone.
func TestReleaseIsAnnouncedForTheCaller(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	bus := &callerBus{Backend: st}
	c := concurrency.NewControllerWithBackend(bus)
	c.UseQueue(withDefaults(concurrency.QueueOptions{}))
	tok, err := c.Acquire(t.Context(), "r", "run", "agent", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, hangUp := context.WithCancel(context.WithValue(t.Context(), callerKey{}, true))
	hangUp()
	_ = c.Abort(ctx, tok)
	if !bus.asked || bus.ended {
		t.Errorf("asked with the context of the caller: %v, ended: %v", bus.asked, bus.ended)
	}
}
