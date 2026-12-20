// Package dst provides RFC-005 Deterministic Simulation Testing primitives in
// the style of FoundationDB and TigerBeetle: an injectable Clock with a
// virtual SimClock, a seeded SimRNG, a deterministic FaultInjector that
// records a replayable trace, and an EffectOracle that checks simulated
// histories for linearizability, exactly-once effects, duplicate writes and
// stale-lease commits. FaultyBackend models SIGKILL by freezing a
// store.Backend at a kill point; Scheduler interleaves cooperative tasks at
// seeded Yield/Sleep points; Env bundles a deterministic clock, RNG, HTTP
// client (SimTransport, with delayed delivery), subprocess Executor and
// signing identity; PolicyOracle recomputes policy over the bytes a target
// actually received.
//
// Determinism contract: given the same seed, FaultConfig and the same
// sequence of calls, every SimRNG draw, SimClock reading and FaultInjector
// decision is bit-for-bit identical across runs, platforms and Go versions
// (no math/rand, map iteration or wall-clock time is consulted). Callers that
// use goroutines must serialize calls into a shared SimRNG / FaultInjector, or
// give each simulated node its own stream with SimRNG.Fork.
package dst

import (
	"container/heap"
	"sync"
	"sync/atomic"
	"time"
)

// Clock abstracts time so production code can run against RealClock and
// simulations against SimClock.
type Clock interface {
	Now() time.Time
	Since(t time.Time) time.Duration
	After(d time.Duration) <-chan time.Time
	Sleep(d time.Duration)
}

// RealClock is the wall clock.
type RealClock struct{}

func (RealClock) Now() time.Time                         { return time.Now() }
func (RealClock) Since(t time.Time) time.Duration        { return time.Since(t) }
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (RealClock) Sleep(d time.Duration)                  { time.Sleep(d) }

var (
	_ Clock = RealClock{}
	_ Clock = (*SimClock)(nil)
	_ Clock = (*SkewClock)(nil)
)

// DefaultSimEpoch is the SimClock start time when none is given.
var DefaultSimEpoch = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

type simTimer struct {
	deadline time.Time
	seq      uint64
	ch       chan time.Time
	fn       func()
	index    int
}

type timerHeap []*simTimer

func (h timerHeap) Len() int { return len(h) }
func (h timerHeap) Less(i, j int) bool {
	if !h[i].deadline.Equal(h[j].deadline) {
		return h[i].deadline.Before(h[j].deadline)
	}
	return h[i].seq < h[j].seq
}
func (h timerHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *timerHeap) Push(x any) {
	t := x.(*simTimer)
	t.index = len(*h)
	*h = append(*h, t)
}
func (h *timerHeap) Pop() any {
	old := *h
	n := len(old)
	t := old[n-1]
	old[n-1] = nil
	t.index = -1
	*h = old[:n-1]
	return t
}

// SimClock is a thread-safe virtual clock. Time only moves when Advance (or
// AdvanceTo / RunNext) is called; timers fire in deterministic order of
// (deadline, creation sequence), and Now() observed by a firing timer equals
// that timer's deadline.
type SimClock struct {
	mu     sync.Mutex
	cond   *sync.Cond
	now    time.Time
	seq    uint64
	timers timerHeap
	fired  uint64
}

// NewSimClock returns a SimClock starting at start (DefaultSimEpoch if zero).
func NewSimClock(start time.Time) *SimClock {
	if start.IsZero() {
		start = DefaultSimEpoch
	}
	c := &SimClock{now: start}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// Now returns the current virtual time.
func (c *SimClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Since returns Now().Sub(t).
func (c *SimClock) Since(t time.Time) time.Duration { return c.Now().Sub(t) }

func (c *SimClock) addLocked(d time.Duration, ch chan time.Time, fn func()) {
	c.seq++
	heap.Push(&c.timers, &simTimer{deadline: c.now.Add(d), seq: c.seq, ch: ch, fn: fn})
	c.cond.Broadcast()
}

// After returns a channel that receives the virtual time once the clock has
// been advanced by at least d. A non-positive d fires immediately.
func (c *SimClock) After(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.addLocked(d, ch, nil)
	return ch
}

// AfterFunc schedules fn to run synchronously inside Advance once the clock
// reaches now+d. fn may schedule further timers; those due within the same
// Advance window also fire, still in deterministic order.
func (c *SimClock) AfterFunc(d time.Duration, fn func()) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.addLocked(d, nil, fn)
}

// Sleep blocks until another goroutine advances the clock by at least d.
func (c *SimClock) Sleep(d time.Duration) {
	if d <= 0 {
		return
	}
	<-c.After(d)
}

// Advance moves virtual time forward by d, firing every timer whose deadline
// falls within the window. Negative d is ignored (virtual time is monotonic).
func (c *SimClock) Advance(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.mu.Lock()
	target := c.now.Add(d)
	c.mu.Unlock()
	c.AdvanceTo(target)
}

// AdvanceTo moves virtual time forward to t (no-op if t is not after Now).
func (c *SimClock) AdvanceTo(t time.Time) {
	for {
		c.mu.Lock()
		if len(c.timers) == 0 || c.timers[0].deadline.After(t) {
			if t.After(c.now) {
				c.now = t
			}
			c.mu.Unlock()
			return
		}
		tm := heap.Pop(&c.timers).(*simTimer)
		if tm.deadline.After(c.now) {
			c.now = tm.deadline
		}
		c.fired++
		now := c.now
		c.mu.Unlock()
		if tm.ch != nil {
			tm.ch <- now // buffered, sent exactly once
		}
		if tm.fn != nil {
			tm.fn()
		}
	}
}

// RunNext advances to the earliest pending timer and fires it (plus any
// others with the same deadline). It reports false if no timer is pending.
func (c *SimClock) RunNext() bool {
	c.mu.Lock()
	if len(c.timers) == 0 {
		c.mu.Unlock()
		return false
	}
	next := c.timers[0].deadline
	c.mu.Unlock()
	c.AdvanceTo(next)
	return true
}

// Pending returns the number of timers not yet fired.
func (c *SimClock) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

// Fired returns the total number of timers fired so far.
func (c *SimClock) Fired() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fired
}

// BlockUntil blocks until at least n timers are pending. Tests use it to wait
// for goroutines to reach Sleep/After before advancing time.
func (c *SimClock) BlockUntil(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.timers) < n {
		c.cond.Wait()
	}
}

// SkewClock presents a base Clock shifted by an adjustable offset, modelling a
// node whose wall clock disagrees with the rest of the cluster. Durations
// (After, Sleep) are unaffected by skew.
type SkewClock struct {
	base   Clock
	offset atomic.Int64
}

// NewSkewClock wraps base with an initial offset.
func NewSkewClock(base Clock, offset time.Duration) *SkewClock {
	s := &SkewClock{base: base}
	s.offset.Store(int64(offset))
	return s
}

// SetOffset changes the skew (may be negative: the node's clock jumps back).
func (s *SkewClock) SetOffset(d time.Duration) { s.offset.Store(int64(d)) }

// Offset returns the current skew.
func (s *SkewClock) Offset() time.Duration { return time.Duration(s.offset.Load()) }

func (s *SkewClock) Now() time.Time                         { return s.base.Now().Add(s.Offset()) }
func (s *SkewClock) Since(t time.Time) time.Duration        { return s.Now().Sub(t) }
func (s *SkewClock) After(d time.Duration) <-chan time.Time { return s.base.After(d) }
func (s *SkewClock) Sleep(d time.Duration)                  { s.base.Sleep(d) }
