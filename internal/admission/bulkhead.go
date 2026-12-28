package admission

import (
	"context"
	"sync"
	"time"
)

// A server that takes every request ends with all of them slow, or with no memory.
// Two limits come before any work: a ByteBudget for the bodies that it holds, and a
// Bulkhead for each kind of work, so that one kind cannot take the place of another.
// Whoever is turned away was not admitted: there is no run, and nothing was sent.

// Owner is who holds something. An empty tenant means that the server has no
// tenants, and then only the limit of the agent counts.
type Owner struct{ Tenant, Agent string }

// ByteBudget bounds the bytes of the bodies that are in memory at once.
type ByteBudget struct {
	total, each int64

	mu       sync.Mutex
	used     int64
	byTenant map[string]int64
	byAgent  map[Owner]int64
	shed     int64
}

// NewByteBudget allows total bytes in all, and each for a tenant and for an agent.
func NewByteBudget(total, each int64) *ByteBudget {
	return &ByteBudget{total: total, each: each, byTenant: map[string]int64{}, byAgent: map[Owner]int64{}}
}

// Bytes are what one request holds of a budget.
type Bytes struct {
	budget *ByteBudget
	owner  Owner
	n      int64
}

// Hold starts with nothing.
func (b *ByteBudget) Hold(o Owner) *Bytes { return &Bytes{budget: b, owner: o} }

// Grow takes n more, before they are read. It reports false, and takes nothing, if
// there is no room.
func (h *Bytes) Grow(n int64) bool { return h.grow(n, false) }

// Must takes n more even where there is no room. It is for the answer to a call
// that was sent: its outcome has to be recorded. The budget is then overdrawn and
// takes no new request until enough is given back.
func (h *Bytes) Must(n int64) { h.grow(n, true) }

func (h *Bytes) grow(n int64, must bool) bool {
	b := h.budget
	b.mu.Lock()
	defer b.mu.Unlock()
	if !must && (n > b.total-b.used || n > b.each-b.byAgent[h.owner] || h.owner.Tenant != "" && n > b.each-b.byTenant[h.owner.Tenant]) {
		b.shed++
		return false
	}
	h.add(n)
	return true
}

func (h *Bytes) add(n int64) {
	b := h.budget
	h.n += n
	b.used += n
	addTo(b.byAgent, h.owner, n)
	if h.owner.Tenant != "" {
		addTo(b.byTenant, h.owner.Tenant, n)
	}
}

// addTo forgets a key that holds nothing, so the maps stay small.
func addTo[K comparable](m map[K]int64, k K, n int64) {
	if m[k] += n; m[k] == 0 {
		delete(m, k)
	}
}

// Shrink gives back n bytes that were not needed.
func (h *Bytes) Shrink(n int64) {
	h.budget.mu.Lock()
	defer h.budget.mu.Unlock()
	h.add(-min(n, h.n))
}

// Release gives back everything. It can be called again.
func (h *Bytes) Release() {
	h.budget.mu.Lock()
	defer h.budget.mu.Unlock()
	h.add(-h.n)
}

// Load says how full a limit is. It names nobody.
type Load struct {
	Used    int64 `json:"used"`
	Limit   int64 `json:"limit"`
	Waiting int   `json:"waiting,omitempty"`
	Shed    int64 `json:"shed"` // turned away since the start
}

// Load reads the state of the budget.
func (b *ByteBudget) Load() Load {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Load{Used: b.used, Limit: b.total, Shed: b.shed}
}

// Bulkhead bounds how much work of one kind goes on at once. Those who find no
// place wait in line for a short time. An owner has a limit of its own: with that
// reached it waits, and those behind it go first.
type Bulkhead struct {
	slots, each, queue int
	wait               time.Duration

	mu   sync.Mutex
	used int
	by   map[Owner]int
	line []*waiter
	shed int64
}

type waiter struct {
	owner Owner
	in    chan struct{} // closed when it has a place
}

// NewBulkhead has slots places, of which one owner gets at most each. Up to eight
// times as many as there are places wait in line, of one owner in proportion to
// each, and none for longer than wait.
func NewBulkhead(slots, each int, wait time.Duration) *Bulkhead {
	return &Bulkhead{slots: slots, each: each, queue: 8 * slots, wait: wait, by: map[Owner]int{}}
}

// Enter takes a place. It reports false if there was none in time or ctx ended.
// leave can be called more than once.
func (b *Bulkhead) Enter(ctx context.Context, o Owner) (leave func(), ok bool) {
	w := &waiter{o, make(chan struct{})}
	b.mu.Lock()
	b.line = append(b.line, w)
	b.advance()
	select {
	case <-w.in:
		b.mu.Unlock()
		return b.leaver(o), true
	default:
	}
	mine := 0
	for _, other := range b.line {
		if other.owner == o {
			mine++
		}
	}
	// One owner cannot take the whole line either.
	if len(b.line) > b.queue || mine > b.queue*b.each/b.slots {
		b.line = b.line[:len(b.line)-1] // w is the last
		b.shed++
		b.mu.Unlock()
		return nil, false
	}
	b.mu.Unlock()

	late := time.NewTimer(b.wait)
	defer late.Stop()
	select {
	case <-w.in:
		return b.leaver(o), true
	case <-late.C:
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, other := range b.line {
		if other == w {
			b.line = append(b.line[:i], b.line[i+1:]...)
			b.shed++
			return nil, false
		}
	}
	return b.leaver(o), true // its turn came at the last moment
}

// advance gives the free places to the first in line who may have one.
func (b *Bulkhead) advance() {
	rest := b.line[:0]
	for _, w := range b.line {
		if b.used < b.slots && b.by[w.owner] < b.each {
			b.used++
			b.by[w.owner]++
			close(w.in)
			continue
		}
		rest = append(rest, w)
	}
	clear(b.line[len(rest):])
	b.line = rest
}

func (b *Bulkhead) leaver(o Owner) func() {
	return sync.OnceFunc(func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.used--
		if b.by[o]--; b.by[o] == 0 {
			delete(b.by, o)
		}
		b.advance()
	})
}

// Load reads the state of the bulkhead.
func (b *Bulkhead) Load() Load {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Load{Used: int64(b.used), Limit: int64(b.slots), Waiting: len(b.line), Shed: b.shed}
}
