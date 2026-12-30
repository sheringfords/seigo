package concurrency

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// ErrQueueShed means that a call was turned away while it waited, or before. It took
// no lock.
var ErrQueueShed = errors.New("resource queue: too much work waits, try again later")

// QueueOptions bound the lines of a Controller.
type QueueOptions struct {
	// Depth is how many wait for one key.
	Depth int
	// PerTenant is how many wait for one tenant, over all keys: the keys of tenants
	// are apart already, but the places that waiting calls take are not.
	PerTenant int
	// Timeout is how long one call waits in all. It must be shorter than the locks
	// last, because a call can wait for its second lock while it holds the first.
	Timeout time.Duration
	// Shedder makes the judge of one line, nil for none.
	Shedder func() Shedder
}

// Shedder turns work away at its turn when a line stands (admission.CoDel).
type Shedder interface {
	Shed(now time.Time, waited time.Duration, behind bool) bool
}

// Claimant is who asks for locks. An empty Tenant means that there are no tenants,
// and then each agent has a tenant's share.
type Claimant struct{ RunID, AgentID, Tenant string }

func (w Claimant) owner() string {
	if w.Tenant == "" {
		return "agent\x00" + w.AgentID
	}
	return "tenant\x00" + w.Tenant
}

// LockRequest names one lock.
type LockRequest struct {
	ResourceKey     string
	ExpectedVersion uint64
}

// lookAgain is how long the first in line waits before it reads a stored lock again.
// It is for a release that nobody told this process about.
const lookAgain = 250 * time.Millisecond

// acquireTime bounds the write of a lock, which goes on when its caller leaves.
const acquireTime = 10 * time.Second

// lockQueue has a line for each key that somebody waits for. A line is in memory: it
// orders the calls of this process, and the first of each process compete for the
// lock in the store.
type lockQueue struct {
	opt     QueueOptions
	stopped chan struct{}

	mu       sync.Mutex
	lines    map[string]*line
	byOwner  map[string]int // waiting now
	waiting  int
	shed     int64
	unlisten context.CancelFunc // set while somebody waits, if the store tells of releases
}

type line struct {
	waiters []*waiter
	judge   Shedder
}

type waiter struct {
	owner   string
	since   time.Time
	wake    chan struct{} // has room for one signal
	counted bool          // waits, and not only tries
	passed  bool          // was not turned away at its turn
}

// lockBus is a store that tells other processes when a lock is free.
type lockBus interface {
	NotifyLock(ctx context.Context, name string) error
	// ListenLocks calls free for each name until ctx ends.
	ListenLocks(ctx context.Context, free func(name string)) error
}

// UseQueue lets AcquireAll wait in line for a lock that is held. Without it a lock
// that is held is a conflict at once. Call it before the first use.
func (c *Controller) UseQueue(o QueueOptions) {
	c.queue = &lockQueue{opt: o, stopped: make(chan struct{}), lines: map[string]*line{}, byOwner: map[string]int{}}
}

// Queues reports whether AcquireAll waits in line.
func (c *Controller) Queues() bool { return c.queue != nil }

// StopQueue turns away everybody who waits, now and later. A lock that is free can
// still be taken.
func (c *Controller) StopQueue() {
	if q := c.queue; q != nil {
		q.mu.Lock()
		defer q.mu.Unlock()
		select {
		case <-q.stopped:
		default:
			close(q.stopped)
		}
	}
}

// QueueLoad is how many calls wait for a lock, and how many were turned away since
// the start.
func (c *Controller) QueueLoad() (waiting int, shed int64) {
	q := c.queue
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.waiting, q.shed
}

// AcquireAll takes all the locks or none. It takes them in the order of their keys,
// whatever the order of the requests: two calls that need the same two locks then
// never each hold one and wait for the other. The tokens are in the order of the
// requests.
func (c *Controller) AcquireAll(ctx context.Context, who Claimant, reqs []LockRequest, ttl time.Duration) (_ []FenceToken, err error) {
	order := make([]int, len(reqs))
	for i := range order {
		order[i] = i
		reqs[i].ResourceKey = strings.TrimSpace(reqs[i].ResourceKey)
	}
	slices.SortFunc(order, func(a, b int) int { return cmp.Compare(reqs[a].ResourceKey, reqs[b].ResourceKey) })
	for i := 1; i < len(order); i++ {
		if key := reqs[order[i]].ResourceKey; key == reqs[order[i-1]].ResourceKey {
			return nil, fmt.Errorf("the lock %s is named twice", key)
		}
	}
	tokens := make([]FenceToken, len(reqs))
	taken := 0
	defer func() {
		if err != nil && taken > 0 {
			ctx, cancel := store.Detached(ctx)
			defer cancel()
			for _, i := range order[:taken] {
				_ = c.Abort(ctx, tokens[i])
			}
		}
	}()
	var late <-chan time.Time
	if c.queue != nil {
		late = c.after(c.queue.opt.Timeout)
	}
	begun := c.now()
	for _, i := range order {
		if c.queue == nil {
			tokens[i], err = c.Acquire(ctx, reqs[i].ResourceKey, who.RunID, who.AgentID, reqs[i].ExpectedVersion, ttl)
		} else {
			tokens[i], err = c.acquireInTurn(ctx, who, reqs[i], ttl, late)
		}
		if err != nil {
			return nil, err
		}
		taken++
	}
	// The first locks lasted while the call waited for the others.
	if n := len(order) - 1; n > 0 && c.now().Sub(begun) > tokens[order[0]].TTL/10 {
		for _, i := range order[:n] {
			if err := c.Renew(ctx, tokens[i], ttl); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrResourceConflict, err)
			}
		}
	}
	return tokens, nil
}

// acquireInTurn waits until everybody who came before is served, and the lock is
// free.
func (c *Controller) acquireInTurn(ctx context.Context, who Claimant, req LockRequest, ttl time.Duration, late <-chan time.Time) (FenceToken, error) {
	q, key := c.queue, req.ResourceKey
	if key == "" {
		return FenceToken{}, errors.New("resource_key is required")
	}
	w, err := q.join(key, who.owner(), c.now())
	if err != nil {
		return FenceToken{}, err
	}
	defer q.leave(key, w)
	for {
		var look time.Duration // how long until the lock is worth another look, 0 for its turn
		if q.first(key, w) {
			held, err := c.heldFor(ctx, key)
			if err != nil {
				return FenceToken{}, err
			}
			if held <= 0 {
				if err := q.judge(key, w, c.now()); err != nil {
					return FenceToken{}, err
				}
				tok, err := c.takeLock(ctx, who, req, ttl)
				if !errors.Is(err, ErrResourceConflict) {
					return tok, err
				}
				held = time.Millisecond // another process was faster
			}
			look = held
			if c.be != nil {
				look = min(held, lookAgain)
			}
		}
		if err := q.count(w); err != nil {
			return FenceToken{}, err
		}
		c.listen()
		if err := q.wait(ctx, w, c.after, look, late); err != nil {
			return FenceToken{}, err
		}
	}
}

// takeLock is Acquire that a caller cannot cut off in the middle: nobody would
// know then whether the lock is stored. If the caller is gone, the lock is free again.
func (c *Controller) takeLock(ctx context.Context, who Claimant, req LockRequest, ttl time.Duration) (FenceToken, error) {
	if err := ctx.Err(); err != nil {
		return FenceToken{}, err
	}
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), acquireTime)
	defer cancel()
	tok, err := c.Acquire(bounded, req.ResourceKey, who.RunID, who.AgentID, req.ExpectedVersion, ttl)
	if err == nil && ctx.Err() != nil {
		free, done := store.Detached(ctx)
		defer done()
		_ = c.Abort(free, tok)
		return FenceToken{}, ctx.Err()
	}
	return tok, err
}

// heldFor is how long the lock is good for whoever holds it, at most 0 when it is
// free.
func (c *Controller) heldFor(ctx context.Context, key string) (time.Duration, error) {
	slot, err := c.read(ctx, key)
	if err != nil || slot.HolderRun == "" {
		return 0, err
	}
	now, err := c.clock(ctx)
	return slot.ExpiresAt.Sub(now), err
}

func (q *lockQueue) refuse(why string) error {
	q.shed++
	return fmt.Errorf("%w: %s", ErrQueueShed, why)
}

// join goes to the end of the line.
func (q *lockQueue) join(key, owner string, now time.Time) (*waiter, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	l := q.lines[key]
	if l == nil {
		l = &line{}
		if q.opt.Shedder != nil {
			l.judge = q.opt.Shedder()
		}
		q.lines[key] = l
	}
	if len(l.waiters) >= q.opt.Depth {
		return nil, q.refuse("the line for this resource is full")
	}
	w := &waiter{owner: owner, since: now, wake: make(chan struct{}, 1)}
	l.waiters = append(l.waiters, w)
	return w, nil
}

// leave gives up the place of w, whatever became of it, and calls the next one.
func (q *lockQueue) leave(key string, w *waiter) {
	q.mu.Lock()
	defer q.mu.Unlock()
	l := q.lines[key]
	i := slices.Index(l.waiters, w)
	l.waiters = slices.Delete(l.waiters, i, i+1)
	if len(l.waiters) == 0 {
		delete(q.lines, key)
	} else if i == 0 {
		l.waiters[0].signal()
	}
	if w.counted {
		q.waiting--
		if q.byOwner[w.owner]--; q.byOwner[w.owner] == 0 {
			delete(q.byOwner, w.owner)
		}
		if q.waiting == 0 && q.unlisten != nil {
			q.unlisten()
			q.unlisten = nil
		}
	}
}

func (w *waiter) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (q *lockQueue) first(key string, w *waiter) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.lines[key].waiters[0] == w
}

// judge asks once, when the turn of w has come, whether the line stands.
func (q *lockQueue) judge(key string, w *waiter, now time.Time) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	l := q.lines[key]
	if w.passed || l.judge == nil || !l.judge.Shed(now, now.Sub(w.since), len(l.waiters) > 1) {
		w.passed = true
		return nil
	}
	return q.refuse("calls wait too long for this resource")
}

// count makes w one of those who wait. A call that found its lock free never is.
func (q *lockQueue) count(w *waiter) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if w.counted {
		return nil
	}
	if q.byOwner[w.owner] >= q.opt.PerTenant {
		return q.refuse("too many calls of this tenant wait")
	}
	w.counted = true
	q.byOwner[w.owner]++
	q.waiting++
	return nil
}

// wait returns nil when it is worth looking at the lock again: after a signal, or
// after look if that is not 0.
func (q *lockQueue) wait(ctx context.Context, w *waiter, after func(time.Duration) <-chan time.Time, look time.Duration, late <-chan time.Time) error {
	var again <-chan time.Time
	if look > 0 {
		again = after(look)
	}
	why := "no turn within the time to wait"
	select {
	case <-w.wake:
		return nil
	case <-again:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-q.stopped:
		why = "the server is stopping"
	case <-late:
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.refuse(why)
}

// released calls the first in line after a lock was given back.
func (c *Controller) released(ctx context.Context, key string) {
	q := c.queue
	if q == nil {
		return
	}
	q.wake(func(k string) bool { return k == key })
	if bus, ok := c.be.(lockBus); ok {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		_ = bus.NotifyLock(ctx, lockName(key)) // the others look again by themselves
	}
}

func (q *lockQueue) wake(freed func(key string) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for key, l := range q.lines {
		if len(l.waiters) > 0 && freed(key) {
			l.waiters[0].signal()
		}
	}
}

// lockName stands for a key in a notification, which everybody at the database can
// read.
func lockName(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// The pauses before a server listens again after its connection broke.
const (
	listenAgain     = 100 * time.Millisecond
	listenAgainMost = 5 * time.Second
)

// listen hears of the releases of other processes while somebody waits here.
func (c *Controller) listen() {
	bus, ok := c.be.(lockBus)
	if !ok {
		return
	}
	q := c.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.unlisten != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	q.unlisten = cancel
	go func() {
		defer cancel()
		// While the connection is broken, the first in line still looks at the lock from
		// time to time.
		for pause := listenAgain; ctx.Err() == nil; pause = min(2*pause, listenAgainMost) {
			begun := time.Now()
			_ = bus.ListenLocks(ctx, func(name string) { q.wake(func(key string) bool { return lockName(key) == name }) })
			if time.Since(begun) > listenAgainMost { // it worked for a while
				pause = listenAgain
			}
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		}
	}()
}
