package server

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

const (
	// waitPoll is how often the bus reads the runs that somebody waits for, if the
	// database tells it nothing. Then this is how late a waiter hears of a change that
	// another process made.
	waitPoll = 50 * time.Millisecond
	// waitPollBroken is waitPoll for a server that has lost its notifications.
	waitPollBroken = 250 * time.Millisecond
	// waitPollListening only guards against a lost notification.
	waitPollListening = time.Second
	// waitBatch is how many runs one read asks for.
	waitBatch = 500

	listenAgain     = 100 * time.Millisecond
	listenAgainMost = 5 * time.Second
)

// runBus is a database that tells all servers when a run changes.
type runBus interface {
	ListenRuns(ctx context.Context, ready func(), changed func(runID string)) error
}

// waitBus wakes those who wait for a run. Its two goroutines, one that reads and one
// that listens, are there only while somebody waits. A wake-up says no more than that
// it is worth reading the run again, so one too many does no harm.
type waitBus struct {
	store store.Backend
	most  int // waiters

	mu      sync.Mutex
	waiters map[string]map[*runWaiter]struct{} // by run
	n       int
	stop    context.CancelFunc // of the goroutines, nil without them
	heard   bool               // notifications arrive now
	alive   sync.WaitGroup     // the goroutines
}

type runWaiter struct {
	run  string
	seen string        // the state that the waiter knows, under the lock of the bus
	wake chan struct{} // has room for one signal, so none is lost between two looks
}

func newWaitBus(be store.Backend, most int) *waitBus {
	return &waitBus{store: be, most: most, waiters: map[string]map[*runWaiter]struct{}{}}
}

// join adds a waiter, who must leave. It returns nil if there is no room.
func (b *waitBus) join(run string) *runWaiter {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.n >= b.most {
		return nil
	}
	w := &runWaiter{run: run, wake: make(chan struct{}, 1)}
	if b.waiters[run] == nil {
		b.waiters[run] = map[*runWaiter]struct{}{}
	}
	b.waiters[run][w] = struct{}{}
	if b.n++; b.n == 1 {
		ctx, cancel := context.WithCancel(context.Background())
		b.stop, b.heard = cancel, false
		b.alive.Go(func() { b.poll(ctx) })
		if bus, ok := b.store.(runBus); ok {
			b.alive.Go(func() { b.listen(ctx, bus) })
		}
	}
	return w
}

func (b *waitBus) leave(w *runWaiter) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.waiters[w.run], w)
	if len(b.waiters[w.run]) == 0 {
		delete(b.waiters, w.run)
	}
	if b.n--; b.n == 0 {
		b.stop()
	}
}

// saw notes the state that w has read. Only another one wakes it from the poll.
func (b *waitBus) saw(w *runWaiter, state string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	w.seen = state
}

func (w *runWaiter) signal() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// changed wakes all who wait for run.
func (b *waitBus) changed(run string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for w := range b.waiters[run] {
		w.signal()
	}
}

func (b *waitBus) pause() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, listens := b.store.(runBus)
	switch {
	case !listens:
		return waitPoll
	case b.heard:
		return waitPollListening
	}
	return waitPollBroken
}

func (b *waitBus) watched() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Collect(maps.Keys(b.waiters))
}

// poll reads the state of all these runs from time to time.
func (b *waitBus) poll(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.pause()):
		}
		for batch := range slices.Chunk(b.watched(), waitBatch) {
			states, err := b.store.RunStates(ctx, batch)
			if err != nil {
				break // the next round asks again, and each waiter has its own end
			}
			b.mu.Lock()
			for _, run := range batch {
				for w := range b.waiters[run] {
					if w.seen != "" && w.seen != states[run] {
						w.signal()
					}
				}
			}
			b.mu.Unlock()
		}
	}
}

// listen passes on what other servers and this one change. After a connection broke it
// pauses, longer each time, while poll goes on.
func (b *waitBus) listen(ctx context.Context, bus runBus) {
	hears := func(yes bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if ctx.Err() == nil { // or it is about the goroutines of others by now
			b.heard = yes
		}
	}
	for pause := listenAgain; ; pause = min(2*pause, listenAgainMost) {
		begun := time.Now()
		_ = bus.ListenRuns(ctx, func() {
			hears(true)
			b.wakeAll() // for what changed before
		}, b.changed)
		hears(false)
		if time.Since(begun) > listenAgainMost { // it worked for a while
			pause = listenAgain
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (b *waitBus) wakeAll() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, waiters := range b.waiters {
		for w := range waiters {
			w.signal()
		}
	}
}
