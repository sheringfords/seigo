package server

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	tailBatch = 100
	tailPoll  = 300 * time.Millisecond
	// tailKeep is how many events a stream can be late before it reads the
	// database itself.
	tailKeep = 1000
	// DefaultMaxEventSubscribers caps concurrent /v1/events SSE streams.
	DefaultMaxEventSubscribers = 64
)

var errTooManyEventStreams = errors.New("maximum concurrent /v1/events subscribers reached")

var closedChan = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// tailEvent is one event as a stream sends it.
type tailEvent struct {
	cursor  store.EventCursor
	id      int64
	tenant  string
	payload []byte
}

func newTailEvent(se store.StoredEvent) tailEvent {
	se.Event.ActionName = proof.RedactTextSecrets(se.Event.ActionName)
	se.Event.Summary = proof.RedactTextSecrets(se.Event.Summary)
	if len(se.Event.Details) > 0 {
		if m, ok := proof.RedactAny(se.Event.Details).(map[string]any); ok {
			se.Event.Details = m
		}
	}
	b, _ := json.Marshal(se)
	return tailEvent{cursor: se.Cursor, id: se.ID, tenant: se.TenantID, payload: b}
}

func readTail(ctx context.Context, be store.Backend, after store.EventCursor) ([]tailEvent, error) {
	stored, err := be.ListEventsSince(ctx, after, tailBatch)
	if err != nil {
		return nil, err
	}
	events := make([]tailEvent, len(stored))
	for i, se := range stored {
		events[i] = newTailEvent(se)
	}
	return events, nil
}

// eventTail reads new events once for all streams of this server. It asks the
// database for nothing while there is no stream.
type eventTail struct {
	mu       sync.Mutex
	cur      *tailRun
	maxCount int // 0 uses DefaultMaxEventSubscribers
}

// tailRun lasts from the first stream to the last one, or to an error.
type tailRun struct {
	tail    *eventTail
	cancel  context.CancelFunc
	readers int

	from    store.EventCursor // events has all that came after it
	events  []tailEvent
	changed chan struct{} // closed when events or err change
	err     error
}

// join adds a stream that wants what comes after now. The caller must leave.
func (s *Server) joinTail(ctx context.Context) (*tailRun, store.EventCursor, error) {
	t := &s.tail
	t.mu.Lock()
	limit := t.maxCount
	if limit <= 0 {
		limit = DefaultMaxEventSubscribers
	}
	if t.cur != nil && t.cur.readers >= limit {
		t.mu.Unlock()
		return nil, store.EventCursor{}, errTooManyEventStreams
	}
	t.mu.Unlock()
	now, err := s.store.LatestEvent(ctx)
	if err != nil {
		return nil, now, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cur != nil && t.cur.readers >= limit {
		return nil, store.EventCursor{}, errTooManyEventStreams
	}
	if t.cur == nil {
		ctx, cancel := context.WithCancel(context.Background())
		t.cur = &tailRun{tail: t, cancel: cancel, from: now, changed: make(chan struct{})}
		go s.runTail(ctx, t.cur, now)
	}
	t.cur.readers++
	return t.cur, now, nil
}

func (r *tailRun) leave() {
	r.tail.mu.Lock()
	defer r.tail.mu.Unlock()
	if r.readers--; r.readers == 0 {
		r.end()
	}
}

// end lets the next stream start a new run. The caller holds the lock.
func (r *tailRun) end() {
	r.cancel()
	if r.tail.cur == r {
		r.tail.cur = nil
	}
}

// after returns the kept events after a cursor and a channel that closes when
// there are more. late means that some of them are not kept any more.
func (r *tailRun) after(c store.EventCursor) (events []tailEvent, changed <-chan struct{}, late bool, err error) {
	r.tail.mu.Lock()
	defer r.tail.mu.Unlock()
	if c.Before(r.from) {
		return nil, r.changed, true, nil
	}
	i := sort.Search(len(r.events), func(i int) bool { return c.Before(r.events[i].cursor) })
	return r.events[i:len(r.events):len(r.events)], r.changed, false, r.err
}

func (r *tailRun) add(events []tailEvent, err error) {
	r.tail.mu.Lock()
	defer r.tail.mu.Unlock()
	r.events = append(r.events, events...)
	if drop := len(r.events) - tailKeep; drop > 0 {
		r.from = r.events[drop-1].cursor
		r.events = append([]tailEvent(nil), r.events[drop:]...) // streams may still read the old ones
	}
	if err != nil {
		r.err = err
		r.end()
	}
	close(r.changed)
	r.changed = make(chan struct{})
}

func (s *Server) runTail(ctx context.Context, r *tailRun, cursor store.EventCursor) {
	wait := tailPoll
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopping:
			return
		case <-s.after(wait):
		}
		events, err := readTail(ctx, s.store, cursor)
		if ctx.Err() != nil {
			return // nobody is left to tell
		}
		if len(events) > 0 || err != nil {
			r.add(events, err)
		}
		if err != nil {
			return
		}
		// A full batch may have more behind it: read on without waiting.
		wait = tailPoll
		if len(events) == tailBatch {
			wait = 0
		}
		if len(events) > 0 {
			cursor = events[len(events)-1].cursor
		}
	}
}
