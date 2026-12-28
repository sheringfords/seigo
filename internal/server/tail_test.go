package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// countEvents counts the reads of new events, and makes them up.
type countEvents struct {
	store.Backend
	reads chan store.EventCursor
	stock chan []store.StoredEvent
}

func (c *countEvents) LatestEvent(context.Context) (store.EventCursor, error) {
	return store.EventCursor{XID: 1}, nil
}

func (c *countEvents) ListEventsSince(ctx context.Context, after store.EventCursor, limit int) ([]store.StoredEvent, error) {
	c.reads <- after
	select {
	case ev := <-c.stock:
		if ev == nil {
			return nil, errors.New("the database is gone")
		}
		return ev, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func madeUp(from, n int) []store.StoredEvent {
	out := make([]store.StoredEvent, n)
	for i := range out {
		id := int64(from + i)
		out[i] = store.StoredEvent{ID: id, Cursor: store.EventCursor{XID: uint64(id), ID: id}}
	}
	return out
}

// However many streams there are, a server reads each event once. It stops with
// the last stream.
func TestOneTailForAllStreams(t *testing.T) {
	be := &countEvents{reads: make(chan store.EventCursor), stock: make(chan []store.StoredEvent, 1)}
	s := &Server{store: be, stopping: make(chan struct{}), after: func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		c <- time.Time{}
		return c
	}}
	var first *tailRun
	for range 50 {
		r, cursor, err := s.joinTail(t.Context())
		if err != nil || cursor != (store.EventCursor{XID: 1}) || first != nil && r != first {
			t.Fatalf("%v %v", cursor, err)
		}
		first = r
	}
	if after := <-be.reads; after != (store.EventCursor{XID: 1}) {
		t.Fatalf("the first read is after %v", after)
	}
	_, changed, _, _ := first.after(store.EventCursor{XID: 1})
	be.stock <- madeUp(2, tailBatch)
	<-changed
	last := store.EventCursor{XID: tailBatch + 1, ID: tailBatch + 1}
	if after := <-be.reads; after != last {
		t.Fatalf("the second read is after %v", after)
	}
	for at, want := range map[int]int{1: tailBatch, 2: tailBatch - 1, tailBatch: 1, tailBatch + 1: 0} {
		c := store.EventCursor{XID: uint64(at), ID: int64(at)}
		if at == 1 {
			c.ID = 0
		}
		if got, _, late, err := first.after(c); len(got) != want || late || err != nil {
			t.Errorf("after %v: %d events, want %d (late %v, %v)", c, len(got), want, late, err)
		}
	}
	// A stream that is behind what is kept has to read for itself.
	for i := 1; i <= tailKeep/tailBatch; i++ {
		_, changed, _, _ := first.after(last)
		be.stock <- madeUp(2+i*tailBatch, tailBatch)
		<-changed
		<-be.reads
	}
	if _, _, late, _ := first.after(store.EventCursor{XID: 100, ID: 100}); !late {
		t.Error("a stream would skip the events that are not kept")
	}
	if got, _, late, _ := first.after(last); late || len(got) != tailKeep {
		t.Errorf("%d events are kept, late %v", len(got), late)
	}
	for range 49 {
		first.leave()
	}
	if s.tail.cur == nil {
		t.Fatal("the tail stopped before the last stream")
	}
	first.leave()
	if s.tail.cur != nil {
		t.Fatal("the tail goes on without a stream")
	}
	// An error ends the streams that there are, and not the next one.
	r, _, _ := s.joinTail(t.Context())
	if r == first {
		t.Fatal("the old tail was used again")
	}
	<-be.reads
	_, changed, _, _ = r.after(store.EventCursor{XID: 1})
	be.stock <- nil
	<-changed
	if _, _, _, err := r.after(store.EventCursor{XID: 1}); err == nil {
		t.Error("the error is lost")
	}
	next, _, err := s.joinTail(t.Context())
	if err != nil || next == r {
		t.Error("a new stream got the failed tail")
	}
	r.leave()
	if s.tail.cur != next {
		t.Error("the end of an old stream ended the new tail")
	}
	next.leave()
}

func TestTailPayloadIsRedacted(t *testing.T) {
	ev := madeUp(1, 1)[0]
	ev.Event.Summary = "Authorization: Bearer sk-live-0123456789abcdef0123456789"
	if got := fmt.Sprintf("%s", newTailEvent(ev).payload); got == "" || containsSecret(got) {
		t.Errorf("%s", got)
	}
}

func containsSecret(s string) bool {
	for i := 0; i+16 <= len(s); i++ {
		if s[i:i+16] == "0123456789abcdef" {
			return true
		}
	}
	return false
}
