package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/proof"
)

func eventRun(t *testing.T, be Backend, id string) {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := be.CreateRun(t.Context(), RunRecord{ID: id, ActionName: "a", IdempotencyKey: "k-" + id, InputHash: "h", State: StatePending, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
}

// drainEvents reads on from a cursor to the end.
func drainEvents(t *testing.T, be Backend, after EventCursor, limit int) (runs []string, last EventCursor) {
	t.Helper()
	for last = after; ; {
		events, err := be.ListEventsSince(t.Context(), last, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if !last.Before(ev.Cursor) {
				t.Fatalf("%v comes after %v", ev.Cursor, last)
			}
			last = ev.Cursor
			runs = append(runs, ev.Event.RunID)
		}
		if len(events) < limit {
			return runs, last
		}
	}
}

// A transaction that began first commits last. A reader that has the event of
// the later one by then must still get that of the first.
func TestPostgresEventStreamNoSkipOutOfOrderCommit(t *testing.T) {
	be, err := OpenPostgres(t.Context(), TestPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{"before", "slow", "fast", "slower"} {
		eventRun(t, be, run)
	}
	add := func(tx pgx.Tx, run string) {
		t.Helper()
		if _, err := pgAppendEvent(t.Context(), tx, id, proof.Event{RunID: run, ActionName: "a", IdempotencyKey: "k-" + run, EventType: proof.EventAuthorized, TimestampUTC: "2026-01-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	begin := func(runs ...string) pgx.Tx {
		t.Helper()
		tx, err := be.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		for _, run := range runs {
			add(tx, run)
		}
		return tx
	}
	commit := func(tx pgx.Tx) {
		t.Helper()
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	commit(begin("before"))
	awaitEvent(t, be, "before")

	slow := begin("slow")                        // the lower transaction, and the lower number
	slower := begin()                            // the lower transaction, but a higher number
	mustExec(t, slower, `SELECT txid_current()`) // it has its place now
	fast := begin("fast")
	commit(fast)
	add(slower, "slower")

	start, err := be.LatestEvent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// What a stream does that goes by numbers alone: it has 3, and never sees 2.
	var highest int64
	if err := be.pool.QueryRow(t.Context(), `SELECT MAX(id) FROM events`).Scan(&highest); err != nil || highest <= start.ID {
		t.Fatalf("the test shows nothing: event %d, cursor %v, %v", highest, start, err)
	}
	if runs, _ := drainEvents(t, be, start, 10); len(runs) != 0 {
		t.Fatalf("%v could be read while an older transaction runs", runs)
	}
	commit(slow)
	if runs, _ := drainEvents(t, be, start, 10); fmt.Sprint(runs) != "[slow]" {
		t.Fatalf("after the oldest transaction: %v", runs)
	}
	commit(slower)
	awaitEvent(t, be, "fast")
	for _, limit := range []int{1, 2, 10} {
		if runs, _ := drainEvents(t, be, start, limit); fmt.Sprint(runs) != "[slow slower fast]" {
			t.Fatalf("batches of %d: %v", limit, runs)
		}
	}
}

func mustExec(t *testing.T, tx pgx.Tx, q string) {
	t.Helper()
	if _, err := tx.Exec(t.Context(), q); err != nil {
		t.Fatal(err)
	}
}

// awaitEvent waits until readers have the event of a run: other tests on the same
// server have transactions too.
func awaitEvent(t *testing.T, be Backend, run string) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if runs, _ := drainEvents(t, be, EventCursor{}, 100); len(runs) > 0 && contains(runs, run) {
			return
		}
	}
	t.Fatalf("the event of %s never came", run)
}

func contains(all []string, one string) bool {
	for _, s := range all {
		if s == one {
			return true
		}
	}
	return false
}

// Many writers commit in any order while one reader follows. It gets every event
// once, and those of a run in their order.
func TestEventStreamIsComplete(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be := open()
		id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		const writers, each = 8, 12
		for w := range writers {
			eventRun(t, be, fmt.Sprint("w", w))
		}
		var wg sync.WaitGroup
		for w := range writers {
			wg.Go(func() {
				for range each {
					run := fmt.Sprint("w", w)
					if _, err := be.AppendEvent(context.Background(), id, proof.Event{RunID: run, ActionName: "a", IdempotencyKey: "k-" + run, EventType: proof.EventAuthorized, TimestampUTC: "2026-01-01T00:00:00Z"}); err != nil {
						t.Error(err)
					}
				}
			})
		}
		next := map[string]int{}
		var at EventCursor
		seen := 0
		for deadline := time.Now().Add(time.Minute); seen < writers*each && time.Now().Before(deadline); {
			events, err := be.ListEventsSince(t.Context(), at, 7)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range events {
				if next[ev.Event.RunID]++; ev.Event.Seq != next[ev.Event.RunID] || !at.Before(ev.Cursor) {
					t.Fatalf("event %d of %s, want %d", ev.Event.Seq, ev.Event.RunID, next[ev.Event.RunID])
				}
				at = ev.Cursor
				seen++
			}
		}
		wg.Wait()
		if last, err := be.LatestEvent(t.Context()); seen != writers*each || err != nil || last != at {
			t.Errorf("%d of %d events, at %v of %v, %v", seen, writers*each, at, last, err)
		}
	})
}

// A dump that is restored elsewhere brings transaction IDs that are ahead of the
// new server's. Its events stay readable, in the order that they had.
func TestPostgresEventsOfAnotherCluster(t *testing.T) {
	dsn := TestPostgres(t)
	be, err := OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{"one", "two", "three"} {
		eventRun(t, be, run)
		if _, err := be.AppendEvent(t.Context(), id, proof.Event{RunID: run, ActionName: "a", IdempotencyKey: "k-" + run, EventType: proof.EventAuthorized, TimestampUTC: "2026-01-01T00:00:00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := be.pool.Exec(t.Context(), `UPDATE events SET xid = '9000000000000000000' WHERE run_id = 'two'`); err != nil {
		t.Fatal(err)
	}
	_ = be.Close()
	if be, err = OpenPostgres(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	awaitEvent(t, be, "three")
	if runs, _ := drainEvents(t, be, EventCursor{}, 10); fmt.Sprint(runs) != "[one two three]" {
		t.Errorf("%v", runs)
	}
	var reset int
	if err := be.pool.QueryRow(t.Context(), `SELECT COUNT(*) FROM events WHERE xid = '0'`).Scan(&reset); err != nil || reset != 2 {
		t.Errorf("%d events lost their transaction, %v", reset, err)
	}
}
