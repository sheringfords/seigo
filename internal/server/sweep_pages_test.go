package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
)

// listCountingStore fails the unbounded run list.
type listCountingStore struct {
	*store.Store
	pages []int
}

func (l *listCountingStore) ListRuns(ctx context.Context, limit int) ([]store.RunRecord, error) {
	return nil, fmt.Errorf("a sweep listed every run (limit %d)", limit)
}

func (l *listCountingStore) ListOpenRuns(ctx context.Context, after string, limit int) ([]store.RunRecord, error) {
	runs, err := l.Store.ListOpenRuns(ctx, after, limit)
	l.pages = append(l.pages, len(runs))
	return runs, err
}

// TestSweepReadsOpenRunsOnlyAndAllOfThem: finished runs cost a sweep nothing,
// and stale runs beyond the first page recover too, although each recovery
// takes its run out of the list that is being paged.
func TestSweepReadsOpenRunsOnlyAndAllOfThem(t *testing.T) {
	inner, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	st := &listCountingStore{Store: inner}
	s := New(Options{InsecureLocalDev: true, Store: st})
	old := s.now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	const open = openRunPage + 20
	for i := range open + 40 {
		id, state := fmt.Sprintf("r%04d", i), store.StatePending
		if i >= open {
			state = store.StateVerified
		}
		if err := st.CreateRun(t.Context(), store.RunRecord{ID: id, ActionName: "a", IdempotencyKey: id, State: state, CreatedAt: old, UpdatedAt: old}); err != nil {
			t.Fatal(err)
		}
	}
	phaseBSweep(t, s)
	if fmt.Sprint(st.pages) != fmt.Sprint([]int{openRunPage, 20}) {
		t.Fatalf("pages: %v", st.pages)
	}
	if left, err := inner.ListOpenRuns(t.Context(), "", 10); err != nil || len(left) != 0 {
		t.Fatalf("%d runs were not recovered, %v", len(left), err)
	}
}

// TestLegacyOutboxMovesOnce: an entry of the old KV outbox is handed to the
// table, where a claim guards it, and is sent once.
func TestLegacyOutboxMovesOnce(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	wh, err := notify.NewWebhook(st, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{InsecureLocalDev: true, Store: st, NotifyWebhook: wh, WebhookURL: "https://example.test/hook"})
	ev, err := wh.Prepare(t.Context(), "run-1", notify.ApprovalPending, "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateKV(t.Context(), "server_notify_outbox", "approval:run-1", func([]byte, bool) ([]byte, error) {
		return json.Marshal(notificationDelivery{Event: ev})
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.moveLegacyOutbox(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
	rows, err := st.ClaimDueWebhookOutbox(t.Context(), now, "t", time.Minute, 9)
	if err != nil || len(rows) != 1 || rows[0].ID != "approval:run-1" || rows[0].URL != "https://example.test/hook" {
		t.Fatalf("%+v %v", rows, err)
	}
}
