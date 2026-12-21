package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

func TestAsyncWebhookOutboxDeliveryRetryAndDeadLetter(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	wh, err := NewWebhook(st, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway) // fail first attempt
			return
		}
		w.WriteHeader(http.StatusOK) // succeed second attempt
	}))
	defer srv.Close()
	wh.client = srv.Client()

	now := time.Now().UTC()
	ev, err := wh.Prepare(ctx, "run-outbox-1", ApprovalPending, "needs approval", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnqueueOutbox(ctx, st, "approval:run-outbox-1", srv.URL, Generic, "", ev, now); err != nil {
		t.Fatal(err)
	}

	// First drain hits 502 -> schedules exponential backoff, 0 delivered.
	delivered, err := DrainOutbox(ctx, st, wh, 4, now)
	if err != nil || delivered != 0 {
		t.Fatalf("expected 0 delivered on first attempt, got %d err=%v", delivered, err)
	}
	// Immediately draining before backoff elapses must not retry yet.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(time.Second))
	if err != nil || delivered != 0 || calls.Load() != 1 {
		t.Fatalf("expected backoff to defer retry, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
	// After backoff elapses, second drain succeeds and marks row delivered.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(5*time.Second))
	if err != nil || delivered != 1 || calls.Load() != 2 {
		t.Fatalf("expected 1 delivered after backoff, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
	// Subsequent drain has nothing left to deliver.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(10*time.Second))
	if err != nil || delivered != 0 || calls.Load() != 2 {
		t.Fatalf("expected 0 delivered once complete, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
}
