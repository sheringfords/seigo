package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/logging"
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
	delivered, err := DrainOutbox(ctx, st, wh, 4, now, nil)
	if err != nil || delivered != 0 {
		t.Fatalf("expected 0 delivered on first attempt, got %d err=%v", delivered, err)
	}
	// Immediately draining before backoff elapses must not retry yet.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(time.Second), nil)
	if err != nil || delivered != 0 || calls.Load() != 1 {
		t.Fatalf("expected backoff to defer retry, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
	// After backoff elapses, second drain succeeds and marks row delivered.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(5*time.Second), nil)
	if err != nil || delivered != 1 || calls.Load() != 2 {
		t.Fatalf("expected 1 delivered after backoff, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
	// Subsequent drain has nothing left to deliver.
	delivered, err = DrainOutbox(ctx, st, wh, 4, now.Add(10*time.Second), nil)
	if err != nil || delivered != 0 || calls.Load() != 2 {
		t.Fatalf("expected 0 delivered once complete, got delivered=%d calls=%d err=%v", delivered, calls.Load(), err)
	}
}

// TestOverlappingDrainsSendEachRowOnce: sweepers whose leadership overlaps
// drain one outbox at the same time, some of them stopped half way.
func TestOverlappingDrainsSendEachRowOnce(t *testing.T) {
	for _, db := range []string{"sqlite", "postgres"} {
		t.Run(db, func(t *testing.T) {
			var st interface {
				store.Backend
				store.RelationalStore
			}
			var err error
			if db == "sqlite" {
				st, err = store.Open(t.TempDir())
			} else {
				dsn := os.Getenv("SEIGO_TEST_PG_DSN")
				if dsn == "" {
					t.Skip("SEIGO_TEST_PG_DSN not set")
				}
				st, err = store.OpenPostgres(t.Context(), dsn)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.(io.Closer).Close() }()
			wh, err := NewWebhook(st, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
			if err != nil {
				t.Fatal(err)
			}
			var mu sync.Mutex
			sent := map[string]int{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ev Event
				_ = json.NewDecoder(r.Body).Decode(&ev)
				time.Sleep(20 * time.Millisecond)
				mu.Lock()
				sent[ev.ID]++
				mu.Unlock()
			}))
			defer srv.Close()
			wh.client = srv.Client()

			const rows = 30
			now, run := time.Now().UTC(), fmt.Sprint(time.Now().UnixNano())
			for i := range rows {
				ev, err := wh.Prepare(t.Context(), fmt.Sprintf("%s-%d", run, i), ApprovalPending, "x", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if err := EnqueueOutbox(t.Context(), st, ev.ID, srv.URL, Generic, "", ev, now); err != nil {
					t.Fatal(err)
				}
			}
			var wg sync.WaitGroup
			var delivered atomic.Int64
			for range 6 {
				wg.Go(func() {
					n, err := DrainOutbox(t.Context(), st, wh, 4, now, nil)
					if err != nil {
						t.Error(err)
					}
					delivered.Add(int64(n))
				})
			}
			wg.Wait()
			if _, err := DrainOutbox(t.Context(), st, wh, 4, now.Add(time.Minute), nil); err != nil {
				t.Fatal(err)
			}
			for i := range rows {
				if n := sent[fmt.Sprintf("%s-%d", run, i)]; n != 1 {
					t.Errorf("row %d was sent %d times", i, n)
				}
			}
			if delivered.Load() != rows {
				t.Errorf("%d rows recorded as delivered, want %d", delivered.Load(), rows)
			}
		})
	}
}

// TestDeliveryIsRecordedWhenTheSweepStops: the sweep loses its leadership while
// the endpoint answers. The delivery is written down, so it is not repeated.
func TestDeliveryIsRecordedWhenTheSweepStops(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	wh, err := NewWebhook(st, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var calls atomic.Int32
	wh.client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		stop()
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})}
	now := time.Now().UTC()
	ev, err := wh.Prepare(t.Context(), "e", ApprovalPending, "x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnqueueOutbox(t.Context(), st, "e", "https://example.test/", Generic, "", ev, now); err != nil {
		t.Fatal(err)
	}
	if n, err := DrainOutbox(ctx, st, wh, 4, now, nil); n != 1 {
		t.Fatalf("%d recorded, %v", n, err)
	}
	if n, err := DrainOutbox(t.Context(), st, wh, 4, now.Add(time.Minute), nil); n != 0 || err != nil || calls.Load() != 1 {
		t.Fatalf("sent again: %d, %v, %d calls", n, err, calls.Load())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Whoever runs a sweep hears of each attempt that failed, of the last one, and of what
// ran out of time before anybody got it. A nil Report writes to the standard log.
// Each failed attempt is an error, also when another one follows.
func TestFailuresAreErrors(t *testing.T) {
	for _, f := range []Failure{{}, {Dropped: true}, {Callback: true}, {Callback: true, Dropped: true}} {
		var log strings.Builder
		l, err := logging.New(&log, "json")
		if err != nil {
			t.Fatal(err)
		}
		f.ID, f.Err = "n-1", errors.New("status 502")
		f.Log(l)
		what, next := "a notification was not delivered", "it is sent again later"
		if f.Callback {
			what = "a callback was not delivered"
		}
		if f.Dropped {
			next = "it is not sent again"
		}
		for _, want := range []string{`"level":"ERROR"`, what, next, "status 502"} {
			if !strings.Contains(log.String(), want) {
				t.Errorf("%+v: no %s in %s", f, want, log.String())
			}
		}
	}
}

func TestDrainReportsWhatIsNotDelivered(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		wh, err := NewWebhook(st, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
		defer srv.Close()
		wh.client = srv.Client()
		now := time.Now().UTC()
		for _, id := range []string{"tried", "late"} {
			ev, err := wh.Prepare(t.Context(), id, ApprovalPending, "s", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			ev.ExpiresAt = now.Add(time.Hour)
			due := now
			if id == "late" { // its first attempt would be after its end
				due, ev.ExpiresAt = now.Add(30*24*time.Hour), now.Add(time.Minute)
			}
			if err := EnqueueOutbox(t.Context(), st, id, srv.URL+"/hook-password", Generic, "", ev, due); err != nil {
				t.Fatal(err)
			}
		}
		got := map[string][]string{}
		var mu sync.Mutex
		report := func(f Failure) {
			mu.Lock()
			defer mu.Unlock()
			if f.Callback || f.EventID != f.ID || f.Kind != ApprovalPending || strings.Contains(f.Err.Error(), "hook-password") {
				t.Errorf("%+v", f)
			}
			got[f.ID] = append(got[f.ID], fmt.Sprintf("%d %t", f.Attempt, f.Dropped))
		}
		for range DefaultOutboxMaxAttempts + 3 {
			if n, err := DrainOutbox(t.Context(), st, wh, 4, now, report); n != 0 || err != nil {
				t.Fatal(n, err)
			}
			now = now.Add(outboxMaxBackoff)
		}
		want := []string{}
		for i := range DefaultOutboxMaxAttempts {
			want = append(want, fmt.Sprintf("%d %t", i+1, i+1 == DefaultOutboxMaxAttempts))
		}
		if !slices.Equal(got["tried"], want) || !slices.Equal(got["late"], []string{"0 true"}) {
			t.Fatalf("%v", got)
		}
		// The row that was given up was reported then, so its end is not news.
		if _, err := DrainOutbox(t.Context(), st, wh, 4, now.Add(2*time.Hour), report); err != nil || len(got["tried"]) != len(want) {
			t.Fatalf("%v %v", got, err)
		}
	})
}
