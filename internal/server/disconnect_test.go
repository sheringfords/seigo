package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// roaming is a store whose client loses its connection when the claim begins.
type roaming struct {
	store.Backend
	leave func()
}

func (r *roaming) ClaimWithEvents(ctx context.Context, id *proof.Identity, c store.ClaimRequest) (store.Grant, bool, error) {
	r.leave()
	return r.Backend.ClaimWithEvents(ctx, id, c)
}

// A client that moves from Wi-Fi to 5G loses its connection. Before the claim nothing
// is sent, and the same key works at once. When the claim has begun the call is sent
// and its answer recorded, for the client to read with the same key. In neither case
// is the outcome of a call unknown because of the client.
func TestDisconnectAroundTheClaim(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := &roaming{Backend: open(), leave: func() {}}
		w := newWorker(t, config.TargetConfig{}, be)
		submit := func(ctx context.Context, key string) int {
			r := httptest.NewRequest(http.MethodPost, "/proxy/slow/x", strings.NewReader(`{"key":"`+key+`"}`)).WithContext(ctx)
			r.Header.Set("Authorization", "Bearer tok-alice")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Seigo-Key", key)
			rec := httptest.NewRecorder()
			testintent.Add(r)
			w.srv.ServeHTTP(rec, r)
			code, _ := feedback.Unframe(rec.Header(), rec.Code, rec.Body.Bytes())
			return code
		}
		stateOf := func(key string) store.RunRecord {
			t.Helper()
			runs, err := be.ListRuns(context.Background(), 10)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range runs {
				if strings.Contains(fmt.Sprint(r.Inputs), key) {
					return r
				}
			}
			t.Fatalf("no run for %s", key)
			return store.RunRecord{}
		}

		ctx, leave := context.WithCancel(context.Background())
		w.srv.testHookBeforeExecGuards = func(store.RunRecord) { leave() }
		submit(ctx, "before")
		if run := stateOf("before"); run.State != store.StateRetryableConflict || run.DispatchGeneration != 0 || w.arrived() != 0 {
			t.Errorf("left before the claim: %s, generation %d, %d calls", run.State, run.DispatchGeneration, w.arrived())
		}
		w.srv.testHookBeforeExecGuards = nil
		if code := submit(context.Background(), "before"); code != http.StatusOK || w.arrived() != 1 {
			t.Errorf("the same key again: %d, %d calls", code, w.arrived())
		}

		ctx, leave = context.WithCancel(context.Background())
		be.leave = leave
		submit(ctx, "during")
		if run := stateOf("during"); run.State != store.StateReported || w.arrived() != 2 {
			t.Errorf("left during the claim: %s: %s, %d calls", run.State, run.ErrorSummary, w.arrived())
		}
		if code := submit(context.Background(), "during"); code != http.StatusOK || w.arrived() != 2 {
			t.Errorf("the answer for the same key: %d, %d calls", code, w.arrived())
		}
	})
}
