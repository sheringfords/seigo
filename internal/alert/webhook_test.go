package alert_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/alert"
)

func TestNotifierPostsJSONAlertWithoutBlocking(t *testing.T) {
	var mu sync.Mutex
	var received []alert.Payload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		var p alert.Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode webhook payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := alert.New(srv.URL)
	n.Emit(alert.Payload{
		Event:          "uncertain",
		RunID:          "run_test_1",
		ActionName:     "deploy.prod",
		IdempotencyKey: "k1",
		State:          "UNCERTAIN",
		Detail:         "timeout after 5s",
	})
	n.Emit(alert.Payload{
		Event:          "blocked_blind_replay",
		RunID:          "run_test_1",
		ActionName:     "deploy.prod",
		IdempotencyKey: "k1",
		State:          "UNCERTAIN",
		Detail:         "blind replay blocked",
	})
	n.Flush(2 * time.Second)

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 webhook alerts, got %d", len(received))
	}
}
