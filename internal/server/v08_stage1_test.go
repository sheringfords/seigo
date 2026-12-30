package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
)

func TestV08HealthzWorksUnderMTLSAndRequireDPoP(t *testing.T) {
	s := v07Server(t, Options{
		RequireDPoP: true,
		Auth: AuthConfig{
			MTLS:          true,
			MTLSOperators: map[string]bool{"spiffe://prod/supervisor": true},
		},
	})
	ts := httptest.NewServer(s)
	defer ts.Close()

	// Unauthenticated /healthz returns minimal {"status":"ok"} with zero state_dir/counters.
	status, _, body := v07Request(t, ts.Client(), ts.URL, "GET", "/healthz", "", nil, nil)
	v07Status(t, status, 200)
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload) != 1 || payload["status"] != "ok" {
		t.Fatalf("unexpected /healthz payload: %v", payload)
	}
}

func TestV08MemoryWriteRejectsUnknownSession(t *testing.T) {
	s := v07Server(t, Options{})
	ts := httptest.NewServer(s)
	defer ts.Close()

	entry := memory.Entry{
		ID:         "unreg-1",
		Content:    "should fail",
		Provenance: memory.TrustedUser,
		SessionID:  "never-started-session",
		Epoch:      1,
		BranchID:   "main",
		EntryKind:  memory.Fact,
	}
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/memory", "operator-test-token", entry, nil)
	v07Status(t, status, 409)
}

func TestV08PendingMemoryRollbackTargetEpochPreventsOverFence(t *testing.T) {
	s := v07DurableServer(t, Options{})
	ctx := context.Background()

	if _, err := s.epochs.StartSession(ctx, "s-target"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.epochs.Advance(ctx, "s-target"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.memory.Write(ctx, memory.Entry{
		ID: "ep2-keep", Content: "keep", Principal: "supervisor", Provenance: memory.TrustedUser,
		SessionID: "s-target", BranchID: "main", Epoch: 2, EntryKind: memory.Fact,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.epochs.Advance(ctx, "s-target"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.memory.Write(ctx, memory.Entry{
		ID: "ep3-drop", Content: "drop", Principal: "supervisor", Provenance: memory.TrustedUser,
		SessionID: "s-target", BranchID: "main", Epoch: 3, EntryKind: memory.Fact,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate crash after prepareMemoryRollback(to_epoch=1) before RollbackAndFork failed.
	if _, _, err := s.prepareMemoryRollback(ctx, "s-target", 1); err != nil {
		t.Fatal(err)
	}
	// Later, a valid rollback rewinds to epoch 2 (only epoch 3 is superseded, NOT epoch 2).
	if _, _, err := s.prepareMemoryRollback(ctx, "s-target", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.epochs.RollbackAndFork(ctx, "s-target", 2, "fork-2"); err != nil {
		t.Fatal(err)
	}

	// Recovery must NOT over-fence epoch 2 using the stale to_epoch=1 record.
	if err := s.recoverMemoryRollbacks(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, _, body := v07Request(t, ts.Client(), ts.URL, "GET", "/v1/memory/query", "operator-test-token", nil, nil)
	v07Status(t, status, 200)
	var got []memory.Entry
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "ep2-keep" {
		t.Fatalf("expected only ep2-keep to survive, got %+v", got)
	}
}

type failingGetRunStore struct {
	store.Backend
	failErr error
}

func (f *failingGetRunStore) GetRunByID(ctx context.Context, id string) (*store.RunRecord, error) {
	return nil, f.failErr
}

func TestV08WebhookCallbackReturns500OnStorageError(t *testing.T) {
	s := v07Server(t, Options{})
	inbound := []byte(strings.Repeat("z", 32))
	wh, err := notify.NewWebhook(s.store, []byte(strings.Repeat("o", 32)), inbound)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := wh.Prepare(context.Background(), "run-db-err", notify.ApprovalPending, "approval", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s.notifyWebhook = wh
	s.store = &failingGetRunStore{Backend: s.store, failErr: errors.New("connection reset by peer")}
	ts := httptest.NewServer(s)
	defer ts.Close()

	cb := notify.Callback{Kind: notify.ApprovalPending, EventID: "run-db-err", Nonce: ev.Nonce, Decision: "approve", Approver: "supervisor"}
	raw, _ := json.Marshal(cb)
	sig, _ := notify.SignWebhook(inbound, raw, time.Now())
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", cb, map[string]string{"X-Seigo-Signature": sig})
	v07Status(t, status, 500)
}
