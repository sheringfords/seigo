package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
)

// Regression test for MEDIUM-1: failed epoch rollback must clear its pending
// memory rollback fence so a subsequent valid rollback does not over-rollback
// earlier epochs.
func TestRound2FailedEpochRollbackClearsPendingMemoryFence(t *testing.T) {
	s := v07Server(t, Options{})
	ts := httptest.NewServer(s)
	defer ts.Close()
	client := ts.Client()

	status, _, _ := v07Request(t, client, ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "m1-session"}, nil)
	v07Status(t, status, 201)
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/epochs/advance", "operator-test-token", map[string]any{"session_id": "m1-session"}, nil)
	v07Status(t, status, 200)
	// Write memory entry at epoch 2 while epoch 2 is active.
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/memory", "operator-test-token", memory.Entry{
		ID: "ep2", Content: "keep me", Provenance: memory.TrustedUser, SessionID: "m1-session", Epoch: 2, BranchID: "main", EntryKind: memory.Fact,
	}, nil)
	v07Status(t, status, 201)
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/epochs/advance", "operator-test-token", map[string]any{"session_id": "m1-session"}, nil)
	v07Status(t, status, 200)
	// Write memory entry at epoch 3 while epoch 3 is active.
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/memory", "operator-test-token", memory.Entry{
		ID: "ep3", Content: "discard me", Provenance: memory.TrustedUser, SessionID: "m1-session", Epoch: 3, BranchID: "main", EntryKind: memory.Fact,
	}, nil)
	v07Status(t, status, 201)

	// Trigger a failed rollback to epoch 1 (reusing existing branch "main").
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/epochs/rollback", "operator-test-token", map[string]any{
		"session_id": "m1-session",
		"to_epoch":   1,
		"new_branch": "main",
	}, nil)
	v07Status(t, status, 409)

	// Verify no stale pending memory rollback record was left behind.
	pending, err := s.store.ListKV(context.Background(), "server_memory_rollbacks")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("failed rollback left %d stale pending memory rollback record(s)", len(pending))
	}

	// Now perform a valid rollback to epoch 2 on a fresh branch.
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/epochs/rollback", "operator-test-token", map[string]any{
		"session_id": "m1-session",
		"to_epoch":   2,
		"new_branch": "fork-2",
	}, nil)
	v07Status(t, status, 200)

	// Query memory: ep2 must still survive, ep3 must be rolled back.
	status, _, body := v07Request(t, client, ts.URL, "GET", "/v1/memory/query", "operator-test-token", nil, nil)
	v07Status(t, status, 200)
	var entries []memory.Entry
	if err := json.Unmarshal(body, &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].ID != "ep2" {
		t.Fatalf("expected only ep2 to survive, got %+v", entries)
	}
}

// Regression test for MEDIUM-2: rejected webhook callbacks (unauthorized
// approver or self-approval) must NOT consume the approval nonce so the
// legitimate operator can still approve using the same nonce.
func TestRound2RejectedWebhookCallbackDoesNotBurnNonce(t *testing.T) {
	var writes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writes.Add(1)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	s := v07Server(t, Options{
		Config: &config.Config{
			Version: 1,
			Targets: map[string]config.TargetConfig{
				"approval": {BaseURL: upstream.URL, RequireApproval: true},
			},
		},
	})
	inbound := []byte(strings.Repeat("k", 32))
	webhook, err := notify.NewWebhook(s.store, []byte(strings.Repeat("o", 32)), inbound)
	if err != nil {
		t.Fatal(err)
	}
	s.notifyWebhook = webhook
	s.webhookURL = "https://127.0.0.1:1/unavailable"
	ts := httptest.NewServer(s)
	defer ts.Close()

	// Submit as operator "other" so we can also test self-approval rejection.
	status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/approval/write", "other-test-token", map[string]any{"amount": 5}, nil)
	v07Status(t, status, 202)
	var pending struct {
		RunID string `json:"run_id"`
	}
	if json.Unmarshal(body, &pending) != nil || pending.RunID == "" {
		t.Fatal("missing pending run")
	}

	// Prepare ONE single-use nonce for this approval.
	event, err := webhook.Prepare(context.Background(), pending.RunID, notify.ApprovalPending, "approval.pending", time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unauthorized approver ("worker") gets 403 and must NOT burn event.Nonce.
	unauth := notify.Callback{Kind: notify.ApprovalPending, EventID: pending.RunID, Nonce: event.Nonce, Decision: "approve", Approver: "worker"}
	unauthRaw, _ := json.Marshal(unauth)
	unauthSig, _ := notify.SignWebhook(inbound, unauthRaw, time.Now())
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", unauth, map[string]string{"X-Seigo-Signature": unauthSig})
	v07Status(t, status, 403)

	// 2. Self-approving submitter ("other") gets 403 and must NOT burn event.Nonce.
	selfCB := notify.Callback{Kind: notify.ApprovalPending, EventID: pending.RunID, Nonce: event.Nonce, Decision: "approve", Approver: "other"}
	selfRaw, _ := json.Marshal(selfCB)
	selfSig, _ := notify.SignWebhook(inbound, selfRaw, time.Now())
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", selfCB, map[string]string{"X-Seigo-Signature": selfSig})
	v07Status(t, status, 403)

	if writes.Load() != 0 {
		t.Fatal("rejected callback dispatched upstream")
	}

	// 3. Legitimate operator ("supervisor") succeeds using the EXACT SAME nonce.
	validCB := notify.Callback{Kind: notify.ApprovalPending, EventID: pending.RunID, Nonce: event.Nonce, Decision: "approve", Approver: "supervisor"}
	validRaw, _ := json.Marshal(validCB)
	validSig, _ := notify.SignWebhook(inbound, validRaw, time.Now())
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", validCB, map[string]string{"X-Seigo-Signature": validSig})
	v07Status(t, status, 200)

	run, err := s.store.GetRunByID(context.Background(), pending.RunID)
	if err != nil || run.State != store.StateReported || writes.Load() != 1 {
		t.Fatalf("expected approved run to dispatch once, got state=%q writes=%d err=%v", run.State, writes.Load(), err)
	}

	// 4. Replay of the now-consumed nonce is rejected with 401.
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", validCB, map[string]string{"X-Seigo-Signature": validSig})
	v07Status(t, status, 401)
}

// Regression test for MEDIUM-4: recoverSagaMemory must record applied saga
// rollbacks so repeated GET /v1/memory/query calls do not rewrite memory on
// every read.
func TestRound2RecoverSagaMemorySkipsAlreadyAppliedSagas(t *testing.T) {
	s := v07Server(t, Options{})
	ts := httptest.NewServer(s)
	defer ts.Close()
	client := ts.Client()

	status, _, _ := v07Request(t, client, ts.URL, "POST", "/v1/tx", "operator-test-token", map[string]any{"tx_id": "m4-tx"}, nil)
	v07Status(t, status, 201)
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "m4-session"}, nil)
	v07Status(t, status, 201)
	entry := memory.Entry{ID: "m4-entry", Content: "tx-scoped", Provenance: memory.TrustedUser, SessionID: "m4-session", Epoch: 1, BranchID: "main", TxID: "m4-tx", EntryKind: memory.Fact}
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/memory", "operator-test-token", entry, nil)
	v07Status(t, status, 201)
	status, _, _ = v07Request(t, client, ts.URL, "POST", "/v1/tx/m4-tx/compensate", "operator-test-token", map[string]any{}, nil)
	v07Status(t, status, 200)

	// First read runs recovery and records m4-tx as applied.
	status, _, body := v07Request(t, client, ts.URL, "GET", "/v1/memory/query", "operator-test-token", nil, nil)
	v07Status(t, status, 200)
	var entries []memory.Entry
	if json.Unmarshal(body, &entries) != nil || len(entries) != 0 {
		t.Fatalf("expected rolled-back memory to be empty, got %+v", entries)
	}

	applied, err := s.store.ListKV(context.Background(), "server_saga_memory_rollbacks")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := applied["m4-tx"]; !ok {
		t.Fatal("expected m4-tx to be recorded in server_saga_memory_rollbacks")
	}

	// Prove recoverSagaMemory skips s.memory.RollbackTx completely once recorded
	// in server_saga_memory_rollbacks (would panic if it touched s.memory).
	origMemory := s.memory
	s.memory = nil
	if err := s.recoverSagaMemory(context.Background()); err != nil {
		s.memory = origMemory
		t.Fatalf("second recoverSagaMemory failed: %v", err)
	}
	s.memory = origMemory

	// Second GET /v1/memory/query succeeds cleanly without rewriting memory.
	status, _, body = v07Request(t, client, ts.URL, "GET", "/v1/memory/query", "operator-test-token", nil, nil)
	v07Status(t, status, 200)
	if json.Unmarshal(body, &entries) != nil || len(entries) != 0 {
		t.Fatalf("expected rolled-back memory to remain empty, got %+v", entries)
	}
}

// Regression test for LOW-1: when both mTLS and DPoP are present, the mTLS
// certificate workload identity must match the DPoP device binding WorkloadID.
func TestRound2MTLSAndDPoPWorkloadIdentityMismatchRejected(t *testing.T) {
	s := v07Server(t, Options{
		RequireDPoP: true,
		Auth: AuthConfig{
			MTLS:          true,
			MTLSOperators: map[string]bool{"spiffe://prod/supervisor": true},
		},
	})
	ts, client := v07TLS(t, s)
	s.publicURL = ts.URL

	supervisor := client("", nil, "spiffe://prod/supervisor")
	worker := client("", nil, "spiffe://prod/worker")
	impostor := client("", nil, "spiffe://prod/impostor")

	key, err := lease.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	bind := map[string]any{
		"workload_id":    "spiffe://prod/worker",
		"boot_id":        "boot-m1",
		"jkt":            key.Thumbprint(),
		"expected_epoch": 0,
	}
	status, _, body := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", bind, nil)
	v07Status(t, status, 201)
	var issued struct {
		Token string `json:"access_token"`
	}
	if json.Unmarshal(body, &issued) != nil || issued.Token == "" {
		t.Fatal("missing issued token")
	}

	path := "/v1/ifc/sessions"
	proof, err := key.Proof("POST", ts.URL+path, issued.Token, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Impostor presents worker's valid DPoP token+proof over impostor's mTLS cert -> 403.
	status, _, _ = v07Request(t, impostor, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": proof})
	v07Status(t, status, 403)

	// Genuine worker presenting matching mTLS cert + same unconsumed DPoP proof -> 200.
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": proof})
	v07Status(t, status, 200)
}
