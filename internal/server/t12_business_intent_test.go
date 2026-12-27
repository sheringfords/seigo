package server

// T12 (public route): a refund applied before a memory rollback cannot be
// re-planned under a fresh idempotency key. Invariants checked: I1, I8.
//
// Evidence class: implementation evidence through the real /proxy/<target>/
// REST admission path, with a synthetic upstream that counts applications
// independently of Seigo's own state.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestT12_BusinessIntentBlocksReplannedRefundOnRESTRoute(t *testing.T) {
	var applied atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"refunded":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{
		"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
	}}
	ts := httptest.NewServer(New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, Version: "t12"}))
	defer ts.Close()

	send := func(key, intent string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/payments/refunds", bytes.NewBufferString(`{"order":"o-77","amount":500}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		if intent != "" {
			req.Header.Set(HeaderBusinessIntent, intent)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp, body
	}

	if resp, _ := send("plan-E1-key", "order-o-77/refund-1"); resp.StatusCode != http.StatusOK {
		t.Fatalf("first refund: expected 200, got %d", resp.StatusCode)
	}
	// Memory rolls back to a checkpoint before the refund; the agent re-plans
	// the same refund and invents a fresh key.
	resp, body := send("plan-E2-fresh-key", "order-o-77/refund-1")
	if resp.StatusCode != http.StatusConflict || body["error"] != "business_intent_replanned" ||
		resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("[I1] re-planned refund must be refused with a 409 problem, got %d %v (%s)", resp.StatusCode, body, resp.Header.Get("Content-Type"))
	}
	// The original key still replays (no second application).
	if resp, _ := send("plan-E1-key", "order-o-77/refund-1"); resp.StatusCode != http.StatusOK {
		t.Fatalf("original key retry: expected 200, got %d", resp.StatusCode)
	}
	if got := applied.Load(); got != 1 {
		t.Fatalf("[I1] target must apply the refund exactly once, applied=%d", got)
	}
	// A genuinely new business intent is a new operation.
	if resp, _ := send("refund-2-key", "order-o-77/refund-2"); resp.StatusCode != http.StatusOK {
		t.Fatalf("new intent: expected 200, got %d", resp.StatusCode)
	}
	if got := applied.Load(); got != 2 {
		t.Fatalf("new intent must apply once more, applied=%d", got)
	}
	// Negative control: without the intent header, a fresh key IS a new
	// operation; this is the duplicate the business intent identity prevents.
	if resp, _ := send("no-intent-fresh-key", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("negative control: expected 200, got %d", resp.StatusCode)
	}
	if got := applied.Load(); got != 3 {
		t.Fatalf("negative control: a fresh key without an intent applies again, applied=%d", got)
	}
}
