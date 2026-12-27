package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

func TestControlPlaneProxyPolicyApproveStripeReconcile(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// Fake Stripe-like upstream that supports POST /v1/refunds (with simulated mid-write 500)
	// and GET /v1/refunds for StripeDriver reconciliation.
	var mu sync.Mutex
	refundWrites := 0
	committedKeys := map[string]string{}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/refunds":
			idemKey := r.Header.Get("Idempotency-Key")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			refundWrites++
			committedKeys[idemKey] = "re_test_01"
			mu.Unlock()
			if drop, _ := body["drop_ack"].(bool); drop {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "re_test_01", "status": "succeeded"})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/refunds":
			mu.Lock()
			data := make([]map[string]any, 0, len(committedKeys))
			for k, objID := range committedKeys {
				data = append(data, map[string]any{
					"id":              objID,
					"status":          "succeeded",
					"idempotency_key": k,
					"metadata":        map[string]string{"seigo_key": k},
				})
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"has_more": false, "data": data})
		}
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		CircuitBreaker: &config.PolicyConfig{
			MaxOpenUncertain: 2,
			GlobalCircuit:    true,
		},
		Targets: map[string]config.TargetConfig{
			"stripe": {
				BaseURL: upstream.URL,
				Policy: &config.PolicyConfig{Default: config.DefaultAllow,
					DenyIf:            config.StringList{"amount > 100000"},
					RequireApprovalIf: config.StringList{"amount >= 5000"},
					AutoApproveIf:     config.StringList{"amount < 5000"},
				},
				Reconcile: &config.ReconcileConfig{
					Driver:   "stripe",
					BaseURL:  upstream.URL,
					Resource: "refunds",
				},
			},
		},
	}

	srv := server.New(server.Options{InsecureLocalDev: true,
		Config:      cfg,
		Store:       st,
		Identity:    id,
		WorkDir:     dir,
		StateDir:    dir,
		BackendKind: "sqlite",
		Version:     "0.5.0-test",
		Drivers: map[string]reconcile.Driver{
			"stripe": &reconcile.StripeDriver{BaseURL: upstream.URL, Resource: "refunds"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Headless Control Plane health check returns 200 OK (no embedded HTML UI).
	hResp, err := http.Get(ts.URL + "/v1/health")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/health: status=%v err=%v", hResp, err)
	}
	_ = hResp.Body.Close()

	// 2. Policy denial (amount > 100000 -> 403).
	resp, err := http.Post(ts.URL+"/proxy/stripe/v1/refunds", "application/json", strings.NewReader(`{"amount":250000}`))
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 policy_denied, got status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// 3. Approval required (amount >= 5000 -> 202), then approve via Control Plane API -> dispatches once!
	resp, err = http.Post(ts.URL+"/proxy/stripe/v1/refunds", "application/json", strings.NewReader(`{"amount":7500}`))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 approval_required, got status=%d err=%v", resp.StatusCode, err)
	}
	var pending struct {
		RunID string `json:"run_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pending)
	_ = resp.Body.Close()
	if pending.RunID == "" {
		t.Fatal("missing run_id in 202 approval response")
	}

	appResp, err := http.Post(ts.URL+"/v1/runs/"+pending.RunID+"/approve", "application/json", bytes.NewReader([]byte(`{"actor":"sre"}`)))
	if err != nil || appResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/runs/%s/approve failed: status=%d err=%v", pending.RunID, appResp.StatusCode, err)
	}
	_ = appResp.Body.Close()

	// 4. Mid-write drop (500 after commit) -> UNCERTAIN -> retry auto-reconciles via StripeDriver!
	dropBody := `{"amount":1000,"drop_ack":true}`
	resp, err = http.Post(ts.URL+"/proxy/stripe/v1/refunds", "application/json", strings.NewReader(dropBody))
	if err != nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 UNCERTAIN on drop_ack, got status=%d err=%v", resp.StatusCode, err)
	}
	_ = resp.Body.Close()

	// Retry with reordered JSON keys -> StripeDriver confirms committed -> RECONCILED without 2nd write!
	resp, err = http.Post(ts.URL+"/proxy/stripe/v1/refunds", "application/json", strings.NewReader(`{"drop_ack":true,"amount":1000}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 auto_reconciled on retry, got status=%d err=%v", resp.StatusCode, err)
	}
	var recPayload map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&recPayload)
	_ = resp.Body.Close()
	if recPayload["auto_reconciled"] != true || recPayload["state"] != "RECONCILED" {
		t.Fatalf("expected auto_reconciled RECONCILED, got %+v", recPayload)
	}

	mu.Lock()
	gotWrites := refundWrites
	mu.Unlock()
	if gotWrites != 2 {
		// 1 for approved 7500 + 1 for drop_ack 1000 (NO duplicate on retry!)
		t.Fatalf("expected exactly 2 upstream refund writes, got %d", gotWrites)
	}

	// 5. Proof endpoint verifies Ed25519 chain.
	pResp, err := http.Get(ts.URL + "/v1/runs/" + pending.RunID + "/proof?verify=true")
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("GET proof?verify=true failed: %v", err)
	}
	_ = pResp.Body.Close()
}
