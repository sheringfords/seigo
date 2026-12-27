package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

func TestPhase2AuthRoleSeparationSelfApprovalRedactionAndHTTPBoundaries(t *testing.T) {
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

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok","nested":{"api_key":"secret-resp-999"}}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"pay": {
				BaseURL: upstream.URL,
				Policy: &config.PolicyConfig{Default: config.DefaultAllow,
					DenyIf:            config.StringList{"amount > 100000"},
					RequireApprovalIf: config.StringList{"amount >= 5000"},
					AutoApproveIf:     config.StringList{"amount < 5000"},
				},
			},
		},
	}

	srv := server.New(server.Options{
		Config:       cfg,
		Store:        st,
		Identity:     id,
		WorkDir:      dir,
		StateDir:     dir,
		BackendKind:  "sqlite",
		MaxBodyBytes: 512,
		Auth: server.AuthConfig{
			AgentTokens:    map[string]string{"tok-agent-1": "agent-alpha"},
			OperatorTokens: map[string]string{"tok-op-1": "op-alice"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doReq := func(method, path, token, body, key string) *http.Response {
		t.Helper()
		var rBody io.Reader
		if body != "" {
			rBody = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, rBody)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			req.Header.Set("X-Seigo-Key", key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// C4a: Unauthenticated request rejected with 401.
	resp := doReq(http.MethodPost, "/proxy/pay/charge", "", `{"amount":100}`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// C4b: Agent submits approval-required run (amount=8000 -> 202), then tries to approve -> 403!
	resp = doReq(http.MethodPost, "/proxy/pay/charge", "tok-agent-1", `{"amount":8000,"nested":{"password":"pw-secret"}}`, "")
	var pending struct {
		RunID string `json:"run_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pending)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || pending.RunID == "" {
		t.Fatalf("expected 202 awaiting approval, got %d", resp.StatusCode)
	}

	// Agent cannot approve or list all runs (403).
	resp = doReq(http.MethodPost, "/v1/runs/"+pending.RunID+"/approve", "tok-agent-1", `{"actor":"spoofed-op"}`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent approving run, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodGet, "/v1/runs", "tok-agent-1", "", "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for agent listing all runs, got %d", resp.StatusCode)
	}

	// Operator approves -> approved_by MUST be "op-alice" (NOT spoofed actor!).
	resp = doReq(http.MethodPost, "/v1/runs/"+pending.RunID+"/approve", "tok-op-1", `{"actor":"spoofed-admin"}`, "")
	var appOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&appOut)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || appOut["approved_by"] != "op-alice" {
		t.Fatalf("expected operator approval attributed to op-alice, got status=%d body=%+v", resp.StatusCode, appOut)
	}

	// C4c: Operator submits its own gated run and tries to self-approve -> 403 self_approval_forbidden!
	resp = doReq(http.MethodPost, "/proxy/pay/charge", "tok-op-1", `{"amount":9000}`, "")
	var selfRun struct {
		RunID string `json:"run_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&selfRun)
	_ = resp.Body.Close()
	resp = doReq(http.MethodPost, "/v1/runs/"+selfRun.RunID+"/approve", "tok-op-1", `{}`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 self_approval_forbidden, got %d", resp.StatusCode)
	}

	// H7: Malformed JSON -> 400; Indeterminate operand on deny_if (missing amount or string amount) -> 403!
	resp = doReq(http.MethodPost, "/proxy/pay/charge", "tok-agent-1", `{bad json`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("H7: expected 400 on malformed JSON, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPost, "/proxy/pay/charge", "tok-agent-1", `{"amount":"999999USD"}`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("H7: expected 403 fail-closed on non-numeric amount, got %d", resp.StatusCode)
	}

	// H5 + Stage 2 T01: Same X-Seigo-Key with different body -> 422 Unprocessable Entity (RFC 9457)!
	resp = doReq(http.MethodPost, "/proxy/pay/charge?b=2&a=1", "tok-agent-1", `{"amount":100}`, "explicit-k1")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on first explicit-k1, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPost, "/proxy/pay/charge?a=1&b=2", "tok-agent-1", `{"amount":200}`, "explicit-k1")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("H5: expected 422 idempotency_conflict on body mismatch, got %d", resp.StatusCode)
	}

	// M4: Oversized body -> 413 Request Entity Too Large; redirect NOT followed!
	resp = doReq(http.MethodPost, "/proxy/pay/charge", "tok-agent-1", `{"amount":10,"pad":"`+strings.Repeat("x", 700)+`"}`, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("M4: expected 413 on oversized body, got %d", resp.StatusCode)
	}
	resp = doReq(http.MethodPost, "/proxy/pay/redirect", "tok-agent-1", `{"amount":10}`, "")
	_ = resp.Body.Close()
	// A redirect after a write often means that it worked, so it is not final.
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-Seigo-State") != "UNCERTAIN" {
		t.Fatalf("M4: expected an uncertain outcome without following the redirect, got %d", resp.StatusCode)
	}

	// M6: Recursive redaction hides nested password and api_key in GET /v1/runs/{id}!
	resp = doReq(http.MethodGet, "/v1/runs/"+pending.RunID, "tok-agent-1", "", "")
	rawRun, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on agent reading own run, got %d", resp.StatusCode)
	}
	if strings.Contains(string(rawRun), "pw-secret") || strings.Contains(string(rawRun), "secret-resp-999") {
		t.Fatalf("M6: nested secret leaked in GET /v1/runs/{id}: %s", string(rawRun))
	}
}
