package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestRFC003ZeroSecretBrokerEndToEndAndScrubbing(t *testing.T) {
	t.Setenv("SEIGO_E2E_TARGET_SECRET", "sk_live_ZERO_SECRET_98765")

	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		// Upstream echoes the received credential back to test response scrubbing!
		_, _ = w.Write([]byte(`{"ok":true,"echo":"` + gotAuth + `"}`))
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

	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{},
		Targets: map[string]config.TargetConfig{
			"billing": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				SecretRefs: []config.SecretRef{{
					Name:     "billing_key",
					Provider: "env",
					Ref:      "SEIGO_E2E_TARGET_SECRET",
					Header:   "Authorization",
					Format:   "Bearer {{secret}}",
				}},
			},
		},
	}

	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, Version: "0.6.0"})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Agent calls proxy with spoofed Authorization header; Seigo injects real secret and scrubs echo.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/billing/v1/charges", bytes.NewBufferString(`{"amount":10}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer agent_spoofed")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotAuth != "Bearer sk_live_ZERO_SECRET_98765" {
		t.Fatalf("upstream did not receive brokered secret: %q", gotAuth)
	}
	var bodyBuf bytes.Buffer
	_, _ = bodyBuf.ReadFrom(resp.Body)
	if strings.Contains(bodyBuf.String(), "sk_live_ZERO_SECRET_98765") {
		t.Fatalf("secret leaked in agent HTTP response: %s", bodyBuf.String())
	}
	if !strings.Contains(bodyBuf.String(), "[REDACTED:secret_ref:billing_key]") {
		t.Fatalf("expected redaction marker in scrubbed response: %s", bodyBuf.String())
	}

	// 2. Verify persisted run TargetOutput also has no raw secret.
	runID := resp.Header.Get("X-Seigo-Run-Id")
	runRec, err := st.GetRunByID(req.Context(), runID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(runRec.TargetOutput, "sk_live_ZERO_SECRET_98765") {
		t.Fatalf("secret leaked in persisted TargetOutput: %s", runRec.TargetOutput)
	}

	// 3. /v1/health?deep=1 exposes secret_refs names + resolved:true, never values.
	hResp, err := http.Get(ts.URL + "/v1/health?deep=1")
	if err != nil {
		t.Fatal(err)
	}
	defer hResp.Body.Close()
	var hBody bytes.Buffer
	_, _ = hBody.ReadFrom(hResp.Body)
	if strings.Contains(hBody.String(), "sk_live_ZERO_SECRET_98765") {
		t.Fatalf("secret leaked in /v1/health: %s", hBody.String())
	}
	if !strings.Contains(hBody.String(), `"billing_key"`) || !strings.Contains(hBody.String(), `"resolved":true`) {
		t.Fatalf("expected secret_refs status in /v1/health: %s", hBody.String())
	}
}

func TestRFC003WorkloadBindingAndLoopbackEnforcement(t *testing.T) {
	// Non-loopback X-Seigo-Workload-Id must be ignored even when auth is disabled (B1-H7).
	r := httptest.NewRequest(http.MethodPost, "/proxy/pay/charges", nil)
	r.RemoteAddr = "203.0.113.42:51234"
	r.Header.Set("X-Seigo-Workload-Id", "spiffe://example.internal/agent/fork-7")
	if got := deriveWorkloadID(r, authPrincipal{}, false); got != "" {
		t.Fatalf("expected empty workload for non-loopback unauthenticated request, got %q", got)
	}

	// Loopback dev request allows X-Seigo-Workload-Id when auth is disabled.
	rLoop := httptest.NewRequest(http.MethodPost, "/proxy/pay/charges", nil)
	rLoop.RemoteAddr = "127.0.0.1:51234"
	rLoop.Header.Set("X-Seigo-Workload-Id", "spiffe://example.internal/agent/fork-7")
	if got := deriveWorkloadID(rLoop, authPrincipal{}, false); got != "spiffe://example.internal/agent/fork-7" {
		t.Fatalf("expected loopback dev workload, got %q", got)
	}

	// When auth is enabled, bearer principal overrides X-Seigo-Workload-Id.
	if got := deriveWorkloadID(rLoop, authPrincipal{Principal: "agent-a", Enforced: true}, true); got != "principal:agent-a" {
		t.Fatalf("expected principal:agent-a when auth enabled, got %q", got)
	}

	// End-to-end lease bound to principal:agent-a rejects agent-b.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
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
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{},
		Targets: map[string]config.TargetConfig{
			"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				Guards:  &config.GuardPolicy{RequireLease: true},
			},
		},
	}
	srv := New(Options{
		Config:   cfg,
		Store:    st,
		Identity: id,
		Auth: AuthConfig{
			AgentTokens: map[string]string{"tok-a": "agent-a", "tok-b": "agent-b"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	l, err := srv.leases.Issue(t.Context(), lease.Lease{
		AllowedActions: []string{"http:pay:post:/charges"},
		MaxCalls:       5,
		ExpiresAt:      time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339Nano),
		BoundWorkload:  "principal:agent-a",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawLease, _ := json.Marshal(l)

	// agent-b using agent-a's lease -> 403.
	reqB, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/pay/charges", bytes.NewBufferString(`{"amount":1}`))
	reqB.Header.Set("Authorization", "Bearer tok-b")
	reqB.Header.Set("X-Seigo-Lease", string(rawLease))
	respB, err := http.DefaultClient.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	respB.Body.Close()
	if respB.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for stolen lease used by agent-b, got %d", respB.StatusCode)
	}

	// agent-a using its own bound lease -> 200.
	reqA, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/pay/charges", bytes.NewBufferString(`{"amount":2}`))
	reqA.Header.Set("Authorization", "Bearer tok-a")
	reqA.Header.Set("X-Seigo-Lease", string(rawLease))
	respA, err := http.DefaultClient.Do(reqA)
	if err != nil {
		t.Fatal(err)
	}
	var bodyA bytes.Buffer
	_, _ = bodyA.ReadFrom(respA.Body)
	respA.Body.Close()
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for bound principal:agent-a, got %d: %s", respA.StatusCode, bodyA.String())
	}
}
