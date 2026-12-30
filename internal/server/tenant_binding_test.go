package server

// Tenant binding regression (adversarial review item 1, HIGH).
//
// Before the fix the tenant scope came from the untrusted X-Seigo-Tenant-Id
// header. A caller could re-plan an already-applied refund under a forged
// tenant and the business-intent guard (and idempotency scope) treated it as a
// different tenant's operation: the upstream applied the refund twice.
//
// Evidence class: implementation evidence through the real REST and HTTP-MCP
// admission routes and auth middleware, with an httptest upstream that counts
// applications independently of Seigo's own state.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/testintent"
)

func tenantBoundServer(t *testing.T, upstreamURL string, auth AuthConfig) *httptest.Server {
	t.Helper()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstreamURL},
		"tools":    {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstreamURL},
	}}, Auth: auth})
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return ts
}

func tenantRefund(t *testing.T, ts *httptest.Server, token, key, intent, tenant string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/payments/refunds", bytes.NewBufferString(`{"order":"o-77","amount":500}`))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Idempotency-Key", key)
	req.Header.Set(HeaderBusinessIntent, intent)
	if tenant != "" {
		req.Header.Set(HeaderTenantID, tenant)
	}
	resp, err := testintent.Do(ts.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestTenantBinding_ForgedTenantCannotReplanRefund(t *testing.T) {
	var applied atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"refunded":true}`)
	}))
	defer upstream.Close()
	ts := tenantBoundServer(t, upstream.URL, AuthConfig{
		AgentTokens:      map[string]string{"acme-token": "acme-agent", "evil-token": "evil-agent"},
		OperatorTokens:   map[string]string{"operator-test-token": "supervisor"},
		PrincipalTenants: map[string]string{"acme-agent": "acme", "evil-agent": "evil", "supervisor": "default"},
	})

	// The header may be absent (the bound tenant is used) or equal to it.
	if st, b := tenantRefund(t, ts, "acme-token", "plan-E1", "order-o-77/refund-1", ""); st != 200 {
		t.Fatalf("first refund: %d %v", st, b)
	}
	if st, _ := tenantRefund(t, ts, "acme-token", "plan-E1", "order-o-77/refund-1", "acme"); st != 200 {
		t.Fatalf("matching tenant header replay: %d", st)
	}
	// Same tenant re-plan under a fresh key: still refused by business intent.
	if st, b := tenantRefund(t, ts, "acme-token", "plan-E2", "order-o-77/refund-1", ""); st != http.StatusConflict || b["error"] != "business_intent_replanned" {
		t.Fatalf("same-tenant replan: %d %v", st, b)
	}
	// The attack from the review: the same principal forges another tenant.
	for _, forged := range []string{"evil", "default", "ACME", "acme "} {
		st, b := tenantRefund(t, ts, "acme-token", "plan-E3-"+forged, "order-o-77/refund-1", forged)
		if forged == "acme " {
			// Surrounding whitespace is trimmed; this is the bound tenant, and
			// the business-intent guard refuses the re-plan.
			if st != http.StatusConflict {
				t.Fatalf("trimmed bound tenant replan: %d %v", st, b)
			}
			continue
		}
		if st != http.StatusForbidden || b["type"] != problemTypeTenantMismatch || b["error"] != "tenant_mismatch" {
			t.Fatalf("forged tenant %q: expected 403 tenant-mismatch problem, got %d %v", forged, st, b)
		}
	}
	// Two conflicting tenant headers are ambiguous and refused.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/payments/refunds", bytes.NewBufferString(`{"order":"o-77","amount":500}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer acme-token")
	req.Header.Add(HeaderTenantID, "acme")
	req.Header.Add(HeaderTenantID, "evil")
	if resp, err := testintent.Do(ts.Client(), req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("duplicate tenant headers: %v %v", resp, err)
	}
	if got := applied.Load(); got != 1 {
		t.Fatalf("[I1/I3] refund must be applied exactly once, applied=%d", got)
	}
	// A principal genuinely bound to another tenant has its own scope: the
	// same idempotency key and intent are a different tenant's operation.
	if st, b := tenantRefund(t, ts, "evil-token", "plan-E1", "order-o-77/refund-1", "evil"); st != 200 {
		t.Fatalf("other tenant's own operation: %d %v", st, b)
	}
	if got := applied.Load(); got != 2 {
		t.Fatalf("other tenant's own operation must apply once, applied=%d", got)
	}
}

func TestTenantBinding_MCPRouteRefusesForgedTenant(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer upstream.Close()
	ts := tenantBoundServer(t, upstream.URL, AuthConfig{
		AgentTokens:      map[string]string{"acme-token": "acme-agent"},
		PrincipalTenants: map[string]string{"acme-agent": "acme"},
	})
	call := func(tenant string) int {
		req, _ := http.NewRequest("POST", ts.URL+"/mcp/tools", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{"amount":5}}}`))
		req.Header.Set("Authorization", "Bearer acme-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Idempotency-Key", "mcp-k1")
		if tenant != "" {
			req.Header.Set(HeaderTenantID, tenant)
		}
		resp, err := testintent.Do(ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		st, _ := feedback.Unframe(resp.Header, resp.StatusCode, nil)
		return st
	}
	if st := call(""); st != 200 {
		t.Fatalf("bound tenant MCP call: %d", st)
	}
	if st := call("evil"); st != http.StatusForbidden {
		t.Fatalf("forged tenant MCP call: expected 403, got %d", st)
	}
	if st := call("acme"); st != 200 {
		t.Fatalf("matching tenant MCP replay: %d", st)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("forged tenant re-scoped an MCP operation: upstream calls=%d", got)
	}
}

// With no authentication configured (local development) every request is in
// the "default" tenant; a caller cannot select another tenant.
func TestTenantBinding_UnauthenticatedModeIsSingleTenant(t *testing.T) {
	var applied atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"refunded":true}`)
	}))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL}}}})
	s.auth, s.insecure = AuthConfig{}, true // v07Server installs test tokens; run unauthenticated.
	ts := httptest.NewServer(s)
	defer ts.Close()
	if st, b := tenantRefund(t, ts, "", "k1", "order-1/refund", ""); st != 200 {
		t.Fatalf("dev-mode refund: %d %v", st, b)
	}
	if st, _ := tenantRefund(t, ts, "", "k1", "order-1/refund", "default"); st != 200 {
		t.Fatalf("dev-mode explicit default tenant: %d", st)
	}
	if st, b := tenantRefund(t, ts, "", "k2", "order-1/refund", "evil"); st != http.StatusForbidden || b["type"] != problemTypeTenantMismatch {
		t.Fatalf("dev-mode forged tenant: expected 403, got %d %v", st, b)
	}
	if got := applied.Load(); got != 1 {
		t.Fatalf("dev-mode refund applied %d times", got)
	}
}
