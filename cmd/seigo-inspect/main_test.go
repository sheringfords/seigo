package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInspectorReadOnlyAndTokenIsolation(t *testing.T) {
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","runs":3}`))
	}))
	defer upstream.Close()

	ins, err := newInspector(upstream.URL, "super-secret-op-token")
	if err != nil {
		t.Fatal(err)
	}
	h := ins.handler()

	// 1. Index HTML never leaks bearer token.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: want 200, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "super-secret-op-token") {
		t.Fatal("bearer token leaked in HTML")
	}

	// 2. Non-GET methods rejected with 405.
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/api/v1/runs", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/runs: want 405, got %d", recPost.Code)
	}

	// 3. Non-allowlisted upstream endpoint rejected with 403.
	recForb := httptest.NewRecorder()
	h.ServeHTTP(recForb, httptest.NewRequest(http.MethodGet, "/api/v1/quarantine", nil))
	if recForb.Code != http.StatusForbidden {
		t.Fatalf("GET non-allowlisted path: want 403, got %d", recForb.Code)
	}

	// 4. Allowlisted read endpoint forwards bearer token server-side.
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/health: want 200, got %d", recHealth.Code)
	}
	if gotAuth != "Bearer super-secret-op-token" {
		t.Fatalf("expected server-side bearer header, got %q", gotAuth)
	}
}
