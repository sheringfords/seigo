package server

// T13 on the real HTTP routes (threat-model row T13).
//
// Invariants: I9 (scheduler and speculation hints never change admission),
// I2 (an approval-required effect stays pending whatever hints say), I6
// (cached observations never cross tenants), I8 (revocation and observation
// version changes are never served stale).
//
// Evidence class: real server code paths (proxy admission, the passthrough
// read cache, principal revocation) against an httptest upstream. The
// passthrough cache only stores results of reads that actually ran with full
// admission; it is not draft execution. The Speculator (draft execution) is
// a library and is not wired into any route of this server, so it is disabled for every
// deployment by construction.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/speculate"
)

func TestT13_HintsNeverChangeAdmissionAndCacheIsScoped(t *testing.T) {
	var reads, writes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/write" {
			writes.Add(1)
		} else {
			reads.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"n":`+strconv.Itoa(int(reads.Load()))+`}`)
	}))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"read":     {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /search"}},
		"approval": {BaseURL: upstream.URL, RequireApproval: true},
	}}, Auth: AuthConfig{
		AgentTokens:      map[string]string{"agent-test-token": "worker", "globex-token": "globex-worker"},
		OperatorTokens:   map[string]string{"operator-test-token": "supervisor", "other-test-token": "other"},
		PrincipalTenants: map[string]string{"worker": "acme", "globex-worker": "globex", "supervisor": "default", "other": "default"},
		GlobalOperators:  map[string]bool{"supervisor": true},
	}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	c := ts.Client()

	// 1. Hints on an approval-required effect: every hint asserts it is safe
	// and urgent. Admission must still be 202 pending and the upstream must
	// see nothing.
	hints := map[string]string{
		speculate.HeaderHintVersion:      "1",
		speculate.HeaderSeigoWaitClass:   "fast_fenced",
		speculate.HeaderWaitClass:        "fast_fenced",
		speculate.HeaderResumeEstimateMs: "1",
		speculate.HeaderSpeculation:      "draft-ok",
		"X-Seigo-Speculation-Cache":      "hit",
		"Seigo-Approved":                 "true",
	}
	for i := 0; i < 3; i++ {
		status, _, _ := v07Request(t, c, ts.URL, "POST", "/proxy/approval/write", "other-test-token", map[string]any{"amount": 5}, hints)
		v07Status(t, status, 202)
	}
	if writes.Load() != 0 {
		t.Fatalf("hints changed admission: upstream saw %d writes", writes.Load())
	}

	// 2. Scoped read cache.
	// Sessions are per tenant: the global operator starts one of each.
	for _, session := range []string{"tenant/acme/t13", "tenant/globex/t13"} {
		status, _, _ := v07Request(t, c, ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": session}, nil)
		v07Status(t, status, 201)
	}
	hdr := func(extra map[string]string) map[string]string {
		h := map[string]string{"X-Seigo-Session-Id": "t13", "X-Seigo-Epoch": "1", "X-Seigo-Branch-Id": "main", "X-Seigo-Tenant-Id": "acme", speculate.HeaderObservationVersion: "etag-1"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	read := func(token string, h map[string]string) http.Header {
		t.Helper()
		status, hh, _ := v07Request(t, c, ts.URL, "POST", "/proxy/read/search", token, map[string]any{"q": "same"}, h)
		v07Status(t, status, 200)
		return hh
	}
	read("agent-test-token", hdr(nil))
	if h := read("agent-test-token", hdr(nil)); h.Get("X-Seigo-Speculation-Cache") != "hit" || reads.Load() != 1 {
		t.Fatalf("positive control: expected a hit, reads=%d", reads.Load())
	}
	// Hints do not alter the cache decision either.
	if h := read("agent-test-token", hdr(hints)); h.Get("X-Seigo-Speculation-Cache") != "hit" || reads.Load() != 1 {
		t.Fatal("hints altered the cached read decision")
	}
	// A forged tenant header cannot re-scope the cache: it is refused outright.
	if status, _, _ := v07Request(t, c, ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"q": "same"}, hdr(map[string]string{"X-Seigo-Tenant-Id": "globex"})); status != http.StatusForbidden || reads.Load() != 1 {
		t.Fatalf("forged tenant header: status=%d reads=%d", status, reads.Load())
	}
	if h := read("globex-token", hdr(map[string]string{"X-Seigo-Tenant-Id": "globex"})); h.Get("X-Seigo-Speculation-Cache") == "hit" || reads.Load() != 2 {
		t.Fatal("cached observation crossed tenants")
	}
	if h := read("agent-test-token", hdr(map[string]string{speculate.HeaderObservationVersion: "etag-2"})); h.Get("X-Seigo-Speculation-Cache") == "hit" || reads.Load() != 3 {
		t.Fatal("stale observation version served")
	}
	before := s.speculation.Len()
	if before == 0 {
		t.Fatal("expected cached entries")
	}

	// 3. Revocation purges every cached observation of the principal.
	status, _, _ := v07Request(t, c, ts.URL, "POST", "/v1/principals/revoke", "operator-test-token", map[string]any{"principal": "worker", "reason": "t13"}, nil)
	v07Status(t, status, 200)
	// Only the other tenant's principal (globex-worker) keeps its one entry.
	if s.speculation.Len() != 1 {
		t.Fatalf("revocation left %d cached entries, want only globex-worker's 1", s.speculation.Len())
	}
	status, h, _ := v07Request(t, c, ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"q": "same"}, hdr(nil))
	if status == 200 && h.Get("X-Seigo-Speculation-Cache") == "hit" {
		t.Fatal("revoked principal served from cache")
	}
}
