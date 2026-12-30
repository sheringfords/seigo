package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/testintent"
)

// named returns the headers that tell a target of Seigo or of a proxy on the way.
func named(h http.Header) (out []string) {
	for name := range h {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-seigo-") || strings.HasPrefix(l, "x-forwarded-") || l == "forwarded" || l == "via" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Whatever an agent or a proxy in front sends, a target sees no header that names
// Seigo or the way to it, unless seigo.yaml asks for one.
func TestTargetsDoNotSeeSeigo(t *testing.T) {
	var mu sync.Mutex
	got := map[string]http.Header{}
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.Method+" "+r.URL.Path] = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), "jsonrpc") {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"tools":[]}}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Config.Targets = map[string]config.TargetConfig{
			"plain":  {Policy: allow, BaseURL: up.URL + "/plain"},
			"fenced": {Policy: allow, BaseURL: up.URL + "/fenced", FenceTokenHeader: true},
			"beats":  {Policy: allow, BaseURL: up.URL + "/beats", Timeouts: config.Timeouts{HeartbeatTimeout: "30s"}},
			"own":    {Policy: allow, BaseURL: up.URL + "/own", Headers: map[string]string{"Via": "1.1 ours", "X-Seigo-Site": "a"}},
		}
	})
	sent := map[string]string{
		"X-Seigo-Resource-Key": "acct:1", "X-Seigo-Agent-Id": "someone", "X-Seigo-Fence-Token": "ft1.YQ.9.9", "X-Seigo-Run-Id": "forged",
		"X-Seigo-Dispatch-Owner": "forged", "X-Forwarded-For": "10.0.0.7", "X-Forwarded-Host": "seigo.internal", "Forwarded": "for=10.0.0.7", "Via": "1.1 inner",
	}
	const mcpWrite, mcpRead = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{}}}`, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, c := range []struct {
		method, path, body, at string
		want                   []string
	}{
		{"POST", "/proxy/plain/w", `{"n":1}`, "/plain/w", nil},
		{"GET", "/proxy/plain/r", "", "/plain/r", nil},
		{"POST", "/mcp/plain", mcpWrite, "/plain", nil},
		{"POST", "/mcp/plain", mcpRead, "/plain", nil},
		{"POST", "/proxy/fenced/w", `{"n":1}`, "/fenced/w", []string{protocol.HeaderFenceToken}},
		{"GET", "/proxy/fenced/r", "", "/fenced/r", nil},
		{"POST", "/proxy/beats/w", `{"n":1}`, "/beats/w", []string{protocol.HeaderDispatchGeneration, protocol.HeaderDispatchOwner, protocol.HeaderRunID}},
		{"POST", "/proxy/own/w", `{"n":1}`, "/own/w", []string{"Via", "X-Seigo-Site"}},
	} {
		mu.Lock()
		clear(got)
		mu.Unlock()
		st, out := e.req(t, c.method, c.path, "agent-test-token", c.body, sent)
		mu.Lock()
		h := got[c.method+" "+c.at]
		mu.Unlock()
		if h == nil {
			t.Errorf("%s %s did not reach the target: %d %v", c.method, c.path, st, out)
			continue
		}
		if have := named(h); !slices.Equal(have, c.want) {
			t.Errorf("%s %s (%.40s): the target saw %v, want %v", c.method, c.path, c.body, have, c.want)
		}
		for name, forged := range sent {
			if h.Get(name) == forged {
				t.Errorf("%s %s: the caller's %s went through", c.method, c.path, name)
			}
		}
		if c.method == "POST" && c.body != mcpRead && h.Get("Idempotency-Key") == "" {
			t.Errorf("%s: a write without an Idempotency-Key", c.path)
		}
	}
}

// Every header by itself, also those that nothing sets today.
func TestCleanEgress(t *testing.T) {
	claim := []string{protocol.HeaderDispatchGeneration, protocol.HeaderDispatchOwner, protocol.HeaderRunID}
	for name, c := range map[string]struct {
		target config.TargetConfig
		want   []string
	}{
		"plain":  {config.TargetConfig{}, nil},
		"fenced": {config.TargetConfig{FenceTokenHeader: true}, []string{protocol.HeaderFenceToken}},
		"beats":  {config.TargetConfig{Timeouts: config.Timeouts{HeartbeatTimeout: "30s"}}, claim},
	} {
		h := http.Header{"Idempotency-Key": {"k"}, "Mcp-Session-Id": {"s"}, "Content-Type": {"text/plain"}, "x-seigo-lower": {"1"}}
		for _, set := range append([]string{protocol.HeaderFenceToken, protocol.HeaderTaintLabels, protocol.HeaderLease, protocol.HeaderAgentID,
			"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Via"}, claim...) {
			h.Set(set, "1")
		}
		cleanEgress(h, c.target)
		if got := named(h); !slices.Equal(got, c.want) || len(h) != 3+len(c.want) {
			t.Errorf("%s: left are %v, want %v", name, h, c.want)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		status int
		text   string
		want   time.Duration
	}{
		{429, "7", 7 * time.Second},
		{503, " 7 ", 7 * time.Second},
		{429, now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{429, now.Add(-time.Hour).Format(http.TimeFormat), 0},
		{429, now.Add(48 * time.Hour).Format(http.TimeFormat), maxRetryAfter},
		{429, "0", 0},
		{429, "", 0},
		{429, "-5", 0},
		{429, "1.5", 0},
		{429, "soon", 0},
		{429, "999999999", maxRetryAfter},
		{429, "99999999999999999999999", maxRetryAfter},
		{500, "7", 0},
		{200, "7", 0},
	} {
		if got := retryAfter(c.status, http.Header{"Retry-After": {c.text}}, now); got != c.want {
			t.Errorf("%d %q: %s, want %s", c.status, c.text, got, c.want)
		}
	}
	h := http.Header{}
	if setRetryAfter(h, 1200*time.Millisecond); h.Get("Retry-After") != "2" {
		t.Errorf("1.2s is announced as %s", h.Get("Retry-After"))
	}
}

// A target that answers 429 gets nothing more until its pause is over: no repeated
// call and no probe. The agent is told how long to wait, and the same call then
// goes out once more.
func TestTargetThatAsksForAPause(t *testing.T) {
	var sent, probed, limited atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		if limited.Add(-1) >= 0 {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
		o.Config.Targets = map[string]config.TargetConfig{
			"idem":   {Policy: allow, BaseURL: up.URL, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h"},
			"probed": {Policy: allow, BaseURL: up.URL, Timeout: "1s", AllowTimedAbsentRetry: true},
			"plain":  {Policy: allow, BaseURL: up.URL},
		}
		o.Drivers = map[string]reconcile.Driver{"probed": probeFunc(func() { probed.Add(1) })}
	})
	do := func(path, body string) (int, string, map[string]any) {
		t.Helper()
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer agent-test-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		testintent.Add(r)
		e.s.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, w.Header().Get("Retry-After"), out
	}
	for _, target := range []string{"idem", "probed"} {
		t.Run(target, func(t *testing.T) {
			sent.Store(0)
			limited.Store(1)
			path := "/proxy/" + target + "/pay"
			st, after, out := do(path, `{"n":1}`)
			if st != 429 || after != "30" || out["error"] != "upstream_rate_limited" || out["directive"] != "retry_same" ||
				out["retry_after_ms"] != 30000.0 || out["state"] != "UNCERTAIN" || out["upstream_status"] != 429.0 {
				t.Fatalf("the first answer: %d %q %v", st, after, out)
			}
			// A storm of repetitions does not reach the target.
			clock.Add(int64(10 * time.Second))
			for range 20 {
				if st, after, _ := do(path, `{"n":1}`); st != 429 || after != "20" {
					t.Fatalf("within the pause: %d, Retry-After %q", st, after)
				}
			}
			if sent.Load() != 1 || probed.Load() != 0 {
				t.Fatalf("within the pause: %d calls, %d probes", sent.Load(), probed.Load())
			}
			clock.Add(int64(20 * time.Second))
			if st, _, out := do(path, `{"n":1}`); st != 200 || sent.Load() != 2 {
				t.Fatalf("after the pause: %d %v, %d calls", st, out, sent.Load())
			}
			if st, _, _ := do(path, `{"n":1}`); st != 200 || sent.Load() != 2 {
				t.Fatalf("the answer was not kept: %d, %d calls", st, sent.Load())
			}
		})
	}
	// Nothing leads further without a person, so nobody is invited to repeat.
	t.Run("no way on", func(t *testing.T) {
		sent.Store(0)
		limited.Store(3)
		st, after, out := do("/proxy/plain/pay", `{"n":2}`)
		if detail, _ := out["detail"].(string); st != 502 || after != "" || !strings.Contains(detail, "no request for 30s") {
			t.Fatalf("a target without a probe: %d %q %v", st, after, out)
		}
		if st, after, _ := do("/proxy/plain/pay", `{"n":2}`); st != 409 || after != "" || sent.Load() != 1 {
			t.Fatalf("repeated: %d %q, %d calls", st, after, sent.Load())
		}
		do("/proxy/idem/pay", `{"n":2}`)
		clock.Add(int64(31 * time.Second))
		if st, after, _ := do("/proxy/idem/pay", `{"n":2}`); st != 502 || after != "" || sent.Load() != 3 {
			t.Fatalf("the one retry was limited too: %d %q, %d calls", st, after, sent.Load())
		}
		clock.Add(int64(31 * time.Second))
		if st, _, _ := do("/proxy/idem/pay", `{"n":2}`); st != 409 || sent.Load() != 3 {
			t.Fatalf("a second retry: %d, %d calls", st, sent.Load())
		}
	})
	t.Run("mcp", func(t *testing.T) {
		limited.Store(1)
		st, after, out := do("/mcp/idem", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{}}}`)
		raw, _ := json.Marshal(out)
		if st != 429 || after != "30" || !strings.Contains(string(raw), "upstream_rate_limited") {
			t.Fatalf("%d %q %s", st, after, raw)
		}
	})
	t.Run("read", func(t *testing.T) {
		limited.Store(1)
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/proxy/plain/list", nil)
		r.Header.Set("Authorization", "Bearer agent-test-token")
		w := httptest.NewRecorder()
		testintent.Add(r)
		if e.s.ServeHTTP(w, r); w.Code != 429 || w.Header().Get("Retry-After") != "30" {
			t.Fatalf("%d %v", w.Code, w.Header())
		}
	})
}
