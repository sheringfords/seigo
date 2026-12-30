package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/tracectx"
)

// safeBuffer is a log that is read while requests write to it.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

const metricsToken = "metrics-test-token"

func scrape(t *testing.T, ts *httptest.Server, token string) (int, http.Header, map[string]float64) {
	t.Helper()
	status, h, body := v07Request(t, ts.Client(), ts.URL, "GET", "/metrics", token, nil, nil)
	samples := map[string]float64{}
	for line := range strings.Lines(string(body)) {
		if name, value, ok := strings.Cut(strings.TrimSpace(line), " "); ok && !strings.HasPrefix(line, "#") {
			samples[name], _ = strconv.ParseFloat(value, 64)
		}
	}
	return status, h, samples
}

// TestMetricsNeedAToken: the numbers are about every tenant.
func TestMetricsNeedAToken(t *testing.T) {
	tenants := AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor", "global-test-token": "root"},
		PrincipalTenants: map[string]string{"worker": "a", "supervisor": "a", "root": "a"}, GlobalOperators: map[string]bool{"root": true}, MetricsToken: metricsToken}
	single := tenants
	single.PrincipalTenants, single.GlobalOperators = nil, nil
	none := single
	none.MetricsToken = ""
	for name, c := range map[string]struct {
		opts Options
		want map[string]int
	}{
		"one tenant":      {Options{Auth: single}, map[string]int{"": 401, "wrong": 401, "agent-test-token": 403, "operator-test-token": 200, metricsToken: 200}},
		"tenants":         {Options{Auth: tenants}, map[string]int{"": 401, "agent-test-token": 403, "operator-test-token": 403, "global-test-token": 200, metricsToken: 200}},
		"no such token":   {Options{Auth: none}, map[string]int{"": 401, metricsToken: 401, "operator-test-token": 200}},
		"no authenticity": {Options{InsecureLocalDev: true, Auth: AuthConfig{MetricsToken: metricsToken}}, map[string]int{"": 401, "wrong": 401, metricsToken: 200}},
	} {
		t.Run(name, func(t *testing.T) {
			s := v07Server(t, Options{Auth: single})
			c.opts.Store, c.opts.Identity, c.opts.StateDir, c.opts.WorkDir = s.store, s.identity, s.stateDir, s.workDir
			ts := httptest.NewServer(New(c.opts))
			defer ts.Close()
			for token, want := range c.want {
				status, h, samples := scrape(t, ts, token)
				if status != want {
					t.Errorf("with %q: %d, want %d", token, status, want)
				}
				if isMetrics := h.Get("Content-Type") == metrics.ContentType && len(samples) > 0; isMetrics != (want == 200) {
					t.Errorf("with %q: %d samples as %s", token, len(samples), h.Get("Content-Type"))
				}
				if want != 200 && h.Get("Content-Type") != "application/problem+json" {
					t.Errorf("with %q: the refusal is %s", token, h.Get("Content-Type"))
				}
			}
			if name == "no authenticity" {
				return
			}
			// It opens nothing else.
			for _, path := range []string{"/v1/runs", "/v1/quarantine", "/v1/health?deep=1", "/v1/events"} {
				if status, _, _ := v07Request(t, ts.Client(), ts.URL, "GET", path, metricsToken, nil, nil); status != 401 {
					t.Errorf("GET %s with the metrics token: %d", path, status)
				}
			}
		})
	}
}

func TestMetricsAndLogOfTheGate(t *testing.T) {
	var answer atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(answer.Load())) }))
	defer up.Close()
	var log safeBuffer
	logger, err := logging.New(&log, "json", "agent-test-token")
	if err != nil {
		t.Fatal(err)
	}
	f := newFaulty(t)
	s := v07Server(t, Options{Store: f, Logger: logger, Auth: AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"},
		OperatorTokens: map[string]string{"operator-test-token": "supervisor"}, MetricsToken: metricsToken},
		Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
			"pay":  {BaseURL: up.URL, AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
			"ask":  {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}},
			"none": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultDeny}}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	send := func(target, key string, upstream int64, want int) {
		t.Helper()
		answer.Store(upstream)
		status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/"+target+"/v1/x", "agent-test-token", map[string]any{"n": 1}, map[string]string{"Idempotency-Key": key})
		if status != want {
			t.Fatalf("%s %s: %d %s, want %d", target, key, status, body, want)
		}
	}
	send("pay", "ok", 200, 200)
	send("pay", "ok", 200, 200) // the same run
	send("pay", "bad", 400, 400)
	send("pay", "lost", 500, 502)
	send("ask", "held", 200, 202)
	send("none", "denied", 200, 403)
	_, _, got := scrape(t, ts, metricsToken)
	for name, want := range map[string]float64{
		`seigo_gate_latency_seconds_count{result="sent"}`:     3,
		`seigo_gate_latency_seconds_count{result="repeated"}`: 1,
		`seigo_gate_latency_seconds_count{result="held"}`:     1,
		`seigo_gate_latency_seconds_count{result="refused"}`:  1,
		`seigo_gate_latency_seconds_count{result="failed"}`:   0,
		`seigo_runs_total{state="reported"}`:                  1,
		`seigo_runs_total{state="failed"}`:                    2,
		`seigo_runs_total{state="uncertain"}`:                 1,
		`seigo_open_uncertain_runs`:                           1,
		`seigo_audit_gaps_total`:                              0,
		`seigo_resource_queue_depth`:                          0,
		`seigo_store_up`:                                      1,
	} {
		if v, ok := got[name]; !ok || v != want {
			t.Errorf("%s is %v (there: %v), want %v", name, v, ok, want)
		}
	}

	said := map[string]int{}
	for line := range strings.Lines(log.String()) {
		var rec struct {
			Msg, Result string
			RunID       string `json:"run_id"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("not JSON: %s", line)
		}
		if rec.Msg == "gate" && rec.RunID == "" {
			t.Errorf("no run: %s", line)
		}
		said[rec.Msg+" "+rec.Result]++
	}
	if said["gate held"] != 1 || said["gate refused"] != 1 || said["the outcome of a run is unknown "] != 1 || strings.Contains(log.String(), "agent-test-token") {
		t.Errorf("%v in %s", said, log.String())
	}

	t.Run("without the store", func(t *testing.T) {
		f.breaks("count uncertain")
		defer f.breaks("")
		status, _, got := scrape(t, ts, metricsToken)
		if _, ok := got["seigo_open_uncertain_runs"]; ok || status != 200 || got["seigo_store_up"] != 0 || got[`seigo_runs_total{state="failed"}`] != 2 {
			t.Errorf("%d %v", status, got)
		}
	})
}

// TestTraceContext: the trace ID of a caller is in the signed events, and its headers
// reach the targets that ask for them. A header that cannot be read stops nothing.
func TestTraceContext(t *testing.T) {
	const (
		traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		parent  = "00-" + traceID + "-00f067aa0ba902b7-01"
		other   = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-00f067aa0ba902b7-01"
		state   = "rojo=00f067aa0ba902b7"
	)
	var mu sync.Mutex
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[],"tools":[{"name":"pay","inputSchema":{"type":"object"}}]}}`))
	}))
	defer up.Close()
	policy := &config.PolicyConfig{Default: config.DefaultAllow}
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"own":   {BaseURL: up.URL, Policy: policy, TraceContext: true},
		"other": {BaseURL: up.URL, Policy: policy},
		"ask":   {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultRequireApproval}, TraceContext: true}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	call := func(method, path, key string, body any, h map[string]string) (int, http.Header, http.Header, []byte) {
		t.Helper()
		headers := map[string]string{"Idempotency-Key": key}
		for k, v := range h {
			headers[k] = v
		}
		mu.Lock()
		seen = nil
		mu.Unlock()
		status, answered, raw := v07Request(t, ts.Client(), ts.URL, method, path, "agent-test-token", body, headers)
		mu.Lock()
		defer mu.Unlock()
		return status, answered, seen, raw
	}
	traceIn := func(t *testing.T, run string) (admitted, dispatched any) {
		t.Helper()
		events, err := s.store.ListEvents(t.Context(), run)
		if err != nil || run == "" {
			t.Fatalf("run %q: %v", run, err)
		}
		for _, ev := range events {
			switch ev.EventType {
			case proof.EventAdmitted:
				admitted = ev.Details["trace_id"]
			case proof.EventDispatched:
				dispatched = ev.Details["trace_id"]
			}
		}
		return admitted, dispatched
	}
	trace := map[string]string{tracectx.HeaderParent: parent, tracectx.HeaderState: state}
	rpc := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "pay", "arguments": map[string]any{"n": 1}}}

	for name, c := range map[string]struct {
		method, path string
		body         any
		headers      map[string]string
		wantParent   string
		wantState    string
		wantID       any
	}{
		"write":                    {"POST", "/proxy/own/a", map[string]any{"n": 1}, trace, parent, state, traceID},
		"tool call":                {"POST", "/mcp/own", rpc, trace, parent, state, traceID},
		"to a target without it":   {"POST", "/proxy/other/a", map[string]any{"n": 1}, trace, "", "", traceID},
		"bad traceparent":          {"POST", "/proxy/own/b", map[string]any{"n": 1}, map[string]string{tracectx.HeaderParent: "00-bad", tracectx.HeaderState: state}, "", "", nil},
		"bad tracestate":           {"POST", "/proxy/own/c", map[string]any{"n": 1}, map[string]string{tracectx.HeaderParent: parent, tracectx.HeaderState: "a=1,a=2"}, parent, "", traceID},
		"none":                     {"POST", "/proxy/own/d", map[string]any{"n": 1}, nil, "", "", nil},
		"read":                     {"GET", "/proxy/own/a", nil, trace, parent, state, "read"},
		"read, target without it":  {"GET", "/proxy/other/a", nil, trace, "", "", "read"},
		"read, bad traceparent":    {"GET", "/proxy/own/a", nil, map[string]string{tracectx.HeaderParent: "x"}, "", "", "read"},
		"other message of the MCP": {"POST", "/mcp/own", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, trace, parent, state, "read"},
	} {
		t.Run(name, func(t *testing.T) {
			status, h, got, body := call(c.method, c.path, "key "+name, c.body, c.headers)
			if status != 200 || got == nil {
				t.Fatalf("%d %s", status, body)
			}
			if got.Get(tracectx.HeaderParent) != c.wantParent || got.Get(tracectx.HeaderState) != c.wantState {
				t.Errorf("the target got %q and %q", got.Get(tracectx.HeaderParent), got.Get(tracectx.HeaderState))
			}
			if c.wantID == "read" {
				return
			}
			if admitted, dispatched := traceIn(t, h.Get("X-Seigo-Run-Id")); admitted != c.wantID || dispatched != c.wantID {
				t.Errorf("the events have %v and %v, want %v", admitted, dispatched, c.wantID)
			}
		})
	}

	t.Run("a repeated call may have another trace", func(t *testing.T) {
		_, h, _, _ := call("POST", "/proxy/own/again", "again", map[string]any{"n": 1}, trace)
		status, h2, got, body := call("POST", "/proxy/own/again", "again", map[string]any{"n": 1}, map[string]string{tracectx.HeaderParent: other})
		if status != 200 || got != nil || h.Get("X-Seigo-Run-Id") != h2.Get("X-Seigo-Run-Id") {
			t.Errorf("%d %s, sent again: %v", status, body, got != nil)
		}
		if admitted, _ := traceIn(t, h.Get("X-Seigo-Run-Id")); admitted != traceID {
			t.Errorf("the run has the trace %v", admitted)
		}
	})

	t.Run("it outlives the wait for an approval", func(t *testing.T) {
		status, h, _, body := call("POST", "/proxy/ask/a", "held", map[string]any{"n": 1}, trace)
		run := h.Get("X-Seigo-Run-Id")
		if status != 202 {
			t.Fatalf("%d %s", status, body)
		}
		if status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+run+"/approve", "operator-test-token", map[string]any{}, map[string]string{tracectx.HeaderParent: other}); status != 200 {
			t.Fatalf("%d %s", status, body)
		}
		mu.Lock()
		defer mu.Unlock()
		if seen.Get(tracectx.HeaderParent) != parent || seen.Get(tracectx.HeaderState) != state {
			t.Errorf("the target got %v", seen)
		}
		if admitted, dispatched := traceIn(t, run); admitted != traceID || dispatched != traceID {
			t.Errorf("the events have %v and %v", admitted, dispatched)
		}
	})
}
