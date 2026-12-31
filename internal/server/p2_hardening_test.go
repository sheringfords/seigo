package server

import (
	"bytes"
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
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

func newP2Server(t *testing.T, cfg *config.Config, maxBody int64, now func() time.Time) (*Server, store.Backend) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Options{
		Config:       cfg,
		Store:        st,
		Identity:     id,
		Auth:         AuthConfig{AgentTokens: map[string]string{"agent-tok": "agent"}, OperatorTokens: map[string]string{"op-tok": "op"}},
		MaxBodyBytes: maxBody,
		Now:          now,
		StateDir:     dir,
	})
	return srv, st
}

// TestTruncated2xxResponseSettlesReported verifies that a 2xx response whose body
// exceeds maxBodyBytes or fails mid-stream settles as REPORTED_SUCCESS with
// truncated=true instead of UNCERTAIN, while a non-2xx truncated response stays
// UNCERTAIN.
func TestTruncated2xxResponseSettlesReported(t *testing.T) {
	var mode atomic.Int32 // 0=oversize 200, 1=mid-stream cut 200, 2=oversize 500
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 2048))
		case 1:
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("partial-body"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Hijack and close abruptly to simulate mid-stream timeout/reset.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write(bytes.Repeat([]byte("e"), 2048))
		}
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"api": {BaseURL: upstream.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		},
	}
	srv, st := newP2Server(t, cfg, 256, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	send := func(key string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/api/charge", strings.NewReader(`{"amount":10}`))
		req.Header.Set("Authorization", "Bearer agent-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(protocol.HeaderKey, key)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("send %s: %v", key, err)
		}
		return resp
	}

	// Case 1: 200 OK body > maxBodyBytes -> REPORTED_SUCCESS + truncated=true.
	mode.Store(0)
	resp := send("k-oversize")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("oversize 200: want 200, got %d (%s)", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Seigo-Truncated") != "true" {
		t.Fatalf("oversize 200: missing X-Seigo-Truncated header")
	}
	if len(body) != 256 {
		t.Fatalf("oversize 200: want 256 truncated bytes, got %d", len(body))
	}
	runID := resp.Header.Get("X-Seigo-Run-Id")
	run, err := st.GetRunByID(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != store.StateReported || !run.TargetOutputTruncated {
		t.Fatalf("oversize 200: want REPORTED_SUCCESS + truncated=true, got state=%s truncated=%v", run.State, run.TargetOutputTruncated)
	}
	// Replay must also carry X-Seigo-Truncated and preserved Content-Type.
	replay := send("k-oversize")
	_, _ = io.ReadAll(replay.Body)
	replay.Body.Close()
	if replay.Header.Get("X-Seigo-Truncated") != "true" || replay.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("replay headers: truncated=%q ct=%q", replay.Header.Get("X-Seigo-Truncated"), replay.Header.Get("Content-Type"))
	}

	// Case 2: 200 OK mid-stream disconnect -> REPORTED_SUCCESS + truncated=true.
	mode.Store(1)
	resp2 := send("k-cut")
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-Seigo-Truncated") != "true" {
		t.Fatalf("mid-stream cut 200: status=%d truncated=%q body=%q", resp2.StatusCode, resp2.Header.Get("X-Seigo-Truncated"), body2)
	}
	run2, err := st.GetRunByID(context.Background(), resp2.Header.Get("X-Seigo-Run-Id"))
	if err != nil {
		t.Fatal(err)
	}
	if run2.State != store.StateReported || !run2.TargetOutputTruncated {
		t.Fatalf("mid-stream cut 200: want REPORTED_SUCCESS + truncated=true, got state=%s truncated=%v", run2.State, run2.TargetOutputTruncated)
	}

	// Case 3: non-2xx > maxBodyBytes -> stays UNCERTAIN.
	mode.Store(2)
	resp3 := send("k-err-oversize")
	_, _ = io.ReadAll(resp3.Body)
	resp3.Body.Close()
	run3, err := st.GetRunByID(context.Background(), resp3.Header.Get("X-Seigo-Run-Id"))
	if err != nil {
		t.Fatal(err)
	}
	if run3.State != store.StateUncertain {
		t.Fatalf("oversize 500: want UNCERTAIN, got %s", run3.State)
	}
}

// TestReplayPreservesUpstreamContentType verifies that stored and replayed
// responses keep the upstream Content-Type header instead of forcing application/json.
func TestReplayPreservesUpstreamContentType(t *testing.T) {
	cases := []struct {
		key string
		ct  string
		out []byte
	}{
		{"ct-plain", "text/plain; charset=utf-8", []byte("ok-plain")},
		{"ct-xml", "application/xml", []byte("<ok/>")},
		{"ct-pdf", "application/pdf", []byte{0x25, 0x50, 0x44, 0x46, 0x00, 0xff}},
	}
	var current atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c := cases[current.Load()]
		w.Header().Set("Content-Type", c.ct)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(c.out)
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"api": {BaseURL: upstream.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		},
	}
	srv, _ := newP2Server(t, cfg, DefaultMaxBodyBytes, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	for i, c := range cases {
		current.Store(int32(i))
		for attempt := 0; attempt < 2; attempt++ {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/api/doc", strings.NewReader(`{"n":1}`))
			req.Header.Set("Authorization", "Bearer agent-tok")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(protocol.HeaderKey, c.key)
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("%s attempt %d: want 201, got %d", c.key, attempt, resp.StatusCode)
			}
			if gotCT := resp.Header.Get("Content-Type"); gotCT != c.ct {
				t.Fatalf("%s attempt %d: want Content-Type %q, got %q", c.key, attempt, c.ct, gotCT)
			}
			if !bytes.Equal(got, c.out) {
				t.Fatalf("%s attempt %d: body mismatch", c.key, attempt)
			}
		}
	}
}

// TestApprovalHoldExpiresByDefaultWhenTotalDeadlineUnset verifies that approval
// holds get a finite default deadline (24h) when total_deadline is omitted.
func TestApprovalHoldExpiresByDefaultWhenTotalDeadlineUnset(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"gated": {BaseURL: upstream.URL, RequireApproval: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		},
	}
	srv, st := newP2Server(t, cfg, DefaultMaxBodyBytes, clock)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/gated/pay", strings.NewReader(`{"amount":50}`))
	req.Header.Set("Authorization", "Bearer agent-tok")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(protocol.HeaderKey, "k-hold-default")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("want 202, got %d", resp.StatusCode)
	}
	runID := resp.Header.Get("X-Seigo-Run-Id")
	run, err := st.GetRunByID(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	if run.TotalDeadlineAt == "" {
		t.Fatal("expected finite default TotalDeadlineAt on held run, got empty")
	}

	// Before 24h: not overdue.
	now = now.Add(config.DefaultApprovalDeadline - time.Minute)
	overdue, err := st.ListOverdueApprovals(context.Background(), now, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(overdue) != 0 {
		t.Fatalf("expected 0 overdue before deadline, got %d", len(overdue))
	}

	// After 24h: overdue and expired by kernel.Expire.
	now = now.Add(2 * time.Minute)
	overdue, err = st.ListOverdueApprovals(context.Background(), now, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(overdue) != 1 || overdue[0].ID != runID {
		t.Fatalf("expected run %s overdue, got %+v", runID, overdue)
	}
	if err := srv.kernel().Expire(context.Background(), &overdue[0]); err != nil {
		t.Fatal(err)
	}
	after, err := st.GetRunByID(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != store.StateFailed {
		t.Fatalf("want FAILED after default approval deadline, got %s", after.State)
	}
	_ = effectkernel.Held
}

// TestProxyReadRouteAllowlist verifies that GET/HEAD/OPTIONS honor per-target
// read_only_routes and do not unconditionally bypass policy or approval.
func TestProxyReadRouteAllowlist(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"scoped": {
				BaseURL:        upstream.URL,
				Policy:         &config.PolicyConfig{Default: config.DefaultAllow},
				ReadOnlyRoutes: []string{"GET /v1/public"},
				AllowRoutes:    []string{"POST /v1/write"},
			},
			"gated": {
				BaseURL:         upstream.URL,
				RequireApproval: true,
				Policy:          &config.PolicyConfig{Default: config.DefaultAllow},
			},
		},
	}
	srv, _ := newP2Server(t, cfg, DefaultMaxBodyBytes, nil)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doGet := func(path string) int {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer agent-tok")
		req.Header.Set(protocol.HeaderKey, "key-"+path)
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// Listed in read_only_routes -> passes through.
	if st := doGet("/proxy/scoped/v1/public/status"); st != http.StatusOK {
		t.Fatalf("allowed read route: want 200, got %d", st)
	}
	if hits.Load() != 1 {
		t.Fatalf("want 1 upstream hit, got %d", hits.Load())
	}

	// Not in read_only_routes and not in allow_routes -> 403 route_not_allowed, 0 upstream hits.
	if st := doGet("/proxy/scoped/v1/admin/export"); st != http.StatusForbidden {
		t.Fatalf("unlisted read route: want 403, got %d", st)
	}
	if hits.Load() != 1 {
		t.Fatalf("unlisted read route reached upstream (hits=%d)", hits.Load())
	}

	// Target with require_approval=true and no read_only_routes -> GET is held (202), not bypassed!
	if st := doGet("/proxy/gated/v1/secret"); st != http.StatusAccepted {
		t.Fatalf("gated target GET: want 202 approval hold, got %d", st)
	}
	if hits.Load() != 1 {
		t.Fatalf("gated target GET bypassed approval (hits=%d)", hits.Load())
	}
}

// TestEventStreamSubscriberCap verifies that /v1/events caps concurrent subscribers
// with 429 and accepts new subscribers once an existing one disconnects.
func TestEventStreamSubscriberCap(t *testing.T) {
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{}}
	srv, _ := newP2Server(t, cfg, DefaultMaxBodyBytes, nil)
	srv.tail.maxCount = 2
	ts := httptest.NewServer(srv)
	defer ts.Close()

	openStream := func(ctx context.Context) *http.Response {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/events", nil)
		req.Header.Set("Authorization", "Bearer op-tok")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	r1 := openStream(ctx1)
	defer r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("stream 1: want 200, got %d", r1.StatusCode)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	r2 := openStream(ctx2)
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("stream 2: want 200, got %d", r2.StatusCode)
	}

	// 3rd subscriber exceeds cap -> 429 too_many_event_streams.
	r3 := openStream(context.Background())
	var body map[string]any
	_ = json.NewDecoder(r3.Body).Decode(&body)
	r3.Body.Close()
	if r3.StatusCode != http.StatusTooManyRequests || body["error"] != "too_many_event_streams" {
		t.Fatalf("stream 3: want 429 too_many_event_streams, got %d %+v", r3.StatusCode, body)
	}

	// Disconnect stream 1 and wait briefly for leave().
	cancel1()
	_ = r1.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.tail.mu.Lock()
		n := 0
		if srv.tail.cur != nil {
			n = srv.tail.cur.readers
		}
		srv.tail.mu.Unlock()
		if n < 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx4, cancel4 := context.WithCancel(context.Background())
	defer cancel4()
	r4 := openStream(ctx4)
	defer r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("stream 4 after disconnect: want 200, got %d", r4.StatusCode)
	}
}
