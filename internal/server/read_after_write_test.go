package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// The read cache kept what a session had read before its own write, so the
// session did not see its write for up to 30 seconds.
func TestSessionReadsItsOwnWrite(t *testing.T) {
	var value, reads atomic.Int64
	var during func() // runs while a write is on its way
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/write" {
			if during != nil {
				during()
			}
			value.Add(1)
		} else {
			reads.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"n":`+strconv.FormatInt(value.Load(), 10)+`}`)
	}))
	defer upstream.Close()
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"svc":  {Policy: allow, BaseURL: upstream.URL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /search"}},
		"held": {Policy: allow, BaseURL: upstream.URL, RequireApproval: true},
	}}, Auth: AuthConfig{OperatorTokens: map[string]string{"operator-test-token": "supervisor", "approver-token": "approver"}, GlobalOperators: map[string]bool{"supervisor": true, "approver": true}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	call := func(path string, headers map[string]string, want int) (int64, string) {
		t.Helper()
		st, h, out := v07Request(t, ts.Client(), ts.URL, "POST", path, "operator-test-token", map[string]any{"q": 1}, headers)
		v07Status(t, st, want)
		var body struct {
			N     int64  `json:"n"`
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(out, &body); err != nil {
			t.Fatal(err)
		}
		if body.RunID != "" {
			return 0, body.RunID
		}
		return body.N, h.Get("X-Seigo-Speculation-Cache")
	}
	epoch := func(session string, n int) map[string]string {
		return map[string]string{"X-Seigo-Session-Id": session, "X-Seigo-Epoch": strconv.Itoa(n), "X-Seigo-Branch-Id": "main"}
	}
	for _, session := range []string{"mine", "other"} {
		st, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": session}, nil)
		v07Status(t, st, 201)
	}
	read := func(session string, n int) (int64, string) {
		t.Helper()
		return call("/proxy/svc/search", epoch(session, n), 200)
	}
	fresh := func(session string, n int) {
		t.Helper()
		if got, cache := read(session, n); got != value.Load() || cache == "hit" {
			t.Fatalf("session %s read %d (cache %q), the target has %d", session, got, cache, value.Load())
		}
	}

	read("mine", 1)
	read("other", 1)
	if _, cache := read("mine", 1); cache != "hit" {
		t.Fatal("the read is not cached, so this test shows nothing")
	}
	// Also a read that is answered while the write is on its way must not be kept.
	during = func() { read("mine", 1) }
	call("/proxy/svc/write", epoch("mine", 1), 200)
	during = nil
	fresh("mine", 1)
	fresh("mine", 1)
	if _, cache := read("other", 1); cache != "hit" {
		t.Fatal("a write of one session dropped the reads of another")
	}

	// An approved write drops the reads of its session.
	_, runID := call("/proxy/held/write", epoch("other", 1), 202)
	if _, cache := read("other", 1); cache != "hit" {
		t.Fatal("a write that was not sent dropped the reads")
	}
	if st, _, out := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+runID+"/approve", "approver-token", map[string]any{}, nil); st != 200 {
		t.Fatalf("approve: %d %s", st, out)
	}
	fresh("other", 1)

	// The session enters the next epoch, and reads there, while its write is on
	// its way.
	during = func() {
		st, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/advance", "operator-test-token", map[string]any{"session_id": "mine"}, nil)
		v07Status(t, st, 200)
		read("mine", 2)
		if _, cache := read("mine", 2); cache != "hit" {
			t.Error("reads of the next epoch are not cached")
		}
	}
	call("/proxy/svc/write?again=1", epoch("mine", 1), 200)
	during = nil
	fresh("mine", 2)
}
