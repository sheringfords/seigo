package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// A write from TLS early data is refused before anything is stored, on every route,
// and reads go on.
func TestEarlyDataChangesNothing(t *testing.T) {
	onEachDatabase(t, func(t *testing.T, be store.Backend, rows func() map[string][]string) {
		w := newWorker(t, config.TargetConfig{}, be)
		early := func(method, path, body, value string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer tok-alice")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Early-Data", value)
			rec := httptest.NewRecorder()
			testintent.Add(r)
			w.srv.ServeHTTP(rec, r)
			return rec
		}
		before := rows()
		for _, c := range []struct{ method, path, body, value string }{
			{"POST", "/proxy/slow/x", `{"a":1}`, "1"},
			{"PUT", "/proxy/slow/x", `{"a":1}`, "1"},
			{"PATCH", "/proxy/slow/x", `{"a":1}`, "1"},
			{"DELETE", "/proxy/slow/x", "", "1"},
			{"POST", "/proxy/slow/x", `{"a":1}`, "0"}, // not a valid value, so it counts as 1
			{"POST", "/mcp/slow", callTool("ok"), "1"},
			{"POST", "/v1/runs/x/approve", `{}`, "1"},
			{"POST", "/v1/runs/x/heartbeat", `{"dispatch_owner":"a","dispatch_generation":1}`, "1"},
		} {
			// The status itself is 425, on the MCP route too: a proxy in front of Seigo
			// must see it.
			rec := early(c.method, c.path, c.body, c.value)
			var out map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if rec.Code != http.StatusTooEarly || !strings.Contains(rec.Body.String(), feedback.CodeTooEarly) {
				t.Errorf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body)
			}
		}
		if after := rows(); !reflect.DeepEqual(before, after) {
			t.Error("a refused write changed the store")
		}
		if w.arrived() != 0 {
			t.Fatalf("%d calls reached the target", w.arrived())
		}

		if code, out := w.do("tok-alice", "POST", "/proxy/slow/x", `{"a":1}`); code != http.StatusOK || w.arrived() != 1 {
			t.Errorf("the same write after the handshake: %d %v, %d calls", code, out, w.arrived())
		}
		if rec := early("GET", "/proxy/slow/x", "", "1"); rec.Code != http.StatusOK || w.header.Get("Early-Data") != "1" {
			t.Errorf("a read: %d, the target sees Early-Data %q", rec.Code, w.header.Get("Early-Data"))
		}
	})
}

// The proof of the first request is still good for the second one.
func TestEarlyDataDoesNotUseUpAProof(t *testing.T) {
	s := v07Server(t, Options{RequireDPoP: true, Auth: AuthConfig{MTLS: true, MTLSOperators: map[string]bool{"spiffe://prod/supervisor": true}}})
	ts, client := v07TLS(t, s)
	s.publicURL = ts.URL
	key, err := lease.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	status, _, body := v07Request(t, client("", nil, "spiffe://prod/supervisor"), ts.URL, "POST", "/v1/devices/bind", "",
		map[string]any{"workload_id": "spiffe://prod/worker", "boot_id": "boot", "jkt": key.Thumbprint(), "expected_epoch": 0}, nil)
	v07Status(t, status, http.StatusCreated)
	var issued struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &issued); err != nil {
		t.Fatal(err)
	}
	const path = "/v1/ifc/sessions"
	proof, err := key.Proof("POST", ts.URL+path, issued.Token, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	worker := client("", nil, "spiffe://prod/worker")
	for _, c := range []struct {
		headers map[string]string
		want    int
	}{
		{map[string]string{"DPoP": proof, "Early-Data": "1"}, http.StatusTooEarly},
		{map[string]string{"DPoP": proof}, http.StatusOK},
		{map[string]string{"DPoP": proof}, http.StatusUnauthorized},
	} {
		status, _, _ := v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, c.headers)
		v07Status(t, status, c.want)
	}
}
