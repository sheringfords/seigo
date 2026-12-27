package server

// MCP method allowlist on /mcp/<target> (Phase A item 1).
//
// Evidence class: implementation, through the real HTTP handler with an
// upstream that records every method it receives.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func newAllowlistServer(t *testing.T, extra []string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		if m.Method == "" {
			seen = append(seen, "response:"+string(m.ID))
		} else {
			seen = append(seen, m.Method)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch m.Method {
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
			return
		case "ping": // the server uses this response stream to ask for the client's roots
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"roots/list\"}\n\n" +
				"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)
	dir := t.TempDir()
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{
		"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, MCPPassthroughMethods: extra},
	}}
	ts := httptest.NewServer(New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id}))
	t.Cleanup(ts.Close)
	return ts, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func postMCP(t *testing.T, ts *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(ts.URL+"/mcp/svc", "application/json", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func rpcCode(m map[string]any) int {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return int(c)
}

func TestHTTPMCP_MethodAllowlistFailsClosed(t *testing.T) {
	ts, seen := newAllowlistServer(t, nil)
	allowed := []string{"initialize", "notifications/initialized", "ping", "tools/list", "resources/list",
		"resources/templates/list", "prompts/list", "logging/setLevel"}
	for _, m := range allowed {
		if code, body := postMCP(t, ts, `{"jsonrpc":"2.0","id":1,"method":"`+m+`"}`); code != http.StatusOK {
			t.Fatalf("allowlisted %s: %d %v", m, code, body)
		}
	}
	for _, m := range []string{"resources/read", "prompts/get", "completion/complete", "Tools/call", "TOOLS/LIST", "vendor/exec", "Ping", "notifications/cancelled", ""} {
		code, body := postMCP(t, ts, `{"jsonrpc":"2.0","id":9,"method":"`+m+`","params":{}}`)
		if code != http.StatusForbidden || rpcCode(body) != -32601 {
			t.Fatalf("method %q: want 403/-32601, got %d %v", m, code, body)
		}
	}
	if code, body := postMCP(t, ts, `{"jsonrpc":"2.0","id":9,"Method":"ping"}`); code != http.StatusBadRequest || rpcCode(body) != -32700 {
		t.Fatalf("case-variant member: want 400/-32700, got %d %v", code, body)
	}
	// A client's response to an outstanding server request is forwarded.
	if code, _ := postMCP(t, ts, `{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}`); code != http.StatusOK {
		t.Fatalf("client response refused: %d", code)
	}
	// The answer consumed the request; a second answer, and answers to
	// requests the server never sent, are refused and not forwarded.
	for _, id := range []string{`"srv-1"`, `"srv-2"`, `1`} {
		if code, body := postMCP(t, ts, `{"jsonrpc":"2.0","id":`+id+`,"result":{"roots":[]}}`); code != http.StatusForbidden || rpcCode(body) != -32600 {
			t.Fatalf("unsolicited response %s: want 403/-32600, got %d %v", id, code, body)
		}
	}
	want := append(append([]string(nil), allowed...), `response:"srv-1"`)
	if got := seen(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("upstream saw %v\nwant %v", got, want)
	}
}

func TestHTTPMCP_MethodAllowlistExplicitOptIn(t *testing.T) {
	ts, seen := newAllowlistServer(t, []string{"resources/read"})
	if code, body := postMCP(t, ts, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x"}}`); code != http.StatusOK {
		t.Fatalf("opted-in resources/read: %d %v", code, body)
	}
	if code, _ := postMCP(t, ts, `{"jsonrpc":"2.0","id":2,"method":"Resources/read","params":{"uri":"x"}}`); code != http.StatusForbidden {
		t.Fatalf("case variant of an opted-in method: want 403, got %d", code)
	}
	if code, _ := postMCP(t, ts, `{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{}}`); code != http.StatusForbidden {
		t.Fatalf("prompts/get not opted in: want 403, got %d", code)
	}
	if got := seen(); strings.Join(got, ",") != "resources/read" {
		t.Fatalf("upstream saw %v", got)
	}
	bad := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://x", MCPPassthroughMethods: []string{"Tools/Call"}}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("config accepted tools/call in mcp_passthrough_methods")
	}
}
