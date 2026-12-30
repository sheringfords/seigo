package server

// v0.7.1 security regression for the HTTP-MCP route. Uses only the v0.7.0
// API so that it compiles, and fails, on the unfixed release.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/testintent"
)

func TestV071_HTTPMCPAmbiguousEnvelopeRejected(t *testing.T) {
	var mu sync.Mutex
	var executed []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		// A typical non-Go JSON-RPC server: exact key names, last duplicate wins.
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["method"] == "tools/call" {
			if p, ok := m["params"].(map[string]any); ok {
				if name, ok := p["name"].(string); ok {
					mu.Lock()
					executed = append(executed, name)
					mu.Unlock()
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"bank": {BaseURL: upstream.URL, RequireApproval: true, ToolEffects: map[string]string{"read_balance": "read_only"}},
	}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	post := func(body string) (int, string) {
		req, _ := http.NewRequest("POST", ts.URL+"/mcp/bank", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer agent-test-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := testintent.Do(ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	for name, body := range map[string]string{
		"case variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","NAME":"read_balance","arguments":{}}}`,
		"method variant": `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"refund","arguments":{}}}`,
		"duplicate key":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_balance","arguments":{},"name":"refund"}}`,
	} {
		status, b := post(body)
		mu.Lock()
		ran := append([]string(nil), executed...)
		executed = nil
		mu.Unlock()
		for _, tool := range ran {
			if tool == "refund" {
				t.Errorf("%s: upstream executed refund without approval (%d %s)", name, status, b)
			}
		}
		if status != http.StatusBadRequest {
			t.Errorf("%s: ambiguous envelope not rejected: %d %s", name, status, b)
		}
	}
	// Positive control: an unambiguous read-only call passes through.
	if status, b := post(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_balance","arguments":{}}}`); status != http.StatusOK {
		t.Fatalf("unambiguous read-only call: %d %s", status, b)
	}
}
