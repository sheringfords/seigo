package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

func TestPhase1RegressionsHTTP4xxMCPErrorReplayIDAndRateLimitOffByOne(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	var mcpUpstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/validate":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":"invalid_card"}`))
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/mcp":
			mcpUpstreamCalls.Add(1)
			var req struct {
				ID     json.RawMessage `json:"id"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			if req.Params.Name == "fail_tool" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": "bad input"}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"isError": false, "content": []map[string]any{{"type": "text", "text": "done"}}},
			})
		}
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"api": {AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
			},
			"limited": {
				BaseURL: upstream.URL,
				Policy: &config.PolicyConfig{Default: config.DefaultAllow,
					MaxRunsPerWindow: 1,
					Window:           "1m",
				},
			},
			"mcp_gated": {
				BaseURL:         upstream.URL + "/mcp",
				RequireApproval: true,
			},
			"mcp_open": {ToolAtomicErrors: map[string]bool{"fail_tool": true}, Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL + "/mcp",
			},
		},
	}

	srv := server.New(server.Options{InsecureLocalDev: true,
		Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir, BackendKind: "sqlite",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// H3a: HTTP 422 MUST be recorded as FAILED (not REPORTED_SUCCESS) and replay preserves 422!
	resp1, err := http.Post(ts.URL+"/proxy/api/validate", "application/json", strings.NewReader(`{"card":"bad"}`))
	if err != nil {
		t.Fatal(err)
	}
	runID422 := resp1.Header.Get("X-Seigo-Run-Id")
	state422 := resp1.Header.Get("X-Seigo-State")
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusUnprocessableEntity || state422 != engine.StateFailed {
		t.Fatalf("H3 failed: expected 422 + FAILED, got status=%d state=%s (run=%s)", resp1.StatusCode, state422, runID422)
	}
	// Replay MUST also return 422 (never 200!).
	resp2, err := http.Post(ts.URL+"/proxy/api/validate", "application/json", strings.NewReader(`{"card":"bad"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("H3 replay failed: expected 422, got %d", resp2.StatusCode)
	}

	// H3b: HTTP MCP isError=true MUST be FAILED, and replayed MCP response MUST rewrite JSON-RPC id!
	m1, err := http.Post(ts.URL+"/mcp/mcp_open", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"fail_tool","arguments":{"x":1}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if m1.Header.Get("X-Seigo-State") != engine.StateFailed {
		t.Fatalf("expected FAILED for MCP isError=true, got %s", m1.Header.Get("X-Seigo-State"))
	}
	_ = m1.Body.Close()

	// Replay with id=202 MUST rewrite returned JSON-RPC id to 202!
	m2, err := http.Post(ts.URL+"/mcp/mcp_open", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":202,"method":"tools/call","params":{"name":"fail_tool","arguments":{"x":1}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var rpcOut struct {
		ID int `json:"id"`
	}
	_ = json.NewDecoder(m2.Body).Decode(&rpcOut)
	_ = m2.Body.Close()
	if rpcOut.ID != 202 {
		t.Fatalf("H3 MCP replay failed to rewrite JSON-RPC id to 202, got %d", rpcOut.ID)
	}

	// C3: HTTP MCP with RequireApproval MUST hold the call and make ZERO upstream calls before approval!
	beforeCalls := mcpUpstreamCalls.Load()
	mg, err := http.Post(ts.URL+"/mcp/mcp_gated", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"ok_tool","arguments":{"k":"v"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = mg.Body.Close()
	if mg.StatusCode != http.StatusOK || mg.Header.Get("X-Seigo-Status") != "202" || mg.Header.Get("X-Seigo-State") != "AWAITING_APPROVAL" {
		t.Fatalf("C3 failed: expected a held call on gated HTTP MCP, got %d %v", mg.StatusCode, mg.Header)
	}
	if mcpUpstreamCalls.Load() != beforeCalls {
		t.Fatalf("C3 failed: gated HTTP MCP dispatched upstream before approval!")
	}

	// M1: max_runs_per_window: 1 MUST allow call #1 and rate-limit call #2!
	rl1, err := http.Post(ts.URL+"/proxy/limited/ok", "application/json", strings.NewReader(`{"n":1}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = rl1.Body.Close()
	if rl1.StatusCode != http.StatusCreated {
		t.Fatalf("M1 off-by-one: expected call #1 to succeed (201), got %d", rl1.StatusCode)
	}
	rl2, err := http.Post(ts.URL+"/proxy/limited/ok", "application/json", strings.NewReader(`{"n":2}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = rl2.Body.Close()
	if rl2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("M1 rate limit: expected call #2 to be rate-limited (503), got %d", rl2.StatusCode)
	}
}
