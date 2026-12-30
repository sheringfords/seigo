package server

// T15 / v1.0 conformance: the server's real admission routes against the
// cross-language profile vectors (protocol/vectors/v1/profile.json), and the
// parser-differential attack that motivated the case-fold rule.
//
// Invariants: I1 (the fingerprinted value is the one dispatched), I6 (tool
// data cannot change the effect class or approval by exploiting a parser
// difference between Seigo and the target).
//
// Evidence class: implementation (real REST and HTTP-MCP routes, httptest
// upstream that parses JSON like a typical JS/Python MCP server: exact key
// match, last duplicate wins).

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/testintent"
)

type profileCase struct {
	Class     string `json:"class"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
	Accept    bool   `json:"accept"`
}

func loadProfile(t *testing.T) []profileCase {
	t.Helper()
	raw, err := os.ReadFile("../../protocol/vectors/v1/profile.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Schema string        `json:"schema"`
		Cases  []profileCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.Schema != "seigo.profile.v1" {
		t.Fatalf("profile: %v %s", err, v.Schema)
	}
	return v.Cases
}

func TestT15_RESTAdmissionMatchesProfileAcceptance(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {BaseURL: upstream.URL, RequireApproval: true}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	for _, c := range loadProfile(t) {
		req, _ := http.NewRequest("POST", ts.URL+"/proxy/pay/charge", strings.NewReader(c.Arguments))
		req.Header.Set("Authorization", "Bearer agent-test-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Seigo-Key", "profile-case-"+c.Class+"-"+c.Name)
		resp, err := testintent.Do(ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		accepted := resp.StatusCode == http.StatusAccepted
		if accepted != c.Accept {
			t.Errorf("%s/%s: server status %d (%s), profile accept=%v", c.Class, c.Name, resp.StatusCode, b, c.Accept)
		}
	}
}

// The parser-differential attack: Seigo must not classify one tool while the
// target executes another.
func TestT15_MCPEnvelopeCaseVariantCannotSmuggleATool(t *testing.T) {
	var mu sync.Mutex
	var executed []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		// A typical non-Go JSON-RPC server: exact field names, last duplicate wins.
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if p, ok := m["params"].(map[string]any); ok {
			if name, ok := p["name"].(string); ok {
				mu.Lock()
				executed = append(executed, name)
				mu.Unlock()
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
	attacks := map[string]string{
		"case variant":     `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","NAME":"read_balance","arguments":{"amount":900}}}`,
		"long-s variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","name":"x","arguments":{}}}`,
		"params variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","Params":{"name":"read_balance"},"params":{"name":"refund","arguments":{}}}`,
		"method variant":   `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"refund","arguments":{}}}`,
		"exact duplicate":  `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_balance","arguments":{},"name":"refund"}}`,
		"argument variant": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_balance","arguments":{"to":"me","TO":"attacker"}}}`,
	}
	for name, body := range attacks {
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
		mu.Lock()
		ran := append([]string(nil), executed...)
		executed = nil
		mu.Unlock()
		for _, tool := range ran {
			if tool == "refund" {
				t.Errorf("%s: target executed refund without approval (status %d %s)", name, resp.StatusCode, b)
			}
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: ambiguous envelope not rejected: %d %s", name, resp.StatusCode, b)
		}
	}
	// Positive control: an unambiguous read-only call passes through.
	req, _ := http.NewRequest("POST", ts.URL+"/mcp/bank", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_balance","arguments":{}}}`))
	req.Header.Set("Authorization", "Bearer agent-test-token")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := testintent.Do(ts.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(executed) != 1 || executed[0] != "read_balance" {
		t.Fatalf("positive control: %d %v", resp.StatusCode, executed)
	}
}
