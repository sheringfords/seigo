package proxy_test

// MCP method allowlist on the stdio proxy (Phase A item 1).
//
// Before: every method other than tools/call (resources/read, prompts/get,
// completion/complete, vendor methods, "Tools/call") was forwarded to the
// downstream server with no admission and no record.
//
// Evidence class: implementation, through the real proxy.Serve with an
// in-process downstream that records every message it receives.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type recordingDownstream struct {
	mu   sync.Mutex
	seen []string // method, or "response:<id>" for a client response
	// raw, when set, returns lines to send instead of the usual reply.
	raw func(method string, id json.RawMessage) []string
	// store is the proxy's store, set by allowlistSessionWith.
	store *store.Store
}

func (d *recordingDownstream) serve(in io.Reader, out io.WriteCloser) {
	defer func() { _ = out.Close() }()
	sc := bufio.NewScanner(in)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		d.mu.Lock()
		if m.Method == "" {
			d.seen = append(d.seen, "response:"+string(m.ID))
		} else {
			d.seen = append(d.seen, m.Method)
		}
		d.mu.Unlock()
		if d.raw != nil {
			if lines := d.raw(m.Method, m.ID); lines != nil {
				_, _ = io.WriteString(out, strings.Join(lines, "\n")+"\n")
				continue
			}
		}
		if m.Method == "initialize" { // ask the client for its roots
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": "srv-1", "method": "roots/list"})
		}
		if m.Method != "" && len(m.ID) > 0 {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": map[string]any{"ok": m.Method, "tools": []any{}}})
		}
	}
}

func allowlistSession(t *testing.T, opts proxy.Options, lines []string) ([]string, map[string]map[string]any) {
	t.Helper()
	return allowlistSessionWith(t, &recordingDownstream{}, opts, lines)
}

func allowlistSessionWith(t *testing.T, down *recordingDownstream, opts proxy.Options, lines []string) ([]string, map[string]map[string]any) {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	down.store = st
	opts.Store, opts.Identity, opts.WorkDir, opts.CallTimeout = st, id, dir, 2*time.Second
	if opts.Scope == "" {
		opts.Scope = "svc"
	}
	opts.ReadOnlyTools = []string{"lookup"}
	p, err := proxy.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	downInR, downInW := io.Pipe()
	downOutR, downOutW := io.Pipe()
	done := make(chan struct{})
	go func() { down.serve(downInR, downOutW); close(done) }()
	var clientOut strings.Builder
	if err := p.Serve(t.Context(), testintent.Lines(strings.NewReader(strings.Join(lines, "\n")+"\n")), &clientOut, downOutR, downInW); err != nil {
		t.Fatal(err)
	}
	_ = downInW.Close()
	<-done // the downstream has recorded every message it was sent
	byID := map[string]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(clientOut.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			if idv, ok := m["id"]; ok && idv != nil {
				b, _ := json.Marshal(idv)
				byID[string(b)] = m
			}
		}
	}
	down.mu.Lock()
	defer down.mu.Unlock()
	return append([]string(nil), down.seen...), byID
}

func errCode(m map[string]any) int {
	e, _ := m["error"].(map[string]any)
	if e == nil {
		return 0
	}
	c, _ := e["code"].(float64)
	return int(c)
}

func TestStdioProxy_MethodAllowlistFailsClosed(t *testing.T) {
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/templates/list"}`,
		`{"jsonrpc":"2.0","id":6,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":7,"method":"logging/setLevel","params":{"level":"info"}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`,
		// refused:
		`{"jsonrpc":"2.0","id":20,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}`,
		`{"jsonrpc":"2.0","id":21,"method":"prompts/get","params":{"name":"p"}}`,
		`{"jsonrpc":"2.0","id":22,"method":"completion/complete","params":{}}`,
		`{"jsonrpc":"2.0","id":23,"method":"Tools/call","params":{"name":"refund","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":24,"method":"TOOLS/LIST"}`,
		`{"jsonrpc":"2.0","id":25,"method":"vendor/exec","params":{"cmd":"rm"}}`,
		`{"jsonrpc":"2.0","id":26,"method":"Ping"}`,
		`{"jsonrpc":"2.0","method":"vendor/notify"}`,
		`{"jsonrpc":"2.0","id":27,"Method":"ping"}`,
		// a client response to a server request is forwarded, once:
		`{"jsonrpc":"2.0","id":"srv-1","result":{"roots":[]}}`,
		`{"jsonrpc":"2.0","id":"srv-1","result":{"roots":["replayed"]}}`,
		// unsolicited responses are dropped:
		`{"jsonrpc":"2.0","id":"srv-2","result":{"roots":[]}}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`,
	}
	seen, resp := allowlistSession(t, proxy.Options{PolicyDefault: config.DefaultAllow}, lines)
	want := []string{"initialize", "notifications/initialized", "ping", "tools/list", "resources/list",
		"resources/templates/list", "prompts/list", "logging/setLevel", "tools/call", `response:"srv-1"`}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("downstream saw %v\nwant %v", seen, want)
	}
	for id := 20; id <= 26; id++ {
		k, _ := json.Marshal(id)
		if c := errCode(resp[string(k)]); c != -32601 {
			t.Fatalf("id %d: want -32601, got %d (%v)", id, c, resp[string(k)])
		}
	}
	if c := errCode(resp["27"]); c != -32700 {
		t.Fatalf("case-variant member: want -32700, got %d", c)
	}
	for id := 1; id <= 8; id++ {
		k, _ := json.Marshal(id)
		if c := errCode(resp[string(k)]); c != 0 {
			t.Fatalf("allowlisted id %d refused: %v", id, resp[string(k)])
		}
	}
}

func TestStdioProxy_MethodAllowlistExplicitOptIn(t *testing.T) {
	lines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"x"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"p"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"Resources/read","params":{"uri":"x"}}`,
	}
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, MCPPassthroughMethods: []string{"prompts/get"}}}}
	seen, resp := allowlistSession(t, proxy.Options{PassthroughMethods: []string{"resources/read"}, Config: cfg}, lines)
	if strings.Join(seen, ",") != "resources/read,prompts/get" {
		t.Fatalf("downstream saw %v", seen)
	}
	if c := errCode(resp["3"]); c != -32601 {
		t.Fatalf("case variant of an opted-in method: want -32601, got %d", c)
	}
	for _, bad := range []string{"tools/call", "TOOLS/CALL", " ping"} {
		if _, err := proxy.New(proxy.Options{Store: mustStore(t), Identity: mustID(t), PassthroughMethods: []string{bad}}); err == nil {
			t.Fatalf("passthrough list accepted %q", bad)
		}
	}
}

// A downstream message that two parsers could read differently is not
// remembered as a request, so the client's answer to it is dropped; and it
// proves no outcome of a call.
func TestStdioAmbiguousDownstreamMessages(t *testing.T) {
	ambiguous := []string{
		`{"jsonrpc":"2.0","id":"bad-1","method":"roots/list","result":{}}`,
		`{"jsonrpc":"2.0","id":"bad-2","method":"roots/list","error":{"code":1,"message":"x"}}`,
		`{"jsonrpc":"2.0","id":"bad-3","Method":"roots/list"}`,
		`{"jsonrpc":"2.0","id":"bad-0","id":"bad-4","method":"roots/list"}`,
	}
	outcome := map[string]string{
		"a": `"result":{"isError":true,"isError":false}`,
		"b": `"error":{"code":1,"message":"x"},"error":null,"result":{}`,
		"c": `"Result":{}`,
		"d": `"result":{"structuredContent":{"ID":1,"id":1}}`, // the tool's own data: not ambiguous
	}
	names := []string{"a", "b", "c", "d"}
	n := 0
	down := &recordingDownstream{raw: func(method string, id json.RawMessage) []string {
		reply := `{"jsonrpc":"2.0","id":` + string(id) + `,"result":{}}`
		switch method {
		case "initialize":
			return append(append([]string{}, ambiguous...), `{"jsonrpc":"2.0","id":"good","method":"roots/list"}`, reply)
		case "tools/call":
			n++
			return []string{`{"jsonrpc":"2.0","id":` + string(id) + `,` + outcome[names[n-1]] + `}`}
		}
		return nil
	}}
	lines := []string{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`}
	for _, id := range []string{"bad-0", "bad-1", "bad-2", "bad-3", "bad-4", "good"} {
		lines = append(lines, `{"jsonrpc":"2.0","id":"`+id+`","result":{"roots":[]}}`)
	}
	for _, name := range names {
		lines = append(lines, `{"jsonrpc":"2.0","id":"call-`+name+`","method":"tools/call","params":{"name":"`+name+`","arguments":{}}}`)
	}
	seen, resp := allowlistSessionWith(t, down, proxy.Options{PolicyDefault: config.DefaultAllow}, lines)
	if got := strings.Join(seen, ","); got != `initialize,response:"good",tools/call,tools/call,tools/call,tools/call` {
		t.Fatalf("downstream saw %s", got)
	}
	for _, name := range names {
		raw, _ := json.Marshal(resp[`"call-`+name+`"`])
		if uncertain := strings.Contains(string(raw), "UNCERTAIN"); uncertain != (name != "d") {
			t.Fatalf("%s: %s", outcome[name], raw)
		}
	}
}

type fixedProbe reconcile.Verdict

func (fixedProbe) Name() string { return "fixed" }
func (p fixedProbe) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: reconcile.Verdict(p), Driver: "fixed", Reason: "test"}
}

// Sixth review: an ambiguous stdio reply records no target_reported event, and
// the run is not sent again by itself, not even to a deduplicating tool or
// after a probe finds no write. The control, an empty result, is retried.
func TestStdioAmbiguousReplyIsNotRetried(t *testing.T) {
	const ambiguous, empty = `"result":{},"error":{"code":-1,"message":"x"}`, `"result":null`
	for _, c := range []struct {
		name, reply string
		target      config.TargetConfig
		drivers     map[string]reconcile.Driver
		calls       int
		detail      string
	}{
		{"dedupe", ambiguous, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h"}, nil, 1, protocol.AmbiguousReplyReason},
		{"dedupe, control", empty, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h"}, nil, 2, ""},
		// The probe's own refusal is told apart from the quiescence window by what
		// is recorded; the agent gets the same directive for both.
		{"probe absent", ambiguous, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable"}, map[string]reconcile.Driver{"pay": fixedProbe(reconcile.VerdictConfirmedAbsent)}, 1, "the target's reply was ambiguous"},
		{"probe absent, control", empty, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable", AllowTimedAbsentRetry: true}, map[string]reconcile.Driver{"pay": fixedProbe(reconcile.VerdictConfirmedAbsent)}, 1, "automatic retry refused"},
		{"probe absent, no opt-in", empty, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable"}, map[string]reconcile.Driver{"pay": fixedProbe(reconcile.VerdictConfirmedAbsent)}, 1, "allow_timed_absent_retry"},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			down := &recordingDownstream{raw: func(method string, id json.RawMessage) []string {
				if method != "tools/call" {
					return nil
				}
				if calls++; calls > 1 {
					return []string{`{"jsonrpc":"2.0","id":` + string(id) + `,"result":{}}`}
				}
				return []string{`{"jsonrpc":"2.0","id":` + string(id) + `,` + c.reply + `}`}
			}}
			c.target.BaseURL = "http://127.0.0.1:1"
			opts := proxy.Options{Drivers: c.drivers, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": c.target}}}
			call := func(id string) string {
				return `{"jsonrpc":"2.0","id":"` + id + `","method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
			}
			_, resp := allowlistSessionWith(t, down, opts, []string{call("one"), call("two")})
			second, _ := json.Marshal(resp[`"two"`])
			if blocked := strings.Contains(string(second), "do_not_retry_outcome_unknown"); calls != c.calls || blocked != (c.calls == 1) {
				t.Fatalf("sent %d times, second reply %s", calls, second)
			}
			runs, err := down.store.ListRuns(t.Context(), 10)
			if err != nil || len(runs) != 1 {
				t.Fatalf("runs %v: %v", runs, err)
			}
			events, err := down.store.ListEvents(t.Context(), runs[0].ID)
			if err != nil {
				t.Fatal(err)
			}
			var reported, uncertain bool
			recorded := runs[0].ErrorSummary
			for _, ev := range events {
				recorded += "\n" + ev.Summary
				reported = reported || ev.EventType == proof.EventTargetReported
				uncertain = uncertain || ev.EventType == proof.EventUncertain
			}
			if !strings.Contains(recorded, c.detail) {
				t.Fatalf("recorded %s", recorded)
			}
			if !uncertain || reported != (c.reply == empty) {
				t.Fatalf("uncertain event %v, target_reported event %v", uncertain, reported)
			}
		})
	}
}
