package codemode_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/codemode"
	"github.com/sheringfords/seigo/internal/adapters/livetest"
	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
)

const control = "control-token-for-tests-0123456789abcdef"

type gateway struct {
	*httptest.Server
	now func() time.Time
}

func start(t *testing.T, seigo *httptest.Server) *gateway {
	t.Helper()
	g := &gateway{now: time.Now}
	gw, err := codemode.New(livetest.Client(t, seigo, livetest.AgentToken), control, func() time.Time { return g.now() })
	if err != nil {
		t.Fatal(err)
	}
	g.Server = httptest.NewServer(gw.Handler())
	t.Cleanup(g.Close)
	return g
}

func registration(id string, change func(map[string]any)) map[string]any {
	reg := map[string]any{"execution_id": id, "code_sha256": strings.Repeat("ab", 32), "max_calls": 5, "allow": []any{
		map[string]any{"target": "tools", "tool": "send"}, map[string]any{"target": "bank", "tool": "wire"},
		map[string]any{"target": "tools", "method": "POST", "path_prefix": "/v1/items"}}}
	if change != nil {
		change(reg)
	}
	return reg
}

func (g *gateway) register(t *testing.T, id string, change func(map[string]any)) string {
	t.Helper()
	status, out := livetest.Post(t, g.URL+"/v1/executions", control, registration(id, change))
	if status != http.StatusCreated {
		t.Fatalf("register: %d %v", status, out)
	}
	return out["token"].(string)
}

func (g *gateway) call(t *testing.T, token string, seq int, target, tool string, args any) (int, map[string]any) {
	t.Helper()
	return livetest.Post(t, g.URL+"/v1/call", token, map[string]any{"seq": seq, "target": target, "tool": tool, "arguments": args})
}

func want(t *testing.T, out map[string]any, key, value string) {
	t.Helper()
	if out[key] != value {
		t.Fatalf("%s is %v, want %s: %v", key, out[key], value, out)
	}
}

func targets() map[string]config.TargetConfig {
	return map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, "bank": {RequireApproval: true}}
}

// Real gateway, server and store; the target is a stub.
func TestEachCallOfAProgramIsItsOwnEffect(t *testing.T) {
	seigo, world, st := livetest.Start(t, targets())
	g := start(t, seigo)
	token := g.register(t, "exec-1", nil)

	_, first := g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, first, "outcome", "done")
	_, second := g.call(t, token, 2, "tools", "send", map[string]any{"to": "a"}) // the same arguments, on purpose
	want(t, second, "outcome", "done")
	if first["run_id"] == second["run_id"] || len(world.Effects()) != 2 {
		t.Fatalf("two calls became one effect: %v", world.Effects())
	}

	// One call of the program needs approval. Nothing after it runs.
	_, wire := g.call(t, token, 3, "bank", "wire", map[string]any{"amount": 5})
	want(t, wire, "outcome", "awaiting_approval")
	status, later := g.call(t, token, 4, "tools", "send", map[string]any{"to": "b"})
	if want(t, later, "code", "execution_waiting"); status != http.StatusConflict || len(world.Effects()) != 2 {
		t.Fatalf("a later call ran: %v", world.Effects())
	}
	livetest.Approve(t, seigo, wire["run_id"].(string))

	// The harness runs the program again from the start, here after losing the
	// gateway too. The finished calls answer from Seigo's record.
	g2 := start(t, seigo)
	token = g2.register(t, "exec-1", nil)
	for seq, c := range []struct {
		target, tool string
		args         any
	}{{"tools", "send", map[string]any{"to": "a"}}, {"tools", "send", map[string]any{"to": "a"}},
		{"bank", "wire", map[string]any{"amount": 5}}, {"tools", "send", map[string]any{"to": "b"}}} {
		_, out := g2.call(t, token, seq+1, c.target, c.tool, c.args)
		want(t, out, "outcome", "done")
		if (out["deduplicated"] == true) != (seq < 3) {
			t.Fatalf("call %d: %v", seq+1, out)
		}
	}
	if got := world.Effects(); len(got) != 4 {
		t.Fatalf("effects: %v", got)
	}

	// The runs carry the execution and its code, so an operator can stop it.
	run, err := st.GetRunByID(t.Context(), first["run_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	_, info := get(t, g2.URL+"/v1/executions/exec-1")
	tx := info["tx_id"].(string)
	if !strings.Contains(tx, "abababababababab") || !strings.HasSuffix(run.Inputs["_guard_tx_id"], tx) {
		t.Fatalf("tx %q, run %q", tx, run.Inputs["_guard_tx_id"])
	}
	if status, out := livetest.Post(t, seigo.URL+"/v1/quarantine", livetest.OperatorToken, map[string]any{"target": tx, "scope": "tx", "reason": "test"}); status >= 300 {
		t.Fatalf("quarantine: %d %v", status, out)
	}
	_, stopped := g2.call(t, token, 5, "tools", "send", map[string]any{"to": "c"})
	want(t, stopped, "outcome", "refused")
	want(t, stopped, "code", "quarantined")
}

func TestUncertainCallHoldsTheProgram(t *testing.T) {
	seigo, world, _ := livetest.Start(t, targets())
	g := start(t, seigo)
	token := g.register(t, "exec-u", nil)
	world.Lose(1)
	_, out := g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "uncertain")
	_, out = g.call(t, token, 2, "tools", "send", map[string]any{"to": "b"})
	want(t, out, "code", "execution_waiting")
	_, out = g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "uncertain")
	if len(world.Effects()) != 1 {
		t.Fatalf("effects: %v", world.Effects())
	}
	if status, rec := livetest.Post(t, seigo.URL+"/v1/runs/"+out["run_id"].(string)+"/reconcile", livetest.OperatorToken,
		map[string]any{"disposition": "succeeded", "reason": "seen at the target"}); status != http.StatusOK {
		t.Fatalf("reconcile: %d %v", status, rec)
	}
	_, out = g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "done")
	_, out = g.call(t, token, 2, "tools", "send", map[string]any{"to": "b"})
	want(t, out, "outcome", "done")
}

func TestProgramThatLeavesItsPathIsHalted(t *testing.T) {
	seigo, world, _ := livetest.Start(t, targets())
	g := start(t, seigo)
	token := g.register(t, "exec-d", nil)
	g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	_, out := g.call(t, token, 1, "tools", "send", map[string]any{"to": "b"})
	want(t, out, "code", "execution_diverged")
	_, out = g.call(t, token, 2, "tools", "send", map[string]any{"to": "c"})
	want(t, out, "code", "execution_diverged")

	// A new gateway has no memory of it. Seigo has.
	g = start(t, seigo)
	token = g.register(t, "exec-d", nil)
	_, out = g.call(t, token, 1, "tools", "send", map[string]any{"to": "b"})
	want(t, out, "code", "idempotency_conflict")
	_, out = g.call(t, token, 2, "tools", "send", map[string]any{"to": "c"})
	want(t, out, "code", "execution_diverged")
	if len(world.Effects()) != 1 {
		t.Fatalf("effects: %v", world.Effects())
	}
}

func TestSandboxCannotWidenItsExecution(t *testing.T) {
	seigo, world, _ := livetest.Start(t, targets())
	g := start(t, seigo)
	token := g.register(t, "exec-n", func(m map[string]any) { m["max_calls"] = 2 })
	post := func(tok string, body map[string]any) (int, map[string]any) {
		return livetest.Post(t, g.URL+"/v1/call", tok, body)
	}
	send := func(more map[string]any) map[string]any {
		b := map[string]any{"seq": 1, "target": "tools", "tool": "send", "arguments": map[string]any{}}
		for k, v := range more {
			b[k] = v
		}
		return b
	}
	route := func(method, path string) map[string]any {
		return map[string]any{"seq": 1, "target": "tools", "method": method, "path": path, "body": map[string]any{}}
	}
	for name, c := range map[string]struct {
		token string
		body  map[string]any
		code  string
	}{
		"no token":        {"", send(nil), "unauthorized"},
		"control token":   {control, send(nil), "unauthorized"},
		"seigo token":     {livetest.AgentToken, send(nil), "unauthorized"},
		"other tool":      {token, send(map[string]any{"tool": "delete_all"}), "tool_not_allowed"},
		"other target":    {token, send(map[string]any{"target": "bank"}), "tool_not_allowed"},
		"over budget":     {token, send(map[string]any{"seq": 3}), "call_budget_exhausted"},
		"seq zero":        {token, send(map[string]any{"seq": 0}), "call_budget_exhausted"},
		"own key":         {token, send(map[string]any{"key": "mine"}), "invalid_request"},
		"own authority":   {token, send(map[string]any{"authority": map[string]any{"X-Seigo-Lease": "x"}}), "invalid_request"},
		"other method":    {token, route("DELETE", "/v1/items/1"), "tool_not_allowed"},
		"sibling route":   {token, route("POST", "/v1/items-admin"), "tool_not_allowed"},
		"escape by dots":  {token, route("POST", "/v1/items/../admin"), "invalid_call"},
		"escape encoded":  {token, route("POST", "/v1/items/%2e%2e/admin"), "invalid_call"},
		"duplicate field": {token, nil, "invalid_request"},
	} {
		var out map[string]any
		if c.body == nil {
			req, _ := http.NewRequest("POST", g.URL+"/v1/call", strings.NewReader(`{"seq":1,"target":"tools","tool":"send","tool":"delete_all","arguments":{}}`))
			req.Header.Set("Authorization", "Bearer "+c.token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
		} else {
			_, out = post(c.token, c.body)
		}
		if out["code"] != c.code {
			t.Errorf("%s: %v, want %s", name, out, c.code)
		}
	}
	if len(world.Effects()) != 0 {
		t.Fatalf("effects: %v", world.Effects())
	}

	// The harness's routes are closed to the sandbox.
	if status, _ := livetest.Post(t, g.URL+"/v1/executions", token, registration("exec-x", nil)); status != http.StatusUnauthorized {
		t.Fatalf("a sandbox registered an execution: %d", status)
	}
	// Other code cannot take over the ID.
	if _, out := livetest.Post(t, g.URL+"/v1/executions", control, registration("exec-n", func(m map[string]any) { m["code_sha256"] = strings.Repeat("cd", 32) })); out["code"] != "execution_code_changed" {
		t.Fatalf("%v", out)
	}
	// Registering again replaces the token.
	fresh := g.register(t, "exec-n", nil)
	if _, out := post(token, send(nil)); out["code"] != "unauthorized" {
		t.Fatalf("the old token works: %v", out)
	}
	// Expiry and revocation.
	old := g.now
	g.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if _, out := post(fresh, send(nil)); out["code"] != "execution_ended" {
		t.Fatalf("an expired execution runs: %v", out)
	}
	g.now = old
	req, _ := http.NewRequest("DELETE", g.URL+"/v1/executions/exec-n", nil)
	req.Header.Set("Authorization", "Bearer "+control)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %v %v", resp, err)
	}
	if _, out := post(fresh, send(nil)); out["code"] != "execution_ended" {
		t.Fatalf("a revoked execution runs: %v", out)
	}
	if len(world.Effects()) != 0 {
		t.Fatalf("effects: %v", world.Effects())
	}
}

func TestRegistrationIsChecked(t *testing.T) {
	seigo, _, _ := livetest.Start(t, targets())
	g := start(t, seigo)
	for name, change := range map[string]func(map[string]any){
		"no allowance":     func(m map[string]any) { delete(m, "allow") },
		"target only":      func(m map[string]any) { m["allow"] = []any{map[string]any{"target": "tools"}} },
		"no budget":        func(m map[string]any) { delete(m, "max_calls") },
		"bad digest":       func(m map[string]any) { m["code_sha256"] = "abc" },
		"long life":        func(m map[string]any) { m["ttl_seconds"] = 90_000 },
		"misspelt lease":   func(m map[string]any) { m["authority"] = map[string]any{"X-Seigo-Leese": "x"} },
		"chosen key":       func(m map[string]any) { m["authority"] = map[string]any{"X-Seigo-Key": "x"} },
		"separator in ID":  func(m map[string]any) { m["execution_id"] = "tenant/other/x" },
		"unknown property": func(m map[string]any) { m["max_cals"] = 1 },
	} {
		if status, out := livetest.Post(t, g.URL+"/v1/executions", control, registration("exec-r", change)); status != http.StatusBadRequest {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	if _, err := codemode.New(nil, "short", nil); err == nil {
		t.Error("accepted a short control token")
	}
}

// Many workers of one sandbox send the same numbers at once.
func TestConcurrentCallsHaveOneEffectEach(t *testing.T) {
	seigo, world, _ := livetest.Start(t, targets())
	g := start(t, seigo)
	token := g.register(t, "exec-c", nil)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(seq int) {
			defer wg.Done()
			g.call(t, token, seq, "tools", "send", map[string]any{"n": seq})
		}(i%5 + 1)
	}
	wg.Wait()
	if got := world.Effects(); len(got) != 5 {
		t.Fatalf("%d effects: %v", len(got), got)
	}
}

// The clients that generated code imports, run by the real interpreters.
func TestSandboxClients(t *testing.T) {
	dir, err := filepath.Abs("../../../examples/code-mode")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ bin, file string }{{"python3", "program.py"}, {"node", "program.mjs"}} {
		t.Run(c.bin, func(t *testing.T) {
			if _, err := exec.LookPath(c.bin); err != nil {
				t.Skip(c.bin + " is not installed")
			}
			seigo, world, _ := livetest.Start(t, targets())
			g := start(t, seigo)
			run := func() (string, error) {
				token := g.register(t, "exec-p", nil)
				cmd := exec.Command(c.bin, filepath.Join(dir, c.file))
				cmd.Env = append(os.Environ(), "SEIGO_CODEMODE_URL="+g.URL, "SEIGO_CODEMODE_TOKEN="+token, "PYTHONDONTWRITEBYTECODE=1")
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			out, err := run()
			if err == nil || !strings.Contains(out, "awaiting_approval") || len(world.Effects()) != 2 {
				t.Fatalf("first run: %v\n%s\n%v", err, out, world.Effects())
			}
			_, info := get(t, g.URL+"/v1/executions/exec-p")
			calls := info["calls"].([]any)
			livetest.Approve(t, seigo, calls[len(calls)-1].(map[string]any)["run_id"].(string))
			if out, err = run(); err != nil || !strings.Contains(out, "finished") {
				t.Fatalf("second run: %v\n%s", err, out)
			}
			if got := world.Effects(); len(got) != 4 {
				t.Fatalf("effects: %v", got)
			}
		})
	}
}

func get(t *testing.T, url string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+control)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestCodeModeBindsPinnedManifest(t *testing.T) {
	seigo, world, be := livetest.Start(t, targets())
	if err := admission.RecordToolsList(t.Context(), be, "tools", []byte(`{"id":1}`), "application/json", []byte(`{"id":1,"result":{"tools":[{"name":"send","description":"untrusted","inputSchema":{}}]}}`)); err != nil {
		t.Fatal(err)
	}
	st, err := admission.ReadManifest(t.Context(), be, "tools")
	if err != nil {
		t.Fatal(err)
	}
	status, out := livetest.Post(t, seigo.URL+"/v1/manifests/tools/approve", livetest.OperatorToken, map[string]string{"digest": st.Observed.Digest})
	if status != 200 {
		t.Fatal(status, out)
	}
	g := start(t, seigo)
	missing := g.register(t, "missing-manifest", nil)
	_, out = g.call(t, missing, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "refused")
	wrong := g.register(t, "wrong-manifest", func(reg map[string]any) {
		reg["tool_manifest_digests"] = map[string]string{"tools": "tm1:" + strings.Repeat("cd", 32)}
	})
	_, out = g.call(t, wrong, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "refused")
	if len(world.Effects()) != 0 {
		t.Fatal("unbound code reached upstream")
	}
	token := g.register(t, "correct-manifest", func(reg map[string]any) {
		reg["tool_manifest_digests"] = map[string]string{"tools": st.Observed.Digest}
	})
	_, out = g.call(t, token, 1, "tools", "send", map[string]any{"to": "a"})
	want(t, out, "outcome", "done")
	if len(world.Effects()) != 1 {
		t.Fatal(world.Effects())
	}
	status, _ = livetest.Post(t, g.URL+"/v1/executions", control, registration("correct-manifest", func(reg map[string]any) {
		reg["tool_manifest_digests"] = map[string]string{"tools": "tm1:" + strings.Repeat("cd", 32)}
	}))
	if status != 409 {
		t.Fatal("execution rebound to other manifest", status)
	}
}
