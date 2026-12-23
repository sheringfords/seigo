package server

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// The published example, unchanged but for the port: its configuration, its
// stub as a real process, and the real server between them.
func TestComputerUseExample(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed")
	}
	stub := exec.Command(python, "-B", "desktop_stub.py", "0")
	stub.Dir = "../../examples/computer-use-mcp"
	out, err := stub.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := stub.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stub.Process.Kill(); _ = stub.Wait() })
	port, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:" + strings.TrimSpace(port)

	cfg, err := config.Load("../../examples/computer-use-mcp/seigo.yaml")
	if err != nil {
		t.Fatal(err)
	}
	desktop := cfg.Targets["desktop"]
	desktop.BaseURL = base + "/mcp"
	cfg.Targets["desktop"] = desktop

	w := newShadowWorld(t) // for its tokens, store and identity
	w.opts.Config = cfg
	w.srv = New(w.opts)
	happened := func() (n int, all string) {
		t.Helper()
		resp, err := http.Get(base + "/log")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var log []any
		if err := json.Unmarshal(raw, &log); err != nil {
			t.Fatal(err)
		}
		return len(log), string(raw)
	}
	lease := func(calls string) string {
		r := w.want(w.do("operator", "POST", "/v1/leases", `{"allowed_actions":["mcp-http:desktop:click","mcp-http:desktop:type"],"max_calls":`+calls+`,"ttl_seconds":600}`), 201, "")
		return strings.TrimSpace(string(r.raw))
	}
	budget := lease("3")
	act := func(key, tool, args string) shadowReply {
		return w.do("agent", "POST", "/mcp/desktop", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`,
			"Content-Type", "application/json", "X-Seigo-Key", key, "X-Seigo-Lease", budget)
	}
	approve := func(r shadowReply) shadowReply {
		t.Helper()
		var run struct {
			ID       string `json:"run_id"`
			Required bool   `json:"approval_required"`
		}
		if json.Unmarshal(r.raw, &run); r.code != 202 || !run.Required {
			t.Fatalf("no approval was asked for: %d %s", r.code, r.raw)
		}
		return w.do("operator", "POST", "/v1/runs/"+run.ID+"/approve", "")
	}

	// Sensitive apps: denied, also on an element that is otherwise approved.
	for i, app := range []string{"Terminal", "Keychain Access", "System Settings", "com.apple.Terminal"} {
		if r := act("deny-"+string(rune('a'+i)), "click", `{"app":"`+app+`","element":"Search field"}`); r.code != 403 || r.Err != "policy_denied" {
			t.Errorf("%s: %d %s", app, r.code, r.raw)
		}
	}
	if r := act("deny-none", "click", `{"element":"Search field"}`); r.code != 403 { // which app is unknown
		t.Errorf("no app: %d %s", r.code, r.raw)
	}
	if n, all := happened(); n != 0 {
		t.Fatalf("denied actions reached the desktop: %s", all)
	}

	// Harmless: at once, and only once per key. This costs 1 of the 3 calls.
	w.want(act("search", "click", `{"app":"Safari","element":"Search field"}`), 200, "")
	w.want(act("search", "click", `{"app":"Safari","element":"Search field"}`), 200, "")
	if n, all := happened(); n != 1 {
		t.Fatalf("want one click: %s", all)
	}
	// Typing is never approved by itself, whatever element it names.
	for i, element := range []string{"Search field", "Back"} {
		if r := act("type-"+string(rune('a'+i)), "type", `{"app":"Safari","element":"`+element+`","text":"seigo"}`); r.code != 202 {
			t.Errorf("typed into %s without a person: %d %s", element, r.code, r.raw)
		}
	}
	if n, all := happened(); n != 1 {
		t.Fatalf("typed before the approval: %s", all)
	}
	// Destructive, or not named: a person decides. This costs 2 more.
	pending := act("delete", "click", `{"app":"Mail","element":"Delete"}`)
	if n, all := happened(); n != 1 {
		t.Fatalf("clicked before the approval: %s", all)
	}
	w.want(approve(pending), 200, "")
	w.want(approve(act("point", "click", `{"app":"Mail","x":10,"y":20}`)), 200, "")
	if n, all := happened(); n != 3 || !strings.Contains(all, `"Delete"`) {
		t.Fatalf("after the approvals: %s", all)
	}
	// The budget is spent, for approved and for harmless actions alike.
	if r := act("over", "click", `{"app":"Safari","element":"Search field"}`); r.code != 403 || r.Err != "lease_denied" {
		t.Errorf("over budget: %d %s", r.code, r.raw)
	}
	if r := approve(act("over-2", "click", `{"app":"Mail","element":"Delete"}`)); r.code/100 == 2 {
		t.Errorf("approved over budget: %d %s", r.code, r.raw)
	}
	budget = ""
	if r := act("none", "click", `{"app":"Safari","element":"Search field"}`); r.code != 403 || r.Err != "lease_denied" {
		t.Errorf("without a lease: %d %s", r.code, r.raw)
	}

	// The stop button: with budget left, and for screenshots too.
	budget = lease("10")
	w.want(act("look", "screenshot", `{"app":"Safari"}`), 200, "")
	w.want(approve(act("typed", "type", `{"app":"Safari","element":"Search field","text":"seigo"}`)), 200, "")
	if _, all := happened(); !strings.Contains(all, `"text":"seigo"`) && !strings.Contains(all, `"text": "seigo"`) {
		t.Errorf("approved text was not typed: %s", all)
	}
	waiting := act("later", "click", `{"app":"Mail","element":"Send"}`)
	w.want(w.do("operator", "POST", "/v1/quarantine", `{"target":"agent","reason":"clicking wildly"}`), 200, "")
	before, _ := happened()
	for _, r := range []shadowReply{act("q1", "type", `{"app":"Safari","element":"Search field","text":"x"}`), act("q2", "screenshot", `{"app":"Safari"}`)} {
		if r.code != 403 || r.Err != "quarantined" {
			t.Errorf("in quarantine: %d %s", r.code, r.raw)
		}
	}
	if r := approve(waiting); r.code/100 == 2 {
		t.Errorf("approved in quarantine: %d %s", r.code, r.raw)
	}
	if n, all := happened(); n != before {
		t.Errorf("something happened in quarantine: %s", all)
	}
	runs, err := w.opts.Store.(*store.Store).ListRuns(t.Context(), 100)
	if err != nil || len(runs) == 0 {
		t.Fatalf("no ledger: %v", err)
	}
}
