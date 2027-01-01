package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/testintent"
)

// grantWorld is a server with two agents and an upstream that records what
// really arrives.
type grantWorld struct {
	t    *testing.T
	cfg  *config.Config
	srv  *Server
	mu   sync.Mutex
	sent []string
}

func newGrantWorld(t *testing.T) *grantWorld {
	w := &grantWorld{t: t}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.mu.Lock()
		w.sent = append(w.sent, r.Method+" "+r.URL.Path)
		w.mu.Unlock()
		var rpc struct{ ID json.RawMessage }
		_ = json.Unmarshal(body, &rpc)
		rw.Header().Set("Content-Type", "application/json")
		if rpc.ID != nil {
			_, _ = io.WriteString(rw, `{"jsonrpc":"2.0","id":`+string(rpc.ID)+`,"result":{"content":[],"tools":[]}}`)
			return
		}
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	w.cfg = &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay":  {BaseURL: up.URL, ReadOnlyRoutes: []string{"GET /v1/x"}, AllowRoutes: config.AllowList{"POST /v1/refunds", "POST /v1/held/*"}, AllowTools: config.AllowList{}, Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: config.StringList{"amount > 10"}}},
		"mcp":  {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, AllowRoutes: config.AllowList{}, AllowTools: config.AllowList{"ok", "look"}, ToolEffects: map[string]string{"look": "read_only"}},
		"free": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL},
	}, AgentTargets: config.Grants{"alice": {"pay", "mcp"}, "bob": {}}}
	w.srv = v07Server(t, Options{Config: w.cfg, Auth: AuthConfig{
		AgentTokens:    map[string]string{"tok-alice": "alice", "tok-bob": "bob", "tok-carol": "carol"},
		OperatorTokens: map[string]string{"tok-op": "op"},
	}})
	return w
}

func (w *grantWorld) do(token, method, path, body string) (int, map[string]any) {
	w.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	testintent.Add(r)
	w.srv.ServeHTTP(rec, r)
	code, raw := feedback.Unframe(rec.Header(), rec.Code, rec.Body.Bytes())
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return code, out
}

func (w *grantWorld) arrived() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.sent)
}

func callTool(name string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":{}}}`
}

// An agent reaches what is granted to it and nothing else, reads included, on
// both routes and with every kind of credential.
func TestAgentGrantsAreEnforced(t *testing.T) {
	w := newGrantWorld(t)
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	for _, c := range []struct{ token, method, path, body, code string }{
		{"tok-bob", "GET", "/proxy/pay/v1/x", "", "target_not_granted"},
		{"tok-bob", "POST", "/proxy/pay/v1/refunds", `{"amount":1}`, "target_not_granted"},
		{"tok-bob", "POST", "/mcp/mcp", callTool("ok"), "target_not_granted"},
		{"tok-bob", "POST", "/mcp/mcp", callTool("look"), "target_not_granted"},
		{"tok-bob", "POST", "/mcp/mcp", list, "target_not_granted"},
		{"tok-carol", "GET", "/proxy/pay/v1/x", "", "target_not_granted"}, // not listed at all
		{"tok-op", "POST", "/proxy/pay/v1/refunds", `{"amount":1}`, "target_not_granted"},
		{"tok-alice", "GET", "/proxy/free/x", "", "target_not_granted"},
		{"tok-alice", "POST", "/proxy/pay/v1/charges", `{"amount":1}`, "route_not_allowed"},
		{"tok-alice", "DELETE", "/proxy/pay/v1/refunds", "", "route_not_allowed"},
		{"tok-alice", "POST", "/mcp/pay", callTool("ok"), "tool_not_allowed"},
		{"tok-alice", "POST", "/mcp/pay", list, "tool_not_allowed"},
		{"tok-alice", "POST", "/mcp/mcp", callTool("drop"), "tool_not_allowed"},
		// A JSON-RPC call in the clothes of a plain write.
		{"tok-alice", "POST", "/proxy/mcp/", callTool("drop"), "route_not_allowed"},
		{"tok-alice", "POST", "/proxy/mcp", callTool("drop"), "route_not_allowed"},
	} {
		code, out := w.do(c.token, c.method, c.path, c.body)
		if s, _ := json.Marshal(out); code != http.StatusForbidden || !strings.Contains(string(s), c.code) {
			t.Errorf("%s %s %s: %d %s, want %s", c.token, c.method, c.path, code, s, c.code)
		}
	}
	if n := w.arrived(); n != 0 {
		t.Fatalf("%d refused calls arrived: %v", n, w.sent)
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/proxy/pay/v1/x", ""}, {"POST", "/proxy/pay/v1/refunds", `{"amount":1}`},
		{"POST", "/mcp/mcp", callTool("ok")}, {"POST", "/mcp/mcp", callTool("look")}, {"POST", "/mcp/mcp", list},
	} {
		if code, out := w.do("tok-alice", c.method, c.path, c.body); code != 200 {
			t.Errorf("granted %s %s: %d %v", c.method, c.path, code, out)
		}
	}
	if n := w.arrived(); n != 5 {
		t.Errorf("%d of 5 granted calls arrived: %v", n, w.sent)
	}
}

// Without authentication nobody can be told apart. Grants then refuse everyone,
// even if the file names the local caller.
func TestGrantsNeedAuthentication(t *testing.T) {
	w := newGrantWorld(t)
	w.srv.auth, w.srv.insecure = AuthConfig{}, true
	w.cfg.AgentTargets[config.LocalPrincipal] = []string{"pay"}
	if code, _ := w.do("", "GET", "/proxy/pay/v1/x", ""); code != http.StatusForbidden || w.arrived() != 0 {
		t.Errorf("%d, %d arrived", code, w.arrived())
	}
}

// A call that waits for approval is judged by the grants at the time of the
// approval. The run stays held, because the grant may come back.
func TestApprovalAsksForTheGrantAgain(t *testing.T) {
	for name, revoke := range map[string]func(*grantWorld){
		"target": func(w *grantWorld) { w.cfg.AgentTargets["alice"] = nil },
		"agent":  func(w *grantWorld) { delete(w.cfg.AgentTargets, "alice") },
		"route": func(w *grantWorld) {
			p := w.cfg.Targets["pay"]
			p.AllowRoutes = config.AllowList{}
			w.cfg.Targets["pay"] = p
		},
	} {
		w := newGrantWorld(t)
		code, out := w.do("tok-alice", "POST", "/proxy/pay/v1/refunds", `{"amount":50}`)
		id, _ := out["run_id"].(string)
		if code != http.StatusAccepted || id == "" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		revoke(w)
		if code, out = w.do("tok-op", "POST", "/v1/runs/"+id+"/approve", ""); code != http.StatusForbidden || w.arrived() != 0 {
			t.Errorf("%s: %d %v, %d arrived", name, code, out, w.arrived())
		}
		if run, err := w.srv.store.GetRunByID(t.Context(), id); err != nil || run.State != "AWAITING_APPROVAL" {
			t.Errorf("%s: %+v %v", name, run, err)
		}
	}
	w := newGrantWorld(t)
	_, out := w.do("tok-alice", "POST", "/proxy/pay/v1/refunds", `{"amount":50}`)
	if code, _ := w.do("tok-op", "POST", "/v1/runs/"+out["run_id"].(string)+"/approve", ""); code != 200 || w.arrived() != 1 {
		t.Errorf("approved with the grant: %d, %d arrived", code, w.arrived())
	}
}

// The last gate before the bytes leave asks too, whatever path led there.
func TestDispatchGateAsksForTheGrant(t *testing.T) {
	w := newGrantWorld(t)
	_, out := w.do("tok-alice", "POST", "/proxy/pay/v1/refunds", `{"amount":50}`)
	run, err := w.srv.store.GetRunByID(t.Context(), out["run_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if g := w.srv.preDispatchGate(t.Context(), *run); g != nil {
		t.Fatalf("%+v", g)
	}
	w.cfg.AgentTargets = config.Grants{}
	if g := w.srv.preDispatchGate(t.Context(), *run); g == nil || g.code != feedback.CodeNotGranted {
		t.Errorf("%+v", g)
	}
}

func TestDenyRun(t *testing.T) {
	w := newGrantWorld(t)
	calls := 0
	held := func() string {
		calls++
		_, out := w.do("tok-alice", "POST", fmt.Sprintf("/proxy/pay/v1/held/%d", calls), `{"amount":50}`)
		id, _ := out["run_id"].(string)
		if id == "" {
			t.Fatal(out)
		}
		return id
	}
	id := held()
	if code, _ := w.do("tok-alice", "POST", "/v1/runs/"+id+"/deny", ""); code != http.StatusForbidden {
		t.Errorf("an agent denies: %d", code)
	}
	if code, _ := w.do("", "POST", "/v1/runs/"+id+"/deny", ""); code != http.StatusUnauthorized {
		t.Errorf("a stranger denies: %d", code)
	}
	if code, _ := w.do("tok-op", "POST", "/v1/runs/"+id+"/deny", `{"actor":"someone else"}`); code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", code)
	}
	if code, _ := w.do("tok-op", "POST", "/v1/runs/run_missing/deny", ""); code != http.StatusNotFound {
		t.Errorf("missing run: %d", code)
	}
	if code, out := w.do("tok-op", "POST", "/v1/runs/"+id+"/deny", `{"reason":"wrong customer"}`); code != 200 || out["denied_by"] != "op" {
		t.Errorf("%d %v", code, out)
	}
	for _, verb := range []string{"deny", "approve"} {
		if code, _ := w.do("tok-op", "POST", "/v1/runs/"+id+"/"+verb, ""); code != http.StatusConflict {
			t.Errorf("%s after the denial: %d", verb, code)
		}
	}
	events, err := w.srv.store.ListEvents(t.Context(), id)
	if err != nil || !strings.Contains(events[len(events)-1].Summary, "Denied by op: wrong customer") {
		t.Errorf("%v %+v", err, events)
	}

	// One approval and one denial at the same moment: exactly one counts.
	for range 8 {
		id, before := held(), w.arrived()
		codes := make(chan int, 2)
		for _, verb := range []string{"approve", "deny"} {
			go func() {
				code, _ := w.do("tok-op", "POST", "/v1/runs/"+id+"/"+verb, "")
				codes <- code
			}()
		}
		a, b := <-codes, <-codes
		run, _ := w.srv.store.GetRunByID(t.Context(), id)
		if (a == 200) == (b == 200) || (run.State == "FAILED") != (w.arrived() == before) {
			t.Errorf("%d and %d, state %s, %d arrived", a, b, run.State, w.arrived()-before)
		}
	}
	if n := w.arrived(); n > 8 {
		t.Errorf("%d arrived", n)
	}
}

// Shadow sessions follow the same grants: to open one, to rehearse a call, and
// again when a steward promotes what the agent prepared.
func TestShadowFollowsTheGrants(t *testing.T) {
	w := newShadowWorld(t)
	w.cfg.AgentTargets = config.Grants{"agent": {"stripe"}}
	w.cfg.AgentApps = config.Grants{"agent": {"notify"}}
	for _, who := range []string{"other-agent", "operator"} {
		if r := w.do(who, "POST", "/v1/shadow/sessions", `{"app":"notify"}`); r.code != 403 {
			t.Errorf("%s opens a session: %d %s", who, r.code, r.raw)
		}
	}
	if r := w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"support"}`); r.code != 403 {
		t.Errorf("an app that is not granted: %d %s", r.code, r.raw)
	}
	verified := func(key string) string {
		id, _ := w.create("notify")
		w.want(w.refund(id, key, refund2), 200, "")
		w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
		return id
	}
	a, b := verified("grant-a"), verified("grant-b")
	w.cfg.AgentTargets["agent"] = nil
	if r := w.refund(a, "grant-c", refund2); r.code != 403 {
		t.Errorf("rehearsal without the grant: %d %s", r.code, r.raw)
	}
	if r := w.act("steward", a, "promote"); r.code != 403 || w.api.count() != 0 {
		t.Errorf("promotion without the target grant: %d %s", r.code, r.raw)
	}
	w.cfg.AgentTargets["agent"], w.cfg.AgentApps["agent"] = []string{"stripe"}, nil
	if r := w.act("steward", a, "promote"); r.code != 403 || w.api.count() != 0 {
		t.Errorf("promotion without the app grant: %d %s", r.code, r.raw)
	}
	w.cfg.AgentApps["agent"] = []string{"notify"}
	w.want(w.act("steward", b, "promote"), 200, shadow.StatePromoted)
	if w.api.count() != 1 {
		t.Errorf("%d refunds", w.api.count())
	}
}
