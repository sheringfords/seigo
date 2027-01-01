package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// Rules that stewards made, on live /proxy and /mcp traffic.

// liveWorld has two targets that agents may also call directly: bank, an MCP
// server, and mail, an HTTP API. Both belong to the app notify of the default
// tenant, and to the app acme of the tenant acme.
type liveWorld struct {
	*shadowWorld
	mail, bank atomic.Int32 // what arrived there
}

func newLiveWorld(t *testing.T, change ...func(*config.Config)) *liveWorld {
	w := &liveWorld{shadowWorld: newShadowWorld(t)}
	serve := func(n *atomic.Int32, answer string) string {
		s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			n.Add(1)
			rw.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(rw, answer)
		}))
		t.Cleanup(s.Close)
		return s.URL
	}
	w.cfg.Targets["mail"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: serve(&w.mail, `{"ok":true}`)}
	w.cfg.Targets["index"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: w.cfg.Targets["mail"].BaseURL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /search", "GET /search"}}
	w.cfg.Targets["bank"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: serve(&w.bank, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"tools":[]}}`),
		ToolEffects: map[string]string{"balance": "read_only"}, AgentFeedback: &config.AgentFeedbackConfig{Disclosure: config.DiscloseRuleID}}
	api := []config.ShadowAPI{{Target: "mail", Allow: []string{"POST /*"}, MaxCalls: 5}, {Target: "bank", Allow: []string{"POST /", "POST /mcp"}, MaxCalls: 5}, {Target: "index", Allow: []string{"POST /search"}, MaxCalls: 5}}
	w.cfg.Shadow.Apps["notify"] = config.ShadowApp{Stewards: []string{"steward"}, API: api}
	w.cfg.Shadow.Apps["acme"] = config.ShadowApp{Tenant: "acme", Stewards: []string{"foreign-steward"}, API: api}
	for _, f := range change {
		f(w.cfg)
	}
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.srv = New(w.opts)
	return w
}

func toolBody(tool, args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

func (w *liveWorld) tool(who, tool, args string) shadowReply {
	w.t.Helper()
	return w.do(who, "POST", "/mcp/bank", toolBody(tool, args), "Content-Type", "application/json")
}

func (w *liveWorld) post(who, path, body string, headers ...string) shadowReply {
	w.t.Helper()
	return w.do(who, "POST", "/proxy/mail"+path, body, append([]string{"Content-Type", "application/json"}, headers...)...)
}

// interveneAPI lets a steward step in on a call to the mail API, and makes a rule.
func (w *liveWorld) intervene(steward, app, intent, rule string) *shadow.Rule {
	w.t.Helper()
	d := &shadow.Disengagement{}
	w.into(w.do(steward, "POST", "/v1/shadow/disengagements", `{"app":"`+app+`","reason_code":"wrong_call","repro_payload":{"api_intents":[`+intent+`]}}`), 201, d)
	r := &shadow.Rule{}
	w.into(w.do(steward, "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", rule), 201, r)
	return r
}

func mailIntent(path, body string) string {
	b, _ := json.Marshal(body)
	return `{"target":"mail","method":"POST","path":"` + path + `","content_type":"application/json","body":` + string(b) + `}`
}

func toolIntent(tool, args string) string {
	b, _ := json.Marshal(toolBody(tool, args))
	return `{"target":"bank","method":"POST","path":"/","content_type":"application/json","body":` + string(b) + `}`
}

func (w *liveWorld) refused(r shadowReply, code string, status int) {
	w.t.Helper()
	if r.code != status || !strings.Contains(string(r.raw), code) {
		w.t.Fatalf("got %d %s, want %d %s", r.code, r.raw, status, code)
	}
}

type ruleSummary struct {
	shadow.Efficacy
	Lost int `json:"catches_not_counted"`
	Kept int `json:"catches_kept_per_rule"`
}

func (w *liveWorld) summary(who, app string) ruleSummary {
	w.t.Helper()
	w.srv.ruleCatches.Settle(context.Background())
	var s ruleSummary
	w.into(w.do(who, "GET", "/v1/shadow/rules/summary?app="+app, ""), 200, &s)
	return s
}

func (w *liveWorld) catches(who, rule string) []store.RuleCatch {
	w.t.Helper()
	w.srv.ruleCatches.Settle(context.Background())
	var out struct {
		Catches []store.RuleCatch `json:"catches"`
	}
	w.into(w.do(who, "GET", "/v1/shadow/rules/"+rule+"/catches", ""), 200, &out)
	return out.Catches
}

func TestLiveRuleOnMCP(t *testing.T) {
	w := newLiveWorld(t)
	w.want(w.tool("agent", "transfer", `{"amount":5000}`), 200, "")
	if w.bank.Load() != 1 {
		t.Fatal("the call did not arrive before there was a rule")
	}
	rule := w.intervene("steward", "notify", toolIntent("transfer", `{"amount":9000}`),
		`{"kind":"mcp_tool","mode":"observe","mcp_tool":{"target":"bank","tool":"transfer","args":[{"arg":"amount","op":"gt","value":1000}]}}`)
	if rule.Mode != "observe" || rule.Steward != "steward" || rule.DisengagementID == "" || rule.CreatedAt == "" || rule.MCP == nil {
		t.Fatalf("%+v", rule)
	}

	// observe: the call goes through, and only operators see that it matched.
	r := w.want(w.tool("agent", "transfer", `{"amount":5001}`), 200, "")
	if w.bank.Load() != 2 || strings.Contains(string(r.raw), rule.ID) {
		t.Fatalf("%d calls, %s", w.bank.Load(), r.raw)
	}
	if s := w.summary("operator", "notify"); s.Observed != 1 || s.Blocked != 0 || s.CatchCount != 1 || s.Observing != 1 || s.Enforcing != 0 || s.Lost != 0 {
		t.Fatalf("%+v", s)
	}
	if c := w.catches("operator", rule.ID); len(c) != 1 || c[0].Mode != "observe" || c[0].Surface != "mcp" || c[0].Principal != "agent" || !strings.HasPrefix(c[0].ID, "run_") {
		t.Fatalf("%+v", c)
	}

	// enforce: from the next call on.
	w.want(w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/mode", `{"mode":"enforce"}`), 200, "")
	for _, args := range []string{`{"amount":5002}`, `{}`, `{"amount":[1]}`, `{"amount":"70000"}`} {
		r := w.tool("agent", "transfer", args)
		w.refused(r, feedback.CodeRuleDenied, 403)
		if strings.Contains(string(r.raw), "1000") {
			t.Errorf("the answer holds the rule's text: %s", r.raw)
		}
		if !strings.Contains(string(r.raw), rule.ID) {
			t.Errorf("rule_disclosure is rule_id, but the answer has none: %s", r.raw)
		}
	}
	w.want(w.tool("agent", "transfer", `{"amount":10}`), 200, "")
	w.want(w.tool("agent", "balance", `{}`), 200, "")
	if n := w.bank.Load(); n != 4 {
		t.Fatalf("%d calls arrived", n)
	}
	// The same call again is the same refusal, and counts once.
	w.refused(w.tool("agent", "transfer", `{"amount":5002}`), feedback.CodeRuleDenied, 403)
	if s := w.summary("operator", "notify"); s.Blocked != 4 || s.Observed != 1 || s.Enforcing != 1 {
		t.Fatalf("%+v", s)
	}

	// A steward says that one was wrong. It counts once and sends nothing.
	catch := w.catches("operator", rule.ID)[0].ID
	for range 2 {
		var got shadow.Rule
		w.into(w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/false-rejects", `{"catch_id":"`+catch+`"}`), 200, &got)
		if got.Stats == nil || got.Stats.FalseRejects != 1 || got.Stats.CatchCount != 5 {
			t.Fatalf("%+v", got.Stats)
		}
	}
	if w.bank.Load() != 4 {
		t.Fatal("marking a false reject sent something")
	}
	if c := w.catches("operator", rule.ID); c[0].FalseBy != "steward" {
		t.Fatalf("%+v", c[0])
	}

	// Retired rules stop.
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	w.want(w.tool("agent", "transfer", `{"amount":5003}`), 200, "")
}

func TestLiveRuleOnProxy(t *testing.T) {
	w := newLiveWorld(t)
	rule := w.intervene("steward", "notify", mailIntent("/send", `{"to":"all","count":900}`), `{"kind":"api","api":{"where":["count > 100"]}}`)
	if rule.Mode != "enforce" {
		t.Fatalf("a rule without a mode is %q", rule.Mode)
	}
	w.want(w.post("agent", "/send", `{"count":5}`), 200, "")
	for path, body := range map[string]string{"/send": `{"count":101}`, "/SEND/": `{"count":102}`, "/send?count=500": `{"n":1}`} {
		w.refused(w.post("agent", path, body), feedback.CodeRuleDenied, 403)
	}
	r := w.do("agent", "POST", "/proxy/mail/send", "count=5000", "Content-Type", "application/x-www-form-urlencoded")
	w.refused(r, feedback.CodeRuleDenied, 403)
	if strings.Contains(string(r.raw), rule.ID) {
		t.Errorf("the target discloses the kind only, but the answer names the rule: %s", r.raw)
	}
	if w.mail.Load() != 1 {
		t.Fatalf("%d calls arrived", w.mail.Load())
	}
	// Reads that are forwarded without a run.
	w.intervene("steward", "notify", strings.Replace(mailIntent("/search", `{"q":"x"}`), "mail", "index", 1), `{"kind":"api"}`)
	w.refused(w.do("agent", "POST", "/proxy/index/search", `{"q":"y"}`, "Content-Type", "application/json"), feedback.CodeRuleDenied, 403)
	w.want(w.do("agent", "GET", "/proxy/index/search", ""), 200, "")
	if w.mail.Load() != 2 {
		t.Fatalf("%d calls arrived", w.mail.Load())
	}
	if s := w.summary("operator", "notify"); s.Blocked != 5 || s.Interventions != 2 || s.Promotions != 0 || s.Per100 != nil {
		t.Fatalf("%+v", s)
	}
}

func TestLiveRuleOnReadOnlyTool(t *testing.T) {
	w := newLiveWorld(t)
	w.want(w.tool("agent", "balance", `{"account":"ceo"}`), 200, "")
	w.intervene("steward", "notify", toolIntent("balance", `{"account":"ceo"}`), `{"kind":"mcp_tool","mcp_tool":{"target":"bank","tool":"balance","args":[{"arg":"account","op":"eq","value":"ceo"}]}}`)
	w.refused(w.tool("agent", "balance", `{"account":"ceo"}`), feedback.CodeRuleDenied, 403)
	w.want(w.tool("agent", "balance", `{"account":"me"}`), 200, "")
	w.want(w.do("agent", "POST", "/mcp/bank", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), 200, "")
	if w.bank.Load() != 3 {
		t.Fatalf("%d calls arrived", w.bank.Load())
	}
}

func TestLiveRulesStayInTheirTenant(t *testing.T) {
	w := newLiveWorld(t)
	spec := `{"kind":"mcp_tool","mcp_tool":{"target":"bank","tool":"transfer"}}`
	mine := w.intervene("steward", "notify", toolIntent("transfer", `{"amount":1}`), spec)
	w.want(w.tool("foreign-agent", "transfer", `{"amount":2}`), 200, "")
	w.refused(w.tool("agent", "transfer", `{"amount":2}`), feedback.CodeRuleDenied, 403)

	// The other tenant can neither see it nor touch it, whatever its role.
	for _, call := range [][3]string{{"POST", "/mode", `{"mode":"observe"}`}, {"DELETE", "", ""}, {"GET", "/catches", ""}, {"POST", "/false-rejects", `{"catch_id":"x"}`}} {
		if r := w.do("foreign-steward", call[0], "/v1/shadow/rules/"+mine.ID+call[1], call[2]); r.code != 404 {
			t.Errorf("%s %s: %d %s", call[0], call[1], r.code, r.raw)
		}
	}
	if r := w.do("foreign-steward", "GET", "/v1/shadow/rules/summary?app=notify", ""); r.code != 404 {
		t.Errorf("another tenant's summary: %d %s", r.code, r.raw)
	}
	theirs := w.intervene("foreign-steward", "acme", toolIntent("transfer", `{"amount":1}`), spec)
	w.refused(w.tool("foreign-agent", "transfer", `{"amount":3}`), feedback.CodeRuleDenied, 403)
	if a, b := w.summary("steward", "notify"), w.summary("foreign-steward", "acme"); a.Blocked != 1 || b.Blocked != 1 {
		t.Errorf("counted %d and %d", a.Blocked, b.Blocked)
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+mine.ID, ""), 200, "")
	w.want(w.tool("agent", "transfer", `{"amount":4}`), 200, "")
	w.refused(w.tool("foreign-agent", "transfer", `{"amount":4}`), feedback.CodeRuleDenied, 403)
	_ = theirs
}

func TestOnlyStewardsChangeRules(t *testing.T) {
	w := newLiveWorld(t)
	rule := w.intervene("steward", "notify", toolIntent("transfer", `{"amount":1}`), `{"kind":"mcp_tool"}`)
	w.refused(w.tool("agent", "transfer", `{"amount":2}`), feedback.CodeRuleDenied, 403)
	catch := w.catches("operator", rule.ID)[0].ID
	for _, who := range []string{"", "agent", "operator"} {
		for _, call := range [][3]string{{"POST", "/mode", `{"mode":"observe"}`}, {"DELETE", "", ""}, {"POST", "/false-rejects", `{"catch_id":"` + catch + `"}`}} {
			if r := w.do(who, call[0], "/v1/shadow/rules/"+rule.ID+call[1], call[2]); r.code != 401 && r.code != 403 {
				t.Errorf("%q %s: %d %s", who, call[1], r.code, r.raw)
			}
		}
	}
	for _, path := range []string{"/" + rule.ID + "/catches", "/summary?app=notify"} {
		if r := w.do("agent", "GET", "/v1/shadow/rules"+path, ""); r.code != 403 {
			t.Errorf("an agent read %s: %d", path, r.code)
		}
	}
	for _, body := range []string{`{"mode":"off"}`, `{"mode":""}`, `{}`, `{"mode":"observe","x":1}`} {
		if r := w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/mode", body); r.code != 400 {
			t.Errorf("%s: %d %s", body, r.code, r.raw)
		}
	}
	if r := w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/false-rejects", `{"catch_id":"none"}`); r.code != 404 {
		t.Errorf("an unknown catch: %d", r.code)
	}
	// A replay rule judges a whole answer, so it cannot only watch.
	if r := w.do("steward", "POST", "/v1/shadow/disengagements/"+rule.DisengagementID+"/rule", `{"kind":"replay","mode":"observe"}`); r.code != 400 || !strings.Contains(string(r.raw), "cannot be observed") {
		t.Errorf("%d %s", r.code, r.raw)
	}
	// Making the same rule again, to observe, does not weaken it.
	w.want(w.do("steward", "POST", "/v1/shadow/disengagements/"+rule.DisengagementID+"/rule", `{"kind":"mcp_tool","mode":"observe"}`), 201, "")
	w.refused(w.tool("agent", "transfer", `{"amount":3}`), feedback.CodeRuleDenied, 403)
	if w.bank.Load() != 0 {
		t.Fatal("a call arrived")
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	if r := w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/mode", `{"mode":"enforce"}`); r.code != 409 {
		t.Errorf("the mode of a retired rule: %d %s", r.code, r.raw)
	}
}

// Rules never allow: what the policy denies or holds stays so.
func TestLiveRulesOnlyTighten(t *testing.T) {
	w := newLiveWorld(t, func(c *config.Config) {
		b := c.Targets["bank"]
		b.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 5000"}, RequireApprovalIf: []string{"amount > 100"}}
		c.Targets["bank"] = b
	})
	w.intervene("steward", "notify", toolIntent("transfer", `{"amount":1}`), `{"kind":"mcp_tool","mode":"observe"}`)
	w.refused(w.tool("agent", "transfer", `{"amount":6000}`), feedback.CodePolicyDenied, 403)
	if r := w.tool("agent", "transfer", `{"amount":200}`); r.code != 202 && !strings.Contains(string(r.raw), "approval") {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	if w.bank.Load() != 0 {
		t.Fatal("a call arrived")
	}
}

// A rule also stops a call that waited for an approval, and one that is sent
// again.
func TestLiveRuleAtApproval(t *testing.T) {
	w := newLiveWorld(t, func(c *config.Config) {
		b := c.Targets["bank"]
		b.RequireApproval = true
		c.Targets["bank"] = b
	})
	held := w.tool("agent", "transfer", `{"amount":7}`)
	var body struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(held.raw, &body); err != nil || body.RunID == "" {
		t.Fatalf("%d %s", held.code, held.raw)
	}
	// The steward steps in on another run, which is denied and becomes the rule.
	other := w.tool("agent", "transfer", `{"amount":8}`)
	var second struct {
		RunID string `json:"run_id"`
	}
	_ = json.Unmarshal(other.raw, &second)
	d := w.disengage(`{"app":"notify","run_id":"` + second.RunID + `","reason_code":"not_this_account"}`)
	rule := w.rule(d, `{"kind":"mcp_tool"}`)
	if rule.MCP == nil || rule.MCP.Target != "bank" || rule.MCP.Tool != "transfer" || rule.SourceRunID != second.RunID {
		t.Fatalf("%+v", rule)
	}
	r := w.do("operator", "POST", "/v1/runs/"+body.RunID+"/approve", "")
	w.refused(r, feedback.CodeRuleDenied, 403)
	run, err := w.opts.Store.GetRunByID(context.Background(), body.RunID)
	if err != nil || run.State != store.StateAwaitingApproval || w.bank.Load() != 0 {
		t.Fatalf("%s %v, %d calls", run.State, err, w.bank.Load())
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	w.want(w.do("operator", "POST", "/v1/runs/"+body.RunID+"/approve", ""), 200, "")
	if w.bank.Load() != 1 {
		t.Fatal("the approved call did not arrive")
	}
}

// flakyRules is a store whose rules can become unreadable.
type flakyRules struct {
	store.ShadowStore
	down atomic.Bool
}

func (f *flakyRules) ListActiveShadowRules(ctx context.Context, tenant string) ([]store.ShadowRecord, error) {
	if f.down.Load() {
		return nil, errors.New("connection lost")
	}
	return f.ShadowStore.ListActiveShadowRules(ctx, tenant)
}

func (f *flakyRules) RecordRuleCatch(ctx context.Context, c store.RuleCatch, keep int) error {
	if f.down.Load() {
		return errors.New("connection lost")
	}
	return f.ShadowStore.RecordRuleCatch(ctx, c, keep)
}

func TestLiveRulesUnreadable(t *testing.T) {
	w := newLiveWorld(t)
	flaky := &flakyRules{ShadowStore: w.opts.Store.(store.ShadowStore)}
	w.srv.rules.Store = flaky
	flaky.down.Store(true)
	for _, r := range []shadowReply{w.tool("agent", "transfer", `{"amount":1}`), w.tool("agent", "balance", `{}`), w.post("agent", "/send", `{}`), w.do("agent", "GET", "/proxy/mail/x", "")} {
		w.refused(r, feedback.CodeRulesUnavailable, 503)
		if strings.Contains(string(r.raw), "connection lost") {
			t.Errorf("the answer tells the cause: %s", r.raw)
		}
	}
	if w.bank.Load()+w.mail.Load() != 0 {
		t.Fatal("a call went out although nobody could read the rules")
	}
	// The same calls go through once the rules can be read.
	flaky.down.Store(false)
	w.want(w.tool("agent", "transfer", `{"amount":1}`), 200, "")
	w.want(w.post("agent", "/send", `{}`), 200, "")
	if w.bank.Load() != 1 || w.mail.Load() != 1 {
		t.Fatalf("%d and %d calls", w.bank.Load(), w.mail.Load())
	}
}

// The threshold of a rule stays what the steward wrote, from the request over the
// database to a server that starts later. A float64 has none of these numbers.
func TestLiveRuleNumbersAreExact(t *testing.T) {
	w := newLiveWorld(t)
	call := func(key, amount string) shadowReply {
		return w.do("agent", "POST", "/mcp/bank", toolBody("transfer", `{"amount":`+amount+`}`), "Content-Type", "application/json", "X-Seigo-Key", key)
	}
	seen := map[string]string{}
	for i, c := range []struct{ threshold, below string }{{"0.10000000000000001", "0.1"}, {"0.1", "0.09999999999999999999"}, {"9007199254740993", `"9007199254740992"`}, {"9007199254740992", `"9007199254740991"`}} {
		request := `{"kind":"mcp_tool","mcp_tool":{"target":"bank","tool":"transfer","args":[{"arg":"amount","op":"eq","value":` + c.threshold + `}]}}`
		rule := w.intervene("steward", "notify", toolIntent("transfer", `{"amount":"`+c.threshold+`"}`), request)
		if other := seen[rule.ID]; other != "" {
			t.Fatalf("%s and %s are one rule", c.threshold, other)
		}
		seen[rule.ID] = c.threshold
		listed := w.want(w.do("operator", "GET", "/v1/shadow/rules?app=notify", ""), 200, "")
		if !strings.Contains(string(listed.raw), `"value":`+c.threshold+`}`) {
			t.Errorf("%s is not in the list: %s", c.threshold, listed.raw)
		}
		w.srv = New(w.opts) // reads the rules from the database
		sent := w.bank.Load()
		// As a text, because a request with the bare number 2^53+1 is not accepted.
		w.refused(call(fmt.Sprint("at", i), `"`+c.threshold+`"`), feedback.CodeRuleDenied, 403)
		w.want(call(fmt.Sprint("below", i), c.below), 200, "")
		if n := w.bank.Load(); n != sent+1 {
			t.Errorf("%s: %d calls arrived, want one", c.threshold, n-sent)
		}
		w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	}
	// Two thresholds of one intervention that a float64 cannot tell apart are two rules.
	d := &shadow.Disengagement{}
	w.into(w.do("steward", "POST", "/v1/shadow/disengagements", `{"app":"notify","reason_code":"wrong_call","repro_payload":{"api_intents":[`+toolIntent("transfer", `{"amount":5}`)+`]}}`), 201, d)
	ids := map[string]bool{}
	for _, n := range []string{"0.1", "0.10000000000000001", "0.10000000000000001", "1e-1"} {
		r := &shadow.Rule{}
		w.into(w.do("steward", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", `{"kind":"mcp_tool","mcp_tool":{"target":"bank","tool":"transfer","args":[{"arg":"amount","op":"gt","value":`+n+`}]}}`), 201, r)
		ids[r.ID] = true
	}
	if len(ids) != 2 {
		t.Errorf("%d rules, want 2", len(ids))
	}
}

// A rule that appears between admission and dispatch still holds, and one that
// refuses a call that is sent again leaves its outcome unknown.
func TestLiveRuleBeforeDispatch(t *testing.T) {
	w := newLiveWorld(t)
	w.srv.testHookBeforeExecGuards = func(store.RunRecord) {
		w.srv.testHookBeforeExecGuards = nil
		w.intervene("steward", "notify", mailIntent("/send", `{}`), `{"kind":"api"}`)
	}
	w.refused(w.post("agent", "/send", `{"n":1}`), feedback.CodeRuleDenied, 403)
	if w.mail.Load() != 0 {
		t.Fatal("the call went out")
	}
}

// Taking an app out of the configuration retires none of its rules.
func TestLiveRulesOutliveTheirApp(t *testing.T) {
	for name, forget := range map[string]func(*config.Config){
		"the app":  func(c *config.Config) { delete(c.Shadow.Apps, "notify") },
		"all apps": func(c *config.Config) { c.Shadow = nil },
	} {
		t.Run(name, func(t *testing.T) {
			w := newLiveWorld(t)
			w.intervene("steward", "notify", toolIntent("transfer", `{}`), `{"kind":"mcp_tool"}`)
			rule := w.intervene("steward", "notify", mailIntent("/send", `{}`), `{"kind":"api"}`)
			kept := w.cfg.Shadow
			apps := map[string]config.ShadowApp{}
			for k, v := range kept.Apps {
				apps[k] = v
			}
			forget(w.cfg)
			w.srv = New(w.opts) // the restart
			w.refused(w.tool("agent", "transfer", `{"amount":1}`), feedback.CodeRuleDenied, 403)
			w.refused(w.post("agent", "/send", `{"n":1}`), feedback.CodeRuleDenied, 403)
			w.want(w.tool("foreign-agent", "transfer", `{"amount":1}`), 200, "") // no rule of its tenant
			if w.bank.Load() != 1 || w.mail.Load() != 0 {
				t.Fatalf("%d and %d calls arrived", w.bank.Load(), w.mail.Load())
			}
			// Only a steward ends it, for which the app must be back.
			if r := w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""); r.code == 200 {
				t.Fatalf("retired without an app that names its stewards: %s", r.raw)
			}
			kept.Apps = apps
			w.cfg.Shadow = kept
			w.srv = New(w.opts)
			w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
			w.want(w.post("agent", "/send", `{"n":2}`), 200, "")
		})
	}
}

// Two apps of a tenant share a target. What a steward of one forbids there, a
// promotion of the other cannot send either.
func TestPromotionObeysTheRulesOfEveryApp(t *testing.T) {
	w := newLiveWorld(t, func(c *config.Config) { c.Shadow.Apps["notify2"] = c.Shadow.Apps["notify"] })
	verified := func(n int) string {
		t.Helper()
		id, _ := w.create("notify")
		w.want(w.do("agent", "POST", "/v1/shadow/sessions/"+id+"/api/mail/send", fmt.Sprintf(`{"n":%d}`, n), "Content-Type", "application/json"), 200, "")
		w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
		return id
	}
	arrived := func(want int32) {
		t.Helper()
		if n := w.mail.Load(); n != want {
			t.Fatalf("%d calls arrived, want %d", n, want)
		}
	}
	forbid := func(mode string) *shadow.Rule {
		return w.intervene("steward", "notify2", mailIntent("/send", `{}`), `{"kind":"api","mode":"`+mode+`"}`)
	}
	retire := func(r *shadow.Rule) {
		t.Helper()
		w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+r.ID, ""), 200, "")
	}
	first, second, third := verified(1), verified(2), verified(3)

	// Neither another tenant's rule nor one about a target that the app does not
	// use makes the verification stale.
	w.intervene("foreign-steward", "acme", mailIntent("/send", `{}`), `{"kind":"api"}`)
	w.want(w.act("steward", first, "promote"), 200, shadow.StatePromoted)
	arrived(1)

	// A rule that is newer than the verification: nothing starts.
	rule := forbid("enforce")
	if r := w.act("steward", second, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	w.rejected("agent", second, rule.ID)
	w.refused(w.post("agent", "/send", `{"n":9}`), feedback.CodeRuleDenied, 403)
	retire(rule)

	// One that appears after the promotion started: the call is not sent, and the
	// promotion can go on once the rule is gone.
	w.want(w.act("agent", second, "verify"), 200, shadow.StateVerified)
	w.srv.shadow.TestCrash = func(stage string) bool {
		if stage == "before-api" && rule == nil {
			rule = forbid("enforce")
		}
		return false
	}
	rule = nil
	if r := w.act("steward", second, "promote"); r.code == 200 {
		t.Fatalf("%s", r.raw)
	}
	arrived(1)
	retire(rule)
	w.want(w.act("steward", second, "promote"), 200, shadow.StatePromoted)
	arrived(2)

	// An observed one lets it pass and says so.
	rule = forbid("observe")
	r := w.want(w.act("agent", third, "verify"), 200, shadow.StateVerified)
	if o := r.Sess.Report.Observed; len(o) != 1 || !strings.Contains(o[0], rule.ID) {
		t.Fatalf("observed %q", o)
	}
	w.want(w.act("steward", third, "promote"), 200, shadow.StatePromoted)
	arrived(3)
	if s := w.summary("operator", "notify2"); s.Observed != 1 || s.Kept != 1000 { // the session, once
		t.Fatalf("%+v", s)
	}
	s := w.summary("operator", "notify")
	if s.Promotions != 3 || s.Interventions != 0 || s.Per100 == nil || *s.Per100 != 0 || len(s.Months) != 1 {
		t.Fatalf("%+v", s)
	}
}

// The live gate itself makes no exception for a call that a promotion sends.
func TestDispatchOfAPromotionObeysEveryRule(t *testing.T) {
	w := newLiveWorld(t, func(c *config.Config) { c.Shadow.Apps["notify2"] = c.Shadow.Apps["notify"] })
	w.intervene("steward", "notify2", mailIntent("/send", `{}`), `{"kind":"api"}`)
	enrolled, err := w.srv.currentEnrollment(t.Context(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, key string) string {
		return w.srv.dispatchShadowIntent(shadow.WithOrigin(t.Context(), shadow.Origin{Session: "s"}), "agent", "default", enrolled,
			shadow.Intent{Seq: 1, Target: "mail", Method: "POST", Path: path, ContentType: "application/json", Body: `{}`, Key: key}).Outcome
	}
	if got := send("/send", "k1"); got == shadow.OutcomeSucceeded || w.mail.Load() != 0 {
		t.Fatalf("%s, %d calls", got, w.mail.Load())
	}
	if got := send("/other", "k2"); got != shadow.OutcomeSucceeded || w.mail.Load() != 1 {
		t.Fatalf("%s, %d calls", got, w.mail.Load())
	}
}

// In a session the same mcp_tool rule rejects, or in observe mode only says so.
func TestMCPRuleInShadow(t *testing.T) {
	w := newLiveWorld(t)
	rule := w.intervene("steward", "notify", toolIntent("transfer", `{"amount":9}`), `{"kind":"mcp_tool","mode":"observe"}`)
	session := func(amount int) string {
		id, _ := w.create("notify")
		w.want(w.do("agent", "POST", "/v1/shadow/sessions/"+id+"/api/bank/mcp", toolBody("transfer", fmt.Sprintf(`{"amount":%d}`, amount)), "Content-Type", "application/json"), 200, "")
		return id
	}
	r := w.want(w.act("agent", session(1), "verify"), 200, shadow.StateVerified)
	if o := r.Sess.Report.Observed; len(o) != 1 || !strings.Contains(o[0], rule.ID) {
		t.Fatalf("observed %q", o)
	}
	w.want(w.do("steward", "POST", "/v1/shadow/rules/"+rule.ID+"/mode", `{"mode":"enforce"}`), 200, "")
	w.rejected("agent", session(2), rule.ID)
	if s := w.summary("operator", "notify"); s.Observed != 1 || s.Blocked != 1 {
		t.Fatalf("%+v", s)
	}
}

// A slow store delays the counters, not the calls.
func TestRuleCountersNeverDelayACall(t *testing.T) {
	w := newLiveWorld(t)
	w.intervene("steward", "notify", toolIntent("transfer", `{}`), `{"kind":"mcp_tool","mode":"observe"}`)
	release := make(chan struct{})
	w.srv.ruleCatches.Add(0, func(context.Context) error { <-release; return nil })
	for i := range 5 {
		w.want(w.tool("agent", "transfer", fmt.Sprintf(`{"amount":%d}`, i)), 200, "")
	}
	close(release)
	if s := w.summary("operator", "notify"); s.Observed != 5 {
		t.Fatalf("%+v", s)
	}
}

// A call with an unknown outcome is not sent again against a rule, and its
// outcome stays unknown.
func TestLiveRuleBeforeRetry(t *testing.T) {
	var arrived atomic.Int32
	lost := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == 1 {
			panic(http.ErrAbortHandler) // the answer is lost
		}
		_, _ = io.WriteString(rw, `{}`)
	}))
	t.Cleanup(lost.Close)
	w := newLiveWorld(t, func(c *config.Config) {
		c.Targets["mail"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: lost.URL, Effect: "idempotent", AllowTools: []string{}, DedupeRetention: "24h"}
	})
	first := w.post("agent", "/send", `{"n":1}`)
	if first.code == 200 || arrived.Load() != 1 {
		t.Fatalf("%d %s", first.code, first.raw)
	}
	rule := w.intervene("steward", "notify", mailIntent("/send", `{}`), `{"kind":"api"}`)
	w.refused(w.post("agent", "/send", `{"n":1}`), feedback.CodeRuleDenied, 403)
	runs, err := w.opts.Store.ListRuns(context.Background(), 10)
	if err != nil || len(runs) != 1 || runs[0].State != store.StateUncertain || arrived.Load() != 1 {
		t.Fatalf("%+v %v, %d calls", runs, err, arrived.Load())
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	w.want(w.post("agent", "/send", `{"n":1}`), 200, "")
}

// The rules can become unreadable between admission and dispatch. The call then
// ends, and the caller is not told to try it again for ever.
func TestLiveRulesLostAtDispatch(t *testing.T) {
	w := newLiveWorld(t)
	flaky := &flakyRules{ShadowStore: w.opts.Store.(store.ShadowStore)}
	w.srv.rules.Store = flaky
	w.srv.testHookBeforeExecGuards = func(store.RunRecord) { flaky.down.Store(true) }
	w.refused(w.post("agent", "/send", `{"n":1}`), feedback.CodeRulesLost, 503)
	flaky.down.Store(false)
	r := w.post("agent", "/send", `{"n":1}`)
	if !strings.Contains(string(r.raw), feedback.CodeRulesLost) || w.mail.Load() != 0 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
}
