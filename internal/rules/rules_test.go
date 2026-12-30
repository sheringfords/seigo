package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

func toolCall(tool, args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + args + `}}`
}

func TestMCPRuleMatch(t *testing.T) {
	rule := func(args string) MCPRule {
		r := MCPRule{Target: "bank", Tool: "transfer"}
		if err := json.Unmarshal([]byte(args), &r.Args); err != nil {
			t.Fatal(err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	amount := rule(`[{"arg":"amount","op":"gt","value":1000}]`)
	both := rule(`[{"arg":"amount","op":"gte","value":10},{"arg":"to.country","op":"eq","value":"XX"}]`)
	iban := rule(`[{"arg":"iban","op":"prefix","value":"DE"}]`)
	memo := rule(`[{"arg":"memo","op":"regex","value":"(?i)^test"}]`)
	dry := rule(`[{"arg":"dry_run","op":"ne","value":true}]`)
	big := rule(`[{"arg":"id","op":"eq","value":9007199254740993}]`)
	every := rule(`[]`)
	for _, c := range []struct {
		name string
		rule MCPRule
		body string
		want bool
	}{
		{"above", amount, toolCall("transfer", `{"amount":1001}`), true},
		{"at the limit", amount, toolCall("transfer", `{"amount":1000}`), false},
		{"another tool", amount, toolCall("balance", `{"amount":1001}`), false},
		{"tool in capitals", amount, toolCall("Transfer", `{"amount":1001}`), true},
		{"tool with a space", amount, toolCall("transfer ", `{"amount":1001}`), true},
		{"number as text", amount, toolCall("transfer", `{"amount":"5000"}`), true},
		{"exponent", amount, toolCall("transfer", `{"amount":1e9}`), true},
		{"missing", amount, toolCall("transfer", `{}`), true},
		{"null", amount, toolCall("transfer", `{"amount":null}`), true},
		{"boolean for a number", amount, toolCall("transfer", `{"amount":true}`), true},
		{"list for a number", amount, toolCall("transfer", `{"amount":[1]}`), true},
		{"no arguments", amount, `{"method":"tools/call","params":{"name":"transfer"}}`, true},
		{"arguments are a list", amount, toolCall("transfer", `[1]`), true},
		{"arguments are a text", amount, toolCall("transfer", `"{}"`), true},
		{"amount twice", amount, toolCall("transfer", `{"amount":1,"amount":5000}`), true},
		{"amount in two cases", amount, toolCall("transfer", `{"amount":1,"Amount":5000}`), true},
		{"broken", amount, `{"method":"tools/call","params":{"name":"transfer","arguments":{"amount":1}`, true},
		{"nested too deeply", amount, strings.Repeat("[", 1<<16) + strings.Repeat("]", 1<<16), true},
		{"byte order mark", amount, "\ufeff" + toolCall("transfer", `{"amount":1}`), true},
		{"compressed", amount, "\x1f\x8b\x08", true},
		{"method in capitals", amount, `{"METHOD":"Tools/Call","Params":{"Name":"transfer","Arguments":{"amount":5000}}}`, true},
		{"batch hides it", amount, `[` + toolCall("balance", `{}`) + `,` + toolCall("transfer", `{"amount":5000}`) + `]`, true},
		{"batch without it", amount, `[` + toolCall("balance", `{}`) + `,` + toolCall("transfer", `{"amount":5}`) + `]`, false},
		{"discovery", every, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, false},
		{"no name", every, `{"method":"tools/call","params":{}}`, true},
		{"every call", every, toolCall("transfer", `{}`), true},
		{"all hold", both, toolCall("transfer", `{"amount":10,"to":{"country":"XX"}}`), true},
		{"one does not", both, toolCall("transfer", `{"amount":10,"to":{"country":"DE"}}`), false},
		{"one does not, one is missing", both, toolCall("transfer", `{"to":{"country":"DE"}}`), false},
		{"path into a text", both, toolCall("transfer", `{"amount":10,"to":"XX"}`), true},
		{"prefix", iban, toolCall("transfer", `{"iban":"DE12"}`), true},
		{"other prefix", iban, toolCall("transfer", `{"iban":"FR12"}`), false},
		{"number for a text", iban, toolCall("transfer", `{"iban":12}`), true},
		{"regex", memo, toolCall("transfer", `{"memo":"TEST 1"}`), true},
		{"other text", memo, toolCall("transfer", `{"memo":"rent"}`), false},
		{"ne", dry, toolCall("transfer", `{"dry_run":false}`), true},
		{"not ne", dry, toolCall("transfer", `{"dry_run":true}`), false},
		{"ne with a text", dry, toolCall("transfer", `{"dry_run":"true"}`), true},
		{"above 2^53", big, toolCall("transfer", `{"id":9007199254740993}`), true},
		{"its neighbour", big, toolCall("transfer", `{"id":9007199254740992}`), false},
		{"empty", every, "", false},
	} {
		if got := c.rule.Match(Call{Target: "bank", Method: "POST", Path: "/", Body: c.body}); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	if every.Match(Call{Target: "other", Body: toolCall("transfer", `{}`)}) {
		t.Error("the rule matched another target")
	}
	// What was not decided is no proof that the rule covers a case.
	if ok, err := amount.Decide(Call{Target: "bank", Body: toolCall("transfer", `{}`)}, false); ok || err != nil {
		t.Errorf("undecided: %v %v", ok, err)
	}
	// A predicate from a newer version forbids.
	if !(MCPRule{Target: "bank", Tool: "transfer", Args: []ArgPredicate{{"amount", "near", ArgValue{json.Number("1")}}}}).Match(Call{Target: "bank", Body: toolCall("transfer", `{"amount":9}`)}) {
		t.Error("an unknown operator lets the call through")
	}
}

// Whatever decodes a rule keeps the digits of its numbers, and writes them again.
func TestRuleNumbersAreExact(t *testing.T) {
	const fine, large = "0.10000000000000001", "9007199254740993"
	for written, want := range map[string]string{fine: fine, large: large, "1e3": "1000", "50.0": "50", "-0.0": "0", `"0.10"`: `"0.10"`, "true": "true"} {
		var p ArgPredicate
		if err := json.Unmarshal([]byte(`{"arg":"a","op":"eq","value":`+written+`}`), &p); err != nil {
			t.Fatal(err)
		}
		if raw, err := json.Marshal(p); err != nil || string(raw) != `{"arg":"a","op":"eq","value":`+want+`}` {
			t.Errorf("%s: %s %v", written, raw, err)
		}
	}
	if err := json.Unmarshal([]byte(`{"arg":"a","op":"eq","value":1e999}`), &ArgPredicate{}); err == nil {
		t.Error("a number that is out of range was read")
	}

	for threshold, neighbour := range map[string]string{fine: "0.1", large: "9007199254740992"} {
		stored := store.ShadowRecord{Tenant: "a", ID: "r", Mode: ModeEnforce, JSON: `{"tenant":"a","id":"r","kind":"mcp_tool","mcp_tool":{"target":"bank","tool":"transfer","args":[{"arg":"amount","op":"eq","value":` + threshold + `}]}}`}
		e := &Engine{Store: &fakeStore{rows: []store.ShadowRecord{stored}}}
		for amount, denied := range map[string]bool{threshold: true, neighbour: false} {
			v, err := e.Judge(t.Context(), "a", Call{Target: "bank", Body: toolCall("transfer", `{"amount":`+amount+`}`)})
			if err != nil || (v.Denied != nil) != denied {
				t.Errorf("a rule for %s and a call with %s: %+v %v", threshold, amount, v.Denied, err)
			}
		}
	}
}

func TestMCPRuleCheck(t *testing.T) {
	for _, bad := range []string{`{"tool":"x"}`, `{"target":"t"}`, `{"target":"t","tool":" "}`,
		`{"target":"t","tool":"x","args":[{"arg":"","op":"eq","value":1}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a..b","op":"eq","value":1}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"like","value":"x"}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"gt","value":"5"}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"prefix","value":""}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"regex","value":"("}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"eq","value":null}]}`,
		`{"target":"t","tool":"x","args":[{"arg":"a","op":"eq","value":{"b":1}}]}`} {
		var r MCPRule
		if err := json.Unmarshal([]byte(bad), &r); err != nil {
			t.Fatal(err)
		}
		if r.Check() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestAPIRuleReadsForms(t *testing.T) {
	r := APIRule{Target: "pay", Method: "POST", Path: "/refunds", Where: []string{"amount > 1000"}}
	for body, want := range map[string]bool{"amount=5000": true, "amount=5": false, "note=x": true, "amount=5&amount=5000": true} {
		if got := r.Match(Call{Target: "pay", Method: "POST", Path: "/refunds", ContentType: "application/x-www-form-urlencoded", Body: body}); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// fakeStore answers for every tenant what it was given, also rows of others.
type fakeStore struct {
	rows []store.ShadowRecord
	err  error
}

func (f *fakeStore) ListActiveShadowRules(context.Context, string) ([]store.ShadowRecord, error) {
	return f.rows, f.err
}
func (f *fakeStore) RecordRuleCatch(context.Context, store.RuleCatch, int) error { return nil }

func row(t *testing.T, tenant, app, id, mode string, r Rule) store.ShadowRecord {
	t.Helper()
	r.Tenant, r.App, r.ID, r.ReasonCode = tenant, app, id, "test"
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return store.ShadowRecord{Tenant: tenant, App: app, ID: id, Mode: mode, JSON: string(raw)}
}

func TestEngine(t *testing.T) {
	ctx := context.Background()
	transfer := Rule{Kind: KindMCPTool, MCP: &MCPRule{Target: "bank", Tool: "transfer"}}
	call := Call{Target: "bank", Method: "POST", Path: "/", Body: toolCall("transfer", `{}`)}
	judge := func(tenant string, rows ...store.ShadowRecord) Verdict {
		t.Helper()
		v, err := (&Engine{Store: &fakeStore{rows: rows}}).Judge(ctx, tenant, call)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := judge("a", row(t, "a", "x", "1", ModeEnforce, transfer)); v.Denied == nil || v.Denied.ID != "1" || len(v.Matched) != 1 {
		t.Errorf("enforce: %+v", v)
	}
	if v := judge("a", row(t, "a", "x", "1", ModeObserve, transfer)); v.Denied != nil || len(v.Matched) != 1 {
		t.Errorf("observe: %+v", v)
	}
	// An observed rule never hides an enforced one, in either order.
	for _, modes := range [][2]string{{ModeObserve, ModeEnforce}, {ModeEnforce, ModeObserve}} {
		if v := judge("a", row(t, "a", "x", "1", modes[0], transfer), row(t, "a", "x", "2", modes[1], transfer)); v.Denied == nil || len(v.Matched) != 2 {
			t.Errorf("%v: %+v", modes, v)
		}
	}
	// Only the exact word observe takes the refusal away.
	for _, mode := range []string{"", "Observe", "off"} {
		if v := judge("a", row(t, "a", "x", "1", mode, transfer)); v.Denied == nil {
			t.Errorf("mode %q does not refuse", mode)
		}
	}
	// Even a store that mixed tenants up would not make a rule match.
	if v := judge("b", row(t, "a", "x", "1", ModeEnforce, transfer)); v.Denied != nil || len(v.Matched) != 0 {
		t.Errorf("another tenant's rule: %+v", v)
	}
	// Every app of the tenant counts.
	if v := judge("a", row(t, "a", "x", "1", ModeObserve, transfer), row(t, "a", "y", "2", ModeEnforce, transfer)); v.Denied == nil || v.Denied.App != "y" || len(v.Matched) != 2 {
		t.Errorf("rules of two apps: %+v", v)
	}
	// SQL and replay rules are not about calls.
	if v := judge("a", row(t, "a", "x", "1", ModeEnforce, Rule{Kind: KindSQL})); v.Denied != nil {
		t.Errorf("an SQL rule matched a call: %+v", v)
	}

	bad := row(t, "a", "x", "1", ModeEnforce, Rule{Kind: "prompt"})
	empty := row(t, "a", "x", "1", ModeEnforce, Rule{Kind: KindAPI})
	broken := bad
	broken.JSON = "{"
	for name, st := range map[string]*fakeStore{"store fails": {err: errors.New("down")}, "unknown kind": {rows: []store.ShadowRecord{bad}},
		"no content": {rows: []store.ShadowRecord{empty}}, "unreadable": {rows: []store.ShadowRecord{broken}}} {
		if _, err := (&Engine{Store: st}).Judge(ctx, "a", call); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// The cache follows the row: a new mode holds at once.
	st := &fakeStore{rows: []store.ShadowRecord{row(t, "a", "x", "1", ModeObserve, transfer)}}
	e := &Engine{Store: st}
	for i, mode := range []string{ModeObserve, ModeEnforce, ModeObserve} {
		st.rows[0].Mode = mode
		if v, err := e.Judge(ctx, "a", call); err != nil || (v.Denied != nil) != (mode == ModeEnforce) {
			t.Errorf("step %d: %+v %v", i, v, err)
		}
	}
}

func BenchmarkJudge(b *testing.B) {
	st := &fakeStore{}
	for i := range 100 {
		raw, _ := json.Marshal(Rule{ID: fmt.Sprint(i), Tenant: "a", Kind: KindMCPTool, MCP: &MCPRule{Target: "bank", Tool: "transfer", Args: []ArgPredicate{{"amount", "gt", ArgValue{i + 1000}}}}})
		st.rows = append(st.rows, store.ShadowRecord{Tenant: "a", ID: fmt.Sprint(i), Mode: ModeEnforce, JSON: string(raw)})
	}
	e, call := &Engine{Store: st}, Call{Target: "bank", Body: toolCall("transfer", `{"amount":5}`)}
	for b.Loop() {
		if v, err := e.Judge(context.Background(), "a", call); err != nil || v.Denied != nil {
			b.Fatal(v, err)
		}
	}
}
