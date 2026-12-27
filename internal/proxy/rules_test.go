package proxy_test

import (
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/store"
)

// The stdio transport asks the same rules as /mcp.
func TestStdioRules(t *testing.T) {
	w := newStdioWorld(t)
	ctx := t.Context()
	add := func(tenant, id, mode, tool, arg string) {
		t.Helper()
		if _, err := w.st.AddShadowRule(ctx, store.ShadowRecord{Tenant: tenant, App: "app", ID: id, CreatedAt: "t", Mode: mode,
			JSON: `{"id":"` + id + `","tenant":"` + tenant + `","app":"app","kind":"mcp_tool","mcp_tool":{"target":"svc","tool":"` + tool + `","args":[{"arg":"n","op":"gt","value":` + arg + `}]}}`}); err != nil {
			t.Fatal(err)
		}
	}
	add("default", "r1", "enforce", "pay", "100")
	add("default", "r2", "observe", "pay", "50")
	add("default", "r3", "enforce", "look", "5")
	add("acme", "r4", "enforce", "pay", "0")
	look := func(n string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"look","arguments":{"n":` + n + `}}}`
	}
	target := config.TargetConfig{ToolEffects: map[string]string{"look": "read_only"}}

	// Without a shadow app of the tenant there are no rules to ask.
	w.apps = &config.ShadowConfig{Apps: map[string]config.ShadowApp{"app": {Tenant: "acme"}}}
	if a := w.session(target, pay(`{"n":500}`)); a[0].Result.IsError {
		t.Fatalf("%s", a[0].raw)
	}
	w.apps = &config.ShadowConfig{Apps: map[string]config.ShadowApp{"app": {}}}
	sent := len(w.sent)
	a := w.session(target, pay(`{"n":101}`), pay(`{"n":60}`), pay(`{"n":1}`), look("6"), look("1"))
	for i, refused := range []bool{true, false, false, true, false} {
		if refused != a[i].says("choose_other_approach", feedback.CodeRuleDenied) || !refused && a[i].Result.IsError {
			t.Errorf("call %d: %s", i, a[i].raw)
		}
	}
	if len(w.sent)-sent != 3 {
		t.Errorf("sent %q", w.sent[sent:])
	}
	stats, err := w.st.ListRuleStats(ctx, "default", "app")
	if err != nil || len(stats) != 3 || stats[0].Blocked != 1 || stats[1].Observed != 2 || stats[2].Blocked != 1 {
		t.Errorf("%+v %v", stats, err)
	}
	if stats, err = w.st.ListRuleStats(ctx, "acme", "app"); err != nil || len(stats) != 0 {
		t.Errorf("another tenant's rule counted: %+v %v", stats, err)
	}
}
