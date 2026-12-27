package proxy_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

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
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, ToolEffects: map[string]string{"look": "read_only"}}

	// The rules hold although no app of the tenant is configured, or none at all.
	for i, apps := range []*config.ShadowConfig{nil, {Apps: map[string]config.ShadowApp{"app": {Tenant: "acme"}}}} {
		w.apps = apps
		if a := w.session(target, pay(fmt.Sprintf(`{"n":%d}`, 500+i))); !a[0].says("choose_other_approach", feedback.CodeRuleDenied) {
			t.Fatalf("%s", a[0].raw)
		}
	}
	if len(w.sent) != 0 {
		t.Fatalf("sent %q", w.sent)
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
	if err != nil || len(stats) != 3 || stats[0].Blocked != 3 || stats[1].Observed != 4 || stats[2].Blocked != 1 {
		t.Errorf("%+v %v", stats, err)
	}
	if stats, err = w.st.ListRuleStats(ctx, "acme", "app"); err != nil || len(stats) != 0 {
		t.Errorf("another tenant's rule counted: %+v %v", stats, err)
	}
}

// stalled is a store that never finishes counting.
type stalled struct {
	*store.Store
	asked chan struct{}
}

func (s stalled) RecordRuleCatch(ctx context.Context, _ store.RuleCatch, _ int) error {
	s.asked <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}

type lockedText struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// Counting costs a call no time, and a session that ends waits for it only so
// long, and says what it lost.
func TestStdioCountersNeverDelayACall(t *testing.T) {
	w := newStdioWorld(t)
	const matching = 8
	for i := range matching {
		id := fmt.Sprintf("r%d", i)
		if _, err := w.st.AddShadowRule(t.Context(), store.ShadowRecord{Tenant: "default", App: "app", ID: id, CreatedAt: "t", Mode: "observe",
			JSON: `{"id":"` + id + `","tenant":"default","app":"app","kind":"mcp_tool","mcp_tool":{"target":"svc","tool":"pay"}}`}); err != nil {
			t.Fatal(err)
		}
	}
	text := &lockedText{}
	be := stalled{w.st, make(chan struct{}, 100)}
	w.be, w.warn = be, text
	start := time.Now()
	a := w.session(config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, pay(`{"n":1}`), pay(`{"n":2}`))
	if a[0].Result.IsError || a[1].Result.IsError || len(w.sent) != 2 {
		t.Fatalf("%s %s", a[0].raw, a[1].raw)
	}
	// With one second for each match, this took 16.
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("took %v", took)
	}
	if len(be.asked) == 0 {
		t.Error("nothing was counted")
	}
	if !strings.Contains(text.b.String(), fmt.Sprintf("%d matches of rules were not counted", 2*matching)) {
		t.Errorf("warnings: %q", text.b.String())
	}
}
