package config

import (
	"strings"
	"testing"
)

func TestIdempotentMCPToolsNeedTheirKey(t *testing.T) {
	const idempotent = "    effect: idempotent\n    dedupe_retention: 24h\n"
	const how = "inside the tools/call"
	for name, c := range map[string]struct{ text, want string }{
		"no word about the key":      {idempotent, how},
		"nor for its tools":          {idempotent + "    allow_tools: [pay]\n", how},
		"nor for one tool":           {"    dedupe_retention: 24h\n    tool_effects: { pay: idempotent }\n", how},
		"not supported":              {idempotent + "    mcp_idempotency: { key: arguments.id }\n", "supported: true"},
		"no place":                   {idempotent + "    mcp_idempotency: { supported: true }\n", "needs key"},
		"in a header":                {idempotent + "    mcp_idempotency: { key: Idempotency-Key, supported: true }\n", "no place for a key"},
		"where only Seigo looks":     {idempotent + "    mcp_idempotency: { key: _meta.io.seigo/intent-key, supported: true }\n", "Seigo's own"},
		"one tool, all may be used":  {idempotent + "    mcp_idempotency: { tools: { pay: arguments.id }, supported: true }\n", how},
		"one of two tools":           {idempotent + "    allow_tools: [pay, refund]\n    mcp_idempotency: { tools: { pay: arguments.id }, supported: true }\n", `tool "refund"`},
		"a tool that is not allowed": {idempotent + "    allow_tools: [pay]\n    mcp_idempotency: { key: arguments.id, tools: { other: arguments.id }, supported: true }\n", "may not be called"},
		"a bad place for a tool":     {idempotent + "    mcp_idempotency: { key: arguments.id, tools: { pay: id }, supported: true }\n", "no place for a key"},
		"for all":                    {idempotent + "    mcp_idempotency: { key: arguments.id, supported: true }\n", ""},
		"in _meta":                   {idempotent + "    mcp_idempotency: { key: _meta.vendor/key, supported: true }\n", ""},
		"for the only tool":          {idempotent + "    allow_tools: [pay]\n    mcp_idempotency: { tools: { pay: arguments.id }, supported: true }\n", ""},
		"the other tool is no such":  {idempotent + "    allow_tools: [pay, look]\n    tool_effects: { look: read_only }\n    mcp_idempotency: { tools: { pay: arguments.id }, supported: true }\n", ""},
		"REST only":                  {idempotent + "    allow_tools: []\n", ""},
		"atomic errors of no tool":   {"    allow_tools: [pay]\n    tool_atomic_errors: { other: true }\n", "tool_atomic_errors"},
		"atomic errors":              {"    atomic_errors: true\n    tool_atomic_errors: { pay: false }\n", ""},
	} {
		_, err := loadText(t, "version: 1\ntargets:\n  svc:\n    base_url: https://svc.example.com\n"+c.text)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	for _, more := range []string{"atomic_errors: true", "mcp_idempotency: { key: arguments.id, supported: true }"} {
		if _, err := loadText(t, "version: 1\ntargets:\n  svc:\n    worker: true\n    "+more+"\n"); err == nil || !strings.Contains(err.Error(), "worker") {
			t.Errorf("a worker with %s: %v", more, err)
		}
	}
}

func TestKeyPlaceFor(t *testing.T) {
	target := TargetConfig{MCPIdempotency: &MCPIdempotency{Key: "arguments.id", Tools: map[string]string{"pay": "_meta.key"}, Supported: true}}
	for tool, want := range map[string]KeyPlace{"pay": {Member: "_meta", Name: "key"}, "other": {Member: "arguments", Name: "id"}} {
		if got, ok := target.KeyPlaceFor(tool); !ok || got != want {
			t.Errorf("%s: %+v, %v", tool, got, ok)
		}
	}
	target.MCPIdempotency.Supported = false
	if got, ok := target.KeyPlaceFor("pay"); ok {
		t.Errorf("the server does not support it: %+v", got)
	}
	if _, ok := (TargetConfig{}).KeyPlaceFor("pay"); ok {
		t.Error("nothing is declared")
	}
}

// Who has to send keys is said before the first call is refused.
func TestCallersNeedKeys(t *testing.T) {
	for name, c := range map[string]struct {
		target TargetConfig
		want   bool
	}{
		"nothing declared": {TargetConfig{}, true},
		"identity":         {TargetConfig{EffectIdentity: IdentityFields{"id"}}, false},
		"identity of one":  {TargetConfig{ToolEffectIdentity: map[string]IdentityFields{"pay": {"id"}}}, false},
		"workers":          {TargetConfig{Worker: true}, false},
		"no writes": {TargetConfig{AllowRoutes: []string{}, AllowTools: []string{"look"},
			ToolEffects: map[string]string{"look": "read_only"}}, false},
		"one write": {TargetConfig{AllowRoutes: []string{}, AllowTools: []string{"look", "pay"},
			ToolEffects: map[string]string{"look": "read_only"}}, true},
		"a route": {TargetConfig{AllowRoutes: []string{"POST /x"}, AllowTools: []string{}}, true},
	} {
		cfg := &Config{Targets: map[string]TargetConfig{"svc": c.target}}
		if got := cfg.CallersNeedKeys(); (len(got) == 1) != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := (TargetConfig{EffectIdentity: IdentityFields{"a", "b"}}).IntentRule(); !strings.Contains(got, "a, b") {
		t.Errorf("%q", got)
	}
}
