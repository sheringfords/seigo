package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func loadText(t *testing.T, text string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), DefaultConfigFile)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

const v2Full = `version: 2
project: billing
agents:
  coder: { targets: [stripe, github] }
  support: { targets: [db], apps: [credits] }
  idle: {}
operators:
  release-manager: { token: env:RELEASE_TOKEN }
targets:
  stripe:
    designate: { stripe: { max_amount: 5000, approve_above: 1000 } }
  github:
    designate: { github: { repo: acme/shop, operations: [comment, pr] } }
  db:
    designate:
      postgres: { url: "http://127.0.0.1:9000/mcp", read_tools: [query], write_tools: [execute], credential: { from: env:DB_MCP_TOKEN } }
    probe:
      postgres: { dsn_env: PROBE_DSN, query: "SELECT EXISTS (SELECT 1 FROM ops WHERE key = $1)", args: ["{{.idempotency_key}}"] }
  crm:
    designate: { http: { url: "https://crm.example.com", credential: { from: "file:/etc/crm", header: X-Api-Key } } }
    allow: ["POST /v1/notes"]
shadow:
  apps:
    credits:
      stewards: [release-manager]
      database: { driver: sqlite, path: /srv/b.db, invariants: [ { name: n, query: SELECT 1, equals: "1" } ] }
      api: [ { target: stripe, allow: ["POST /v1/refunds"], max_calls: 1, exclusive: true } ]
`

func TestV2Compiles(t *testing.T) {
	c, err := loadText(t, v2Full)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 || c.AgentTokenEnv["coder"] != "SEIGO_AGENT_TOKEN_CODER" || c.OperatorTokenEnv["release-manager"] != "RELEASE_TOKEN" || len(c.AgentTokens) != 0 {
		t.Errorf("%+v", c)
	}
	for _, x := range []struct {
		agent, target string
		want          bool
	}{
		{"coder", "stripe", true}, {"coder", "github", true}, {"coder", "db", false}, {"coder", "crm", false},
		{"support", "db", true}, {"support", "stripe", false}, {"idle", "stripe", false},
		{"release-manager", "stripe", false}, {"stranger", "stripe", false}, {"", "stripe", false},
	} {
		if c.AgentMayReach(x.agent, x.target) != x.want {
			t.Errorf("%s -> %s is %v", x.agent, x.target, !x.want)
		}
	}
	if !c.AgentMayUseApp("support", "credits") || c.AgentMayUseApp("coder", "credits") {
		t.Error("shadow app grants")
	}
	s := c.Targets["stripe"]
	if s.BaseURL != "https://api.stripe.com" || s.Effect != "idempotent" || s.DedupeRetention != "24h" || s.RequireApproval ||
		!reflect.DeepEqual(s.Policy.DenyIf, StringList{"amount > 5000", "amount <= 0"}) || !reflect.DeepEqual(s.Policy.RequireApprovalIf, StringList{"amount > 1000"}) ||
		s.Reconcile == nil || !s.Reconcile.StampMetadata || s.SecretRefs[0].InjectOnRead || s.ServesMCP() {
		t.Errorf("stripe: %+v", s)
	}
	for route, want := range map[string]bool{"POST /v1/refunds": true, "POST /v1/charges": false, "DELETE /v1/refunds": false, "POST /v1/refunds/x": false, "POST /v1/refunds/": false} {
		m, p, _ := strings.Cut(route, " ")
		if s.AllowsRoute(m, p) != want {
			t.Errorf("stripe %s is %v", route, !want)
		}
	}
	g := c.Targets["github"]
	if !g.RequireApproval || g.Reconcile != nil || !g.AllowsRoute("POST", "/repos/acme/shop/issues/7/comments") || !g.AllowsRoute("POST", "/repos/acme/shop/pulls") ||
		g.AllowsRoute("POST", "/repos/acme/other/pulls") || g.AllowsRoute("PUT", "/repos/acme/shop/pulls/7/merge") || g.AllowsRoute("POST", "/repos/acme/shop/issues//comments") {
		t.Errorf("github: %+v", g)
	}
	db := c.Targets["db"]
	if db.AllowRoutes == nil || db.AllowsRoute("POST", "/") || !db.AllowsTool("query") || !db.AllowsTool("execute") || db.AllowsTool("drop") ||
		db.EffectFor("query") != EffectReadOnly || db.EffectFor("execute") != EffectUnspecified || !db.RequireApproval || db.Reconcile.DSNEnv != "PROBE_DSN" {
		t.Errorf("db: %+v", db)
	}
	if crm := c.Targets["crm"]; crm.SecretRefs[0].Format != "{{secret}}" || !crm.RequireApproval || crm.Policy.MaxOpenUncertain != 3 {
		t.Errorf("crm: %+v", crm)
	}
	if env := c.BrokerSecretEnvNames(); !slices.Contains(env, "RELEASE_TOKEN") || !slices.Contains(env, "PROBE_DSN") || !slices.Contains(env, "SEIGO_AGENT_TOKEN_CODER") {
		t.Errorf("child processes would inherit a secret: %v", env)
	}
}

// What explain prints is a valid version 1 file that means the same, down to
// the empty lists that refuse everything.
func TestV2EffectiveFileMeansTheSame(t *testing.T) {
	want, err := loadText(t, v2Full)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := yaml.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := loadText(t, string(raw))
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	again, _ := yaml.Marshal(got)
	if string(raw) != string(again) || got.Targets["github"].AllowTools == nil || got.AgentTargets["idle"] == nil {
		t.Errorf("before:\n%s\nafter:\n%s", raw, again)
	}
	none, err := loadText(t, "version: 2\ntargets: { aa: { designate: { http: { url: http://127.0.0.1:1 } } } }\n")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = yaml.Marshal(none)
	if got, err = loadText(t, string(raw)); err != nil || got.AgentTargets == nil || got.AgentMayReach("anyone", "aa") || got.Targets["aa"].AllowsRoute("POST", "/x") {
		t.Errorf("a file without agents lets somebody through: %v\n%s", err, raw)
	}
}

func TestV2Refuses(t *testing.T) {
	const secret = "sk_live_51HxVerySecretValue"
	target := func(s string) string { return "version: 2\ntargets:\n  aa:\n" + s }
	http := "    designate: { http: { url: http://127.0.0.1:1 } }\n"
	for name, c := range map[string]struct{ text, want string }{
		"unknown key":               {"version: 2\nagentz: {}\n", "agentz"},
		"v1 key":                    {"version: 2\nagent_tokens: { a: " + secret + " }\n", "agent_tokens"},
		"unknown nested key":        {target(http + "    base_url: http://x\n"), "base_url"},
		"two templates":             {target("    designate: { http: { url: http://x }, github: { repo: a/b } }\n"), "exactly one"},
		"no template":               {target("    timeout: 5s\n"), "exactly one"},
		"null template":             {target("    designate: { stripe: }\n"), "exactly one"},
		"two probes":                {target(http + "    probe: { http: { url: http://x }, sql: { dsn: a.db, query: SELECT 1 } }\n"), "exactly one driver"},
		"same probe twice":          {target(http + "    probe: { http: { url: http://x }, http: { url: http://y } }\n"), "not 2"},
		"empty probe":               {target(http + "    probe: {}\n"), "exactly one driver"},
		"v1 probe":                  {target(http + "    probe: { driver: http, url: http://x }\n"), "exactly one driver"},
		"unknown probe":             {target(http + "    probe: { htp: { url: http://x } }\n"), "no driver"},
		"field of another driver":   {target(http + "    probe: { http: { url: http://x, query: SELECT 1 } }\n"), "no field query"},
		"literal key in a probe":    {target(http + "    probe: { stripe: { resource: refunds, api_key: " + secret + " } }\n"), "no field api_key"},
		"DSN with a password":       {target(http + "    probe: { sql: { sql_driver: postgres, dsn: \"postgres://u:" + secret + "@h/d\", query: SELECT 1 } }\n"), "dsn_env"},
		"two drivers in a witness":  {target(http + "    probe: { http: { url: http://x, witnesses: [ { http: { url: http://x }, cmd: { probe_cmd: a } } ] } }\n"), "exactly one driver"},
		"reconcile in an action":    {"version: 2\nactions: { a.b: { command: x, reconcile: { driver: cmd, probe_cmd: x } } }\n", "no reconcile"},
		"literal agent token":       {"version: 2\nagents: { a: { token: " + secret + " } }\n", "env:NAME"},
		"literal credential":        {target("    designate: { http: { url: http://x, credential: { from: " + secret + " } } }\n"), "holds no secrets"},
		"secret after env:":         {target("    designate: { http: { url: http://x, credential: { from: \"env:Bearer " + secret + "\" } } }\n"), "holds no secrets"},
		"literal header":            {target(http + "    headers: { Authorization: " + secret + " }\n"), "holds no secrets"},
		"password in the URL":       {target("    designate: { http: { url: \"http://u:" + secret + "@x\" } }\n"), "without a user"},
		"stripe without a limit":    {target("    designate: { stripe: { resource: refunds } }\n"), "max_amount is required"},
		"stripe approval too high":  {target("    designate: { stripe: { max_amount: 5, approve_above: 6 } }\n"), "approve_above"},
		"stripe resource":           {target("    designate: { stripe: { max_amount: 5, resource: payouts } }\n"), "resource"},
		"github repo":               {target("    designate: { github: { repo: \"a/*\" } }\n"), "owner/name"},
		"github operation":          {target("    designate: { github: { repo: a/b, operations: [admin] } }\n"), "must be one of"},
		"postgres without tools":    {target("    designate: { postgres: { url: http://x } }\n"), "read_tools or write_tools"},
		"effect of an unknown tool": {target(http + "    tool_effects: { a: read_only }\n"), "neither in read_tools"},
		"bad route":                 {target(http + "    allow: [\"GET /x\"]\n"), "METHOD /path"},
		"partial wildcard":          {target(http + "    allow: [\"POST /x*\"]\n"), "whole segment"},
		"unknown target":            {"version: 2\nagents: { a: { targets: [b] } }\nactions: { a.b: { command: x } }\n", "not configured"},
		"unknown app":               {"version: 2\nagents: { a: { apps: [b] } }\nactions: { a.b: { command: x } }\n", "no shadow app"},
		"star target":               {target(http) + "agents: { x: { targets: [\"*\"] } }\n", "not configured"},
		"agent and operator":        {target(http) + "agents: { x: {} }\noperators: { x: {} }\n", "approve its own"},
		"reserved name":             {target(http) + "agents: { local-unauthenticated: {} }\n", "reserved"},
		"one variable for two":      {target(http) + "agents: { a-b: {}, a.b: {} }\n", "variable of its own"},
		"agent and operator share":  {target(http) + "agents: { a: { token: env:T } }\noperators: { b: { token: env:T } }\n", "variable of its own"},
		"half of the tenants":       {target(http) + "agents: { a: { tenant: x }, b: {} }\n", "needs a tenant"},
		"operator with targets":     {target(http) + "operators: { a: { targets: [aa] } }\n", "granted to agents"},
		"steward is no operator":    {strings.Replace(v2Full, "stewards: [release-manager]", "stewards: [coder]", 1), "not listed under operators"},
		"two documents":             {target(http) + "---\nversion: 2\n", "more than one"},
		"pivot without a probe":     {target(http + "    effect: pivot\n"), "requires a reconcile driver"},
		"version 3":                 {"version: 3\ntargets: {}\n", "expected 1 or 2"},
		"v1 allow_routes null":      {"version: 1\ntargets: { aa: { base_url: http://x, allow_routes: } }\n", "has no value"},
		"v1 agent_targets null":     {"version: 1\ntargets: { aa: { base_url: http://x } }\nagent_targets:\n", "has no value"},
	} {
		_, err := loadText(t, c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		} else if strings.Contains(err.Error(), "VerySecret") {
			t.Errorf("%s: the error shows the secret: %v", name, err)
		}
	}
}

// A version 1 file that grants anything refuses everything that it does not name. One
// that grants nothing is open, as it was, and seigo serve can say what is open.
func TestV1GrantsAreClosed(t *testing.T) {
	const head = "version: 1\ntargets: { pay: { base_url: http://127.0.0.1:1 }, crm: { base_url: http://127.0.0.1:2 } }\nshadow: { apps: { billing: { stewards: [ops], repository: /srv/billing, target_ref: refs/heads/main, verify_command: [go, test] } } }\n"
	for name, c := range map[string]struct {
		grants         string
		pay, crm, apps bool
		open           []string
	}{
		"nothing":      {"", true, true, true, []string{"crm", "pay", "shadow app billing"}},
		"targets only": {"agent_targets: { a: [pay] }\n", true, false, false, nil},
		"apps only":    {"agent_apps: { a: [billing] }\n", false, false, true, nil},
		"both":         {"agent_targets: { a: [pay, crm] }\nagent_apps: { b: [billing] }\n", true, true, false, nil},
		"nobody":       {"agent_targets: {}\n", false, false, false, nil},
	} {
		cfg, err := loadText(t, head+c.grants)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.AgentMayReach("a", "pay") != c.pay || cfg.AgentMayReach("a", "crm") != c.crm || cfg.AgentMayUseApp("a", "billing") != c.apps {
			t.Errorf("%s: %v %v", name, cfg.AgentTargets, cfg.AgentApps)
		}
		if got := cfg.OpenToEveryAgent(); !slices.Equal(got, c.open) {
			t.Errorf("%s: open to everybody: %v", name, got)
		}
	}
}

// Version 1 files mean what they meant: no grants, no allowlists, and unknown
// keys are ignored.
func TestV1IsUnchanged(t *testing.T) {
	c, err := loadText(t, "version: 1\nfuture_key: 1\nagent_tokens: { a: t }\ntargets: { xx: { base_url: http://127.0.0.1:1 } }\n")
	if err != nil {
		t.Fatal(err)
	}
	x := c.Targets["xx"]
	if !c.AgentMayReach("anyone", "xx") || !c.AgentMayUseApp("anyone", "y") || !x.AllowsRoute("DELETE", "/all") || !x.AllowsTool("any") || !x.ServesMCP() {
		t.Errorf("%+v", c)
	}
}

// Only the real places are asked for a value, however YAML spells them.
func TestV1NullGrants(t *testing.T) {
	const base = "version: 1\n"
	aa := func(s string) string { return base + "targets:\n  aa:\n    base_url: http://x\n" + s }
	for name, text := range map[string]string{
		"top-level extension":  aa("") + "ignored_extension: { allow_routes: null, agent_targets: null }\n",
		"in a target":          aa("    x_notes: { allow_tools: }\n"),
		"beside the targets":   aa("") + "allow_routes:\n",
		"in an extension list": aa("") + "later: [ { agent_apps: ~ } ]\n",
		"unused anchor":        aa("") + "x: &x { allow_routes: }\n",
		"overridden merge":     base + "x: &x { allow_routes: }\ntargets: { aa: { <<: *x, base_url: http://x, allow_routes: [] } }\n",
	} {
		c, err := loadText(t, text)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if name == "overridden merge" && c.Targets["aa"].AllowsRoute("POST", "/x") {
			t.Errorf("%s: an empty list allows a route", name)
		}
	}
	for name, text := range map[string]string{
		"allow_routes":          aa("    allow_routes:\n"),
		"allow_tools":           aa("    allow_tools: ~\n"),
		"tagged null":           aa("    allow_tools: !!null ''\n"),
		"quoted key":            aa("    \"allow_routes\": null\n"),
		"agent_targets":         aa("") + "agent_targets: null\n",
		"agent_apps":            aa("") + "agent_apps:\n",
		"alias of null":         base + "x: &x null\ntargets: { aa: { base_url: http://x, allow_routes: *x } }\n",
		"alias of a key":        base + "x: &x allow_routes\ntargets: { aa: { base_url: http://x, *x : null } }\n",
		"alias of a target":     base + "x: &x { base_url: http://x, allow_routes: }\ntargets: { aa: *x }\n",
		"alias of all targets":  base + "x: &x { aa: { base_url: http://x, allow_tools: } }\ntargets: *x\n",
		"merged target":         base + "x: &x { allow_routes: }\ntargets: { aa: { <<: *x, base_url: http://x } }\n",
		"merged list":           base + "x: &x { allow_routes: }\ny: &y { timeout: 5s }\ntargets: { aa: { <<: [*y, *x], base_url: http://x } }\n",
		"merged twice":          base + "x: &x { allow_routes: }\ny: &y { <<: *x }\ntargets: { aa: { <<: *y, base_url: http://x } }\n",
		"merged into the root":  base + "x: &x { agent_targets: }\n<<: *x\ntargets: { aa: { base_url: http://x } }\n",
		"merged into the group": base + "x: &x { aa: { base_url: http://x, allow_tools: } }\ntargets: { <<: *x }\n",
	} {
		if _, err := loadText(t, text); err == nil || !strings.Contains(err.Error(), "has no value") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResolveTokens(t *testing.T) {
	c := &Config{AgentTokens: map[string]string{"old": "literal"}, AgentTokenEnv: map[string]string{"a": "A"}, OperatorTokenEnv: map[string]string{"o": "O"}}
	env := map[string]string{"A": "ta", "O": " to\n"}
	agents, operators, err := c.Resolve(func(k string) string { return env[k] })
	if err != nil || agents["a"] != "ta" || agents["old"] != "literal" || operators["o"] != "to" {
		t.Errorf("%v %v %v", agents, operators, err)
	}
	env["O"] = "ta"
	if _, _, err = c.Resolve(func(k string) string { return env[k] }); err == nil || strings.Contains(err.Error(), "ta\"") {
		t.Errorf("an agent and an operator with one token: %v", err)
	}
	delete(env, "A")
	if _, _, err = c.Resolve(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "A is not set") {
		t.Errorf("%v", err)
	}
}

func TestExplain(t *testing.T) {
	t.Setenv("STRIPE_API_KEY", "sk_live_env_value")
	path := filepath.Join(t.TempDir(), DefaultConfigFile)
	if err := os.WriteFile(path, []byte(v2Full), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.MarshalIndent(e, "", " ")
	for _, want := range []string{`"env:STRIPE_API_KEY"`, `"status": "set"`, `"env:GITHUB_TOKEN"`, `"status": "missing"`, `"default_deny": true`, `"shadow_only": true`,
		`target crm: no agent may reach it`, `if amount \u003e 1000`, "allow_routes:", "env:SEIGO_AGENT_TOKEN_IDLE", "default: reads are sent without the token"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %s in\n%s", want, raw)
		}
	}
	if strings.Contains(string(raw), "sk_live") {
		t.Error("explain shows a secret")
	}
}

// Version 1 may hold secrets everywhere. None of them may come out.
func TestExplainRedactsV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultConfigFile)
	const text = `version: 1
agent_tokens: { a: CANARY1 }
operator_tokens: { o: CANARY2 }
targets:
  xx:
    base_url: http://user:CANARY3@127.0.0.1:1
    headers: { Authorization: Bearer CANARY4, X-Custom: CANARY5, Accept: text/plain }
    reconcile:
      driver: postgres
      dsn: postgres://u:CANARY6@h/d
      query: SELECT true
      witnesses:
        - { driver: stripe, resource: refunds, api_key: CANARY7 }
        - { driver: github, repo: a/b, token: CANARY8 }
        - { driver: http, url: "http://u:CANARY9@h/x", headers: { X-Key: CANARY10 }, json_field: status, json_equals: done }
`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "CANARY") || !strings.Contains(string(raw), "text/plain") {
		t.Errorf("%s", raw)
	}
	if e.DefaultDeny || !strings.Contains(string(raw), "every agent reaches every target") || !strings.Contains(string(raw), "the token of agent a stands in the file") {
		t.Errorf("%s", raw)
	}
}

// A credential in a URL can have any name.
func TestExplainRedactsURLs(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.test/?code=CANARY":                      "https://example.test/?code=[redacted]",
		"https://example.test/a?x=CANARY&y=CANARY&CANARY#CANARY": "https://example.test/a?x=[redacted]&y=[redacted]&[redacted]#[redacted]",
		"https://u:CANARY@example.test:8443/a":                   "https://[redacted]@example.test:8443/a",
		"https://CANARY@example.test":                            "https://[redacted]@example.test",
		"https://example.test/?a=CANARY CANARY":                  "https://example.test/?a=[redacted]",
		"https://example.test/?a=1;b=CANARY":                     "https://example.test/?a=[redacted]",
		"https://example.test/?code=%43ANARY":                    "https://example.test/?code=[redacted]",
		"https://u:CANARY/x@example.test/":                       "[redacted]",
		"http://127.0.0.1:1/plain":                               "http://127.0.0.1:1/plain",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	const text = `version: 1
actions:
  a.b:
    command: curl "https://u:CANARY@h/x?code=CANARY" && fetch "$HOST/x?code=CANARY"
targets:
  xx:
    base_url: https://example.test/?code=CANARY
    policy: { deny_if: ["body == https://h/?q=CANARY"] }
    reconcile: { driver: http, url: "https://h/y?session=CANARY&n={{.idempotency_key}}", json_field: status, json_equals: done }
risk_classifier_url: http://127.0.0.1:9/z?c=CANARY
`
	path := filepath.Join(t.TempDir(), DefaultConfigFile)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "CANARY") || e.Targets[0].BaseURL != "https://example.test/?code=[redacted]" || e.Targets[0].Writes != nil {
		t.Errorf("%s", raw)
	}
	if _, err := loadText(t, "version: 1\ntargets: { xx: { base_url: \"ftp://u:CANARY@h/?code=CANARY\" } }\n"); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("%v", err)
	}
}
