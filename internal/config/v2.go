package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Version 2 of seigo.yaml is compiled to a version 1 Config, which is all that
// the rest of Seigo knows. It says who may reach what (agents), describes each
// target by a template with tight defaults (designate), and holds no secret:
// a credential is a reference such as env:STRIPE_API_KEY.
//
// The compiler is strict where version 1 is lenient. An unknown key, a probe
// with two drivers, a literal secret or a name that does not exist is an error.

type v2File struct {
	Version   int                    `yaml:"version"`
	Project   string                 `yaml:"project"`
	Agents    map[string]v2Principal `yaml:"agents"`
	Operators map[string]v2Principal `yaml:"operators"`
	Targets   map[string]v2Target    `yaml:"targets"`
	Actions   map[string]v2Action    `yaml:"actions"`
	Shadow    *ShadowConfig          `yaml:"shadow"`

	CircuitBreaker         *PolicyConfig     `yaml:"circuit_breaker"`
	Guards                 *GuardPolicy      `yaml:"guards"`
	RiskClassifierURL      string            `yaml:"risk_classifier_url"`
	RiskClassifierTimeout  string            `yaml:"risk_classifier_timeout"`
	RiskClassifierFailMode string            `yaml:"risk_classifier_fail_mode"`
	APPABudgetBits         *int64            `yaml:"appa_budget_bits"`
	APPALabelBudgetBits    *int64            `yaml:"appa_label_budget_bits"`
	APPAExitQuantum        string            `yaml:"appa_exit_quantum"`
	IFCLabels              []string          `yaml:"ifc_labels"`
	Overload               *OverloadConfig   `yaml:"overload"`
	ConcurrencyMode        string            `yaml:"concurrency_mode"`
	ConcurrencyQueue       *QueueConfig      `yaml:"concurrency_queue"`
	SearchAttributes       map[string]string `yaml:"search_attributes"`
	CallbackAllowlist      []string          `yaml:"callback_allowlist"`
}

// v2Principal is one agent or operator.
type v2Principal struct {
	// Token is env:NAME, or none for a workload that has a certificate.
	Token  string `yaml:"token"`
	Tenant string `yaml:"tenant"`
	// Targets and Apps are for agents, AllTenants is for operators.
	Targets    []string `yaml:"targets"`
	Apps       []string `yaml:"apps"`
	AllTenants bool     `yaml:"all_tenants"`
}

type v2Target struct {
	Designate v2Designate `yaml:"designate"`
	Probe     yaml.Node   `yaml:"probe"`

	RequireApproval *bool `yaml:"require_approval"`
	// Allow adds writes to those of the template.
	Allow                 []string      `yaml:"allow"`
	Policy                *PolicyConfig `yaml:"policy"`
	Timeout               string        `yaml:"timeout"`
	Timeouts              `yaml:",inline"`
	Headers               map[string]string    `yaml:"headers"`
	IFC                   *IFCConfig           `yaml:"ifc"`
	Guards                *GuardPolicy         `yaml:"guards"`
	Effect                string               `yaml:"effect"`
	ToolEffects           map[string]string    `yaml:"tool_effects"`
	ReadOnlyRoutes        []string             `yaml:"read_only_routes"`
	KeepAliveReads        []string             `yaml:"keep_alive_reads"`
	DedupeRetention       string               `yaml:"dedupe_retention"`
	ToolDedupeRetention   map[string]string    `yaml:"tool_dedupe_retention"`
	AllowTimedAbsentRetry bool                 `yaml:"allow_timed_absent_retry"`
	MCPPassthroughMethods []string             `yaml:"mcp_passthrough_methods"`
	AgentFeedback         *AgentFeedbackConfig `yaml:"agent_feedback"`
	FenceTokenHeader      bool                 `yaml:"fence_token_header"`
	TraceContext          bool                 `yaml:"trace_context"`

	EffectIdentity       IdentityFields            `yaml:"effect_identity"`
	EffectIdentityWindow string                    `yaml:"effect_identity_window"`
	ToolEffectIdentity   map[string]IdentityFields `yaml:"tool_effect_identity"`
	RouteEffectIdentity  map[string]IdentityFields `yaml:"route_effect_identity"`

	AtomicErrors     bool            `yaml:"atomic_errors"`
	ToolAtomicErrors map[string]bool `yaml:"tool_atomic_errors"`
	MCPIdempotency   *MCPIdempotency `yaml:"mcp_idempotency"`
}

// v2Designate is a sum type: exactly one of its fields is set.
type v2Designate struct {
	Stripe   *v2Stripe   `yaml:"stripe"`
	GitHub   *v2GitHub   `yaml:"github"`
	Postgres *v2Postgres `yaml:"postgres"`
	HTTP     *v2HTTP     `yaml:"http"`
	Worker   *v2Worker   `yaml:"worker"`
}

// v2Stripe lets agents create objects of one kind.
type v2Stripe struct {
	Resource     string `yaml:"resource"`      // refunds (default), charges or payment_intents
	MaxAmount    int64  `yaml:"max_amount"`    // required, in the currency's smallest unit
	Currency     string `yaml:"currency"`      // the only one that a call may be in; without it any
	ApproveAbove *int64 `yaml:"approve_above"` // without it an operator approves every call
	Key          string `yaml:"key"`           // default env:STRIPE_API_KEY
	Reads        bool   `yaml:"reads"`
	URL          string `yaml:"url"`
}

// v2GitHub lets agents write to one repository.
type v2GitHub struct {
	Repo       string   `yaml:"repo"`       // owner/name, required
	Operations []string `yaml:"operations"` // default [comment]
	Token      string   `yaml:"token"`      // default env:GITHUB_TOKEN
	Reads      bool     `yaml:"reads"`
	URL        string   `yaml:"url"`
}

// v2Postgres is an MCP server in front of a database. Agents get no SQL
// connection: they call its tools through Seigo.
type v2Postgres struct {
	URL        string        `yaml:"url"` // of the MCP server, required
	ReadTools  []string      `yaml:"read_tools"`
	WriteTools []string      `yaml:"write_tools"`
	Credential *v2Credential `yaml:"credential"`
}

// v2HTTP is any other HTTP API or MCP server.
type v2HTTP struct {
	URL        string        `yaml:"url"` // required
	ReadTools  []string      `yaml:"read_tools"`
	WriteTools []string      `yaml:"write_tools"`
	Credential *v2Credential `yaml:"credential"`
	Reads      bool          `yaml:"reads"`
}

// v2Credential is what Seigo adds to a call. Agents never see it.
type v2Credential struct {
	From   string `yaml:"from"`   // env:NAME, file:/path or vault:path#field
	Header string `yaml:"header"` // default Authorization
	Format string `yaml:"format"` // default "Bearer {{secret}}", or "{{secret}}" with another header
}

type v2Action struct {
	Action `yaml:",inline"`
	Probe  yaml.Node `yaml:"probe"`
}

// Note is one value that the compiler filled in, and why.
type Note struct {
	Path  string `json:"path"`
	Value string `json:"value"`
	Why   string `json:"why"`
}

// compilation is what seigo config explain shows besides the result.
type compilation struct {
	Project   string
	Notes     []Note
	Templates map[string]string // target -> template
}

func (c *compilation) note(path string, value any, why string) {
	c.Notes = append(c.Notes, Note{Path: path, Value: fmt.Sprint(value), Why: why})
}

func compileV2(data []byte) (*Config, *compilation, error) {
	var f v2File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, nil, err
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("the file has more than one YAML document; only one would count")
	}
	out := &Config{
		Version: 1, Shadow: f.Shadow, CircuitBreaker: f.CircuitBreaker, Guards: f.Guards,
		RiskClassifierURL: f.RiskClassifierURL, RiskClassifierTimeout: f.RiskClassifierTimeout, RiskClassifierFailMode: f.RiskClassifierFailMode,
		APPABudgetBits: f.APPABudgetBits, APPALabelBudgetBits: f.APPALabelBudgetBits, APPAExitQuantum: f.APPAExitQuantum, IFCLabels: f.IFCLabels, Overload: f.Overload,
		ConcurrencyMode: f.ConcurrencyMode, ConcurrencyQueue: f.ConcurrencyQueue, SearchAttributes: f.SearchAttributes,
		CallbackAllowlist: f.CallbackAllowlist,
	}
	comp := &compilation{Project: f.Project, Templates: map[string]string{}}
	var errs []error
	if err := f.compilePrincipals(out, comp); err != nil {
		errs = append(errs, err)
	}
	for _, name := range sortedKeys(f.Targets) {
		t, err := f.Targets[name].compile("targets."+name, name, comp)
		if err != nil {
			errs = append(errs, fmt.Errorf("target %q: %w", name, err))
			continue
		}
		if out.Targets == nil {
			out.Targets = map[string]TargetConfig{}
		}
		out.Targets[name] = t
	}
	for _, name := range sortedKeys(f.Actions) {
		a := f.Actions[name]
		if a.Reconcile != nil {
			errs = append(errs, fmt.Errorf("action %q: version 2 names the driver in probe: and has no reconcile:", name))
			continue
		}
		var err error
		if a.Action.Reconcile, err = compileProbe(&a.Probe); err != nil {
			errs = append(errs, fmt.Errorf("action %q probe: %w", name, err))
			continue
		}
		if out.Actions == nil {
			out.Actions = map[string]Action{}
		}
		out.Actions[name] = a.Action
	}
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err // the checks below would only repeat it in other words
	}
	if err := out.Validate(); err != nil {
		return nil, nil, err
	}
	if f.Shadow != nil {
		for _, app := range sortedKeys(f.Shadow.Apps) {
			for _, s := range f.Shadow.Apps[app].Stewards {
				if _, ok := f.Operators[s]; !ok {
					errs = append(errs, fmt.Errorf("shadow app %q: steward %q is not listed under operators", app, s))
				}
			}
		}
	}
	return out, comp, errors.Join(errs...)
}

func (f *v2File) compilePrincipals(out *Config, comp *compilation) error {
	var errs []error
	out.AgentTargets, out.AgentApps = Grants{}, Grants{}
	tenants := map[string]string{}
	one := func(role, name string, p v2Principal) {
		where := role + "s." + name
		if name != strings.TrimSpace(name) || name == "" || name == "*" || name == LocalPrincipal {
			errs = append(errs, fmt.Errorf("%s: this name is reserved or not usable", where))
			return
		}
		if p.Tenant != "" {
			tenants[name] = p.Tenant
		}
		env, ok := strings.CutPrefix(p.Token, "env:")
		switch {
		case p.Token == "none":
			comp.note(where+".token", "none", "set in seigo.yaml: this principal needs a client certificate")
			return
		case p.Token == "":
			env = defaultTokenEnv(role, name)
			comp.note(where+".token", "env:"+env, "default: tokens never stand in this file")
		case !ok || !reconcileEnvName.MatchString(env):
			errs = append(errs, fmt.Errorf("%s.token must be env:NAME or none: this file holds no secrets, so put the token in an environment variable", where))
			return
		}
		tokens := &out.AgentTokenEnv
		if role == "operator" {
			tokens = &out.OperatorTokenEnv
		}
		if *tokens == nil {
			*tokens = map[string]string{}
		}
		(*tokens)[name] = env
	}
	for _, name := range sortedKeys(f.Agents) {
		p := f.Agents[name]
		one("agent", name, p)
		if p.AllTenants {
			errs = append(errs, fmt.Errorf("agents.%s: all_tenants is for operators", name))
		}
		if _, both := f.Operators[name]; both {
			errs = append(errs, fmt.Errorf("%q is an agent and an operator: it could approve its own calls", name))
		}
		out.AgentTargets[name] = append([]string{}, p.Targets...)
		if len(p.Targets) == 0 {
			comp.note("agents."+name+".targets", "[]", "default: an agent reaches only what is granted to it")
		}
		if len(p.Apps) > 0 {
			out.AgentApps[name] = p.Apps
		}
	}
	for _, name := range sortedKeys(f.Operators) {
		p := f.Operators[name]
		one("operator", name, p)
		if len(p.Targets) > 0 || len(p.Apps) > 0 {
			errs = append(errs, fmt.Errorf("operators.%s: targets and apps are granted to agents; an operator decides and does not send", name))
		}
		if p.AllTenants {
			out.GlobalOperators = append(out.GlobalOperators, name)
		}
	}
	users := map[string]string{}
	for _, tokens := range []map[string]string{out.AgentTokenEnv, out.OperatorTokenEnv} {
		for _, name := range sortedKeys(tokens) {
			if other := users[tokens[name]]; other != "" {
				errs = append(errs, fmt.Errorf("%s and %s both use the token in %s: name a variable of its own for each", other, name, tokens[name]))
			}
			users[tokens[name]] = name
		}
	}
	if len(tenants) > 0 {
		for _, m := range []map[string]v2Principal{f.Agents, f.Operators} {
			for _, name := range sortedKeys(m) {
				if tenants[name] == "" {
					errs = append(errs, fmt.Errorf("%q needs a tenant, because others have one: every request of it would be refused", name))
				}
			}
		}
		out.PrincipalTenants = tenants
	}
	if len(f.Agents) == 0 {
		comp.note("agents", "{}", "default: no agent is listed, so nothing may be sent")
	}
	return errors.Join(errs...)
}

// LocalPrincipal is who a caller is while the server has no authentication.
const LocalPrincipal = "local-unauthenticated"

var notEnvName = regexp.MustCompile(`[^A-Z0-9]+`)

// defaultTokenEnv is SEIGO_AGENT_TOKEN for the agent named agent, and
// SEIGO_AGENT_TOKEN_CLAUDE_CODE for claude-code. Operators likewise.
func defaultTokenEnv(role, name string) string {
	env := "SEIGO_" + strings.ToUpper(role) + "_TOKEN"
	if name != role {
		env += "_" + strings.Trim(notEnvName.ReplaceAllString(strings.ToUpper(name), "_"), "_")
	}
	return env
}

const maxOpenUncertain = 3

func (t v2Target) compile(where, name string, comp *compilation) (TargetConfig, error) {
	out := TargetConfig{
		Timeout: t.Timeout, Timeouts: t.Timeouts, Headers: map[string]string{}, IFC: t.IFC, Guards: t.Guards,
		RequireApproval: true, Policy: &PolicyConfig{MaxOpenUncertain: maxOpenUncertain},
		ReadOnlyRoutes: t.ReadOnlyRoutes, KeepAliveReads: t.KeepAliveReads, ToolDedupeRetention: t.ToolDedupeRetention, ToolEffects: map[string]string{},
		AllowTimedAbsentRetry: t.AllowTimedAbsentRetry,
		MCPPassthroughMethods: t.MCPPassthroughMethods, AgentFeedback: t.AgentFeedback, FenceTokenHeader: t.FenceTokenHeader, TraceContext: t.TraceContext,
		EffectIdentity: t.EffectIdentity, EffectIdentityWindow: t.EffectIdentityWindow, ToolEffectIdentity: t.ToolEffectIdentity, RouteEffectIdentity: t.RouteEffectIdentity,
		AtomicErrors: t.AtomicErrors, ToolAtomicErrors: t.ToolAtomicErrors, MCPIdempotency: t.MCPIdempotency,
		AllowRoutes: AllowList{}, AllowTools: AllowList{},
	}
	approvalWhy := "default: an operator decides about every write"
	note := func(field string, value any, why string) { comp.note(where+"."+field, value, why) }

	d := t.Designate
	set := 0
	for _, on := range []bool{d.Stripe != nil, d.GitHub != nil, d.Postgres != nil, d.HTTP != nil, d.Worker != nil} {
		if on {
			set++
		}
	}
	if set != 1 {
		return out, fmt.Errorf("designate needs exactly one of stripe, github, postgres, http and worker, and has %d", set)
	}
	tools := func(read, write []string) error {
		for _, tool := range slices.Concat(read, write) {
			if strings.TrimSpace(tool) == "" || slices.Contains(out.AllowTools, tool) {
				return fmt.Errorf("the tool %q is empty or listed twice", tool)
			}
			out.AllowTools = append(out.AllowTools, tool)
		}
		for _, tool := range read {
			out.ToolEffects[tool] = string(EffectReadOnly)
		}
		note("allow_tools", out.AllowTools, "from read_tools and write_tools: every other tool is refused")
		return nil
	}
	var err error
	switch {
	case d.Stripe != nil:
		comp.Templates[name] = "stripe"
		approvalWhy, err = d.Stripe.compile(&out, note, approvalWhy)
	case d.GitHub != nil:
		comp.Templates[name] = "github"
		err = d.GitHub.compile(&out, note)
	case d.Postgres != nil:
		p := d.Postgres
		comp.Templates[name] = "postgres"
		out.BaseURL = p.URL
		if len(p.ReadTools)+len(p.WriteTools) == 0 {
			return out, errors.New("designate.postgres needs read_tools or write_tools")
		}
		if err = tools(p.ReadTools, p.WriteTools); err == nil {
			err = p.Credential.compile(&out, true)
		}
		note("allow_routes", "[]", "template postgres: the server is reached as MCP only, not by plain HTTP writes")
	case d.Worker != nil:
		comp.Templates[name] = "worker"
		err = d.Worker.compile(&out, note)
	case d.HTTP != nil:
		h := d.HTTP
		comp.Templates[name] = "http"
		out.BaseURL = h.URL
		if err = tools(h.ReadTools, h.WriteTools); err == nil {
			err = h.Credential.compile(&out, h.Reads || len(h.ReadTools) > 0)
		}
		if h.Credential != nil && !h.Reads && len(h.ReadTools) == 0 {
			note("designate.http.reads", false, "default: reads are sent without the credential")
		}
	}
	if err != nil {
		return out, err
	}
	if u, uerr := url.Parse(out.BaseURL); !out.Worker && (uerr != nil || u.User != nil || u.Host == "") {
		return out, fmt.Errorf("designate.%s.url must be an http or https address without a user or password", comp.Templates[name])
	}

	// What the file says itself. Mutating read_only_routes also enter allow_routes
	// (which only accepts POST, PUT, PATCH, DELETE); GET/HEAD/OPTIONS are enforced
	// directly via read_only_routes.
	for _, r := range t.ReadOnlyRoutes {
		m, _, _ := strings.Cut(strings.TrimSpace(r), " ")
		switch strings.ToUpper(m) {
		case "GET", "HEAD", "OPTIONS":
			continue
		}
		r = strings.TrimSuffix(r, "/")
		out.AllowRoutes = append(out.AllowRoutes, r, r+"/*")
	}
	out.AllowRoutes = append(out.AllowRoutes, t.Allow...)
	if len(out.AllowRoutes) == 0 && len(out.AllowTools) == 0 {
		note("allow_routes", "[]", "default: no write is listed under allow, so none is sent")
	}
	for k, v := range t.Headers {
		if sensitiveHeader(k) {
			return out, fmt.Errorf("the header %s holds a credential: this file holds no secrets, so use a credential reference", k)
		}
		out.Headers[k] = v
	}
	for tool, effect := range t.ToolEffects {
		if !slices.Contains(out.AllowTools, tool) {
			return out, fmt.Errorf("tool_effects names %q, which is neither in read_tools nor in write_tools", tool)
		}
		out.ToolEffects[tool] = effect
	}
	if t.Effect != "" {
		out.Effect, out.DedupeRetention = t.Effect, ""
	}
	if t.DedupeRetention != "" {
		out.DedupeRetention = t.DedupeRetention
	}
	if p := t.Policy; p != nil {
		out.Policy.DenyIf = append(out.Policy.DenyIf, p.DenyIf...)
		out.Policy.RequireApprovalIf = append(out.Policy.RequireApprovalIf, p.RequireApprovalIf...)
		out.Policy.AutoApproveIf = p.AutoApproveIf
		if p.Default != "" {
			// It is the operator's own word about the calls that no rule matches,
			// which is also what the template's require_approval is about.
			out.Policy.Default, out.RequireApproval = p.Default, false
			approvalWhy = "from policy.default"
		}
		if p.Currency != "" {
			out.Policy.Currency = p.Currency
		}
		out.Policy.CurrencyField = p.CurrencyField
		out.Policy.MaxRunsPerWindow, out.Policy.Window, out.Policy.GlobalCircuit = p.MaxRunsPerWindow, p.Window, p.GlobalCircuit
		if p.MaxOpenUncertain != 0 {
			out.Policy.MaxOpenUncertain = p.MaxOpenUncertain
		}
	}
	if t.Policy == nil || t.Policy.MaxOpenUncertain == 0 {
		note("policy.max_open_uncertain", maxOpenUncertain, "default: the target pauses while this many outcomes are unknown")
	}
	if t.RequireApproval != nil {
		out.RequireApproval = *t.RequireApproval
		if !out.RequireApproval && out.Policy.Default == "" {
			return out, errors.New("require_approval: false does not say what happens to a write that no rule matches: set policy.default to allow, deny or require_approval")
		}
	} else {
		note("require_approval", out.RequireApproval, approvalWhy)
	}
	if t.Timeout == "" && t.AttemptTimeout == "" {
		out.Timeout = "30s"
		note("timeout", out.Timeout, "default")
	}
	probe, err := compileProbe(&t.Probe)
	if err != nil {
		return out, fmt.Errorf("probe: %w", err)
	}
	if probe != nil {
		out.Reconcile = probe
	}
	if out.Reconcile == nil {
		note("probe", "none", "default: an operator settles a call whose outcome is unknown")
	}
	return out, nil
}

func (s *v2Stripe) compile(out *TargetConfig, note func(string, any, string), approvalWhy string) (string, error) {
	resource := s.Resource
	if resource == "" {
		resource = "refunds"
		note("designate.stripe.resource", resource, "default: the narrowest money operation")
	}
	if !slices.Contains([]string{"refunds", "charges", "payment_intents"}, resource) {
		return "", errors.New("designate.stripe.resource must be refunds, charges or payment_intents")
	}
	if s.MaxAmount <= 0 {
		return "", errors.New("designate.stripe.max_amount is required: the most that one call may move, in the currency's smallest unit")
	}
	key := s.Key
	if key == "" {
		key = "env:STRIPE_API_KEY"
		note("designate.stripe.key", key, "default")
	}
	env, ok := strings.CutPrefix(key, "env:")
	if !ok || !reconcileEnvName.MatchString(env) {
		return "", errors.New("designate.stripe.key must be env:NAME: the probe reads the key from the environment too")
	}
	out.BaseURL = s.URL
	if s.URL == "" {
		out.BaseURL = "https://api.stripe.com"
	}
	out.SecretRefs = []SecretRef{{Name: "credential", Provider: "env", Ref: env, Header: "Authorization", Format: "Bearer {{secret}}", InjectOnRead: s.Reads}}
	if !s.Reads {
		note("designate.stripe.reads", false, "default: reads are sent without the key, so Stripe refuses them")
	}
	out.AllowRoutes = append(out.AllowRoutes, "POST /v1/"+resource)
	note("allow_routes", out.AllowRoutes, "template stripe: creating "+resource+" is the only write")
	out.Effect, out.DedupeRetention = string(EffectIdempotent), "24h"
	note("effect", "idempotent, 24h", "template stripe: Stripe answers a repeated Idempotency-Key from memory for at least a day")
	most := strconv.FormatInt(s.MaxAmount, 10)
	out.Policy.DenyIf = append(out.Policy.DenyIf, "amount > "+most, "amount <= 0")
	note("policy.deny_if", out.Policy.DenyIf, "from max_amount: a call that names no amount is refused too")
	if s.Currency != "" {
		out.Policy.Currency = s.Currency
		note("policy.currency", s.Currency, "from currency: a call in another one is refused, and one that names none")
	}
	if s.ApproveAbove != nil {
		if *s.ApproveAbove < 0 || *s.ApproveAbove > s.MaxAmount {
			return "", errors.New("designate.stripe.approve_above must be between 0 and max_amount")
		}
		out.RequireApproval = false
		out.Policy.Default = DefaultAllow
		note("policy.default", DefaultAllow, "from approve_above: a call up to it needs no operator")
		out.Policy.RequireApprovalIf = append(out.Policy.RequireApprovalIf, "amount > "+strconv.FormatInt(*s.ApproveAbove, 10))
		approvalWhy = "from approve_above: smaller calls are sent without an operator"
	}
	out.Reconcile = &ReconcileConfig{Driver: "stripe", Resource: resource, APIKeyEnv: env, BaseURL: s.URL, StampMetadata: true}
	note("probe", "stripe", "template stripe: looks for the object by the key that Seigo puts in its metadata")
	return approvalWhy, nil
}

var gitHubRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

var gitHubRoutes = map[string][]string{
	"comment": {"POST /repos/%s/issues/*/comments"},
	"issue":   {"POST /repos/%s/issues"},
	"pr":      {"POST /repos/%s/pulls"},
	"release": {"POST /repos/%s/releases"},
	"merge":   {"PUT /repos/%s/pulls/*/merge"},
}

func (g *v2GitHub) compile(out *TargetConfig, note func(string, any, string)) error {
	if !gitHubRepo.MatchString(g.Repo) || strings.Contains(g.Repo, "..") {
		return errors.New("designate.github.repo must be owner/name")
	}
	ops := g.Operations
	if len(ops) == 0 {
		ops = []string{"comment"}
		note("designate.github.operations", ops, "default: the least that is useful")
	}
	for _, op := range ops {
		routes := gitHubRoutes[op]
		if routes == nil {
			return fmt.Errorf("designate.github.operations: %q must be one of %s", op, strings.Join(sortedKeys(gitHubRoutes), ", "))
		}
		for _, r := range routes {
			out.AllowRoutes = append(out.AllowRoutes, fmt.Sprintf(r, g.Repo))
		}
	}
	note("allow_routes", out.AllowRoutes, "from repo and operations: every other write is refused")
	cred := &v2Credential{From: g.Token}
	if g.Token == "" {
		cred.From = "env:GITHUB_TOKEN"
		note("designate.github.token", cred.From, "default")
	}
	if !g.Reads {
		note("designate.github.reads", false, "default: reads are sent without the token, so private data stays private")
	}
	out.BaseURL = g.URL
	if g.URL == "" {
		out.BaseURL = "https://api.github.com"
	}
	out.Headers["X-GitHub-Api-Version"] = "2022-11-28"
	return cred.compile(out, g.Reads)
}

func (c *v2Credential) compile(out *TargetConfig, onRead bool) error {
	if c == nil {
		return nil
	}
	provider, ref, _ := strings.Cut(c.From, ":")
	if !slices.Contains([]string{"env", "file", "vault"}, provider) || ref == "" || provider == "env" && !reconcileEnvName.MatchString(ref) {
		// Do not repeat the value: it may be the secret itself.
		return errors.New("a credential must be env:NAME, file:/path or vault:path#field: this file holds no secrets")
	}
	r := SecretRef{Name: "credential", Provider: provider, Ref: ref, Header: c.Header, Format: c.Format, InjectOnRead: onRead}
	if r.Header == "" {
		r.Header = "Authorization"
	}
	if r.Format == "" {
		r.Format = "{{secret}}"
		if strings.EqualFold(r.Header, "Authorization") {
			r.Format = "Bearer {{secret}}"
		}
	}
	if !strings.Contains(r.Format, "{{secret}}") {
		return errors.New("a credential's format must contain {{secret}}")
	}
	out.SecretRefs = []SecretRef{r}
	return nil
}

// probeFields are the fields of each driver, besides those that all have.
var probeFields = map[string][]string{
	"http":     {"url", "headers", "secret_refs", "committed_status", "absent_status", "json_field", "json_equals", "json_absent_equals"},
	"sql":      {"sql_driver", "dsn", "dsn_env", "query", "args"},
	"postgres": {"dsn_env", "query", "args"},
	"stripe":   {"base_url", "api_key_env", "resource", "metadata_key", "stamp_metadata"},
	"github":   {"base_url", "token_env", "repo", "kind", "match"},
	"git":      {"repository", "base_ref", "base_sha", "branch", "verify_command", "signing_key_env"},
	"deploy":   {"url", "headers", "provider", "deployment_id", "revision_id", "id_field", "revision_field", "ready_field", "ready_value"},
	"object":   {"url", "headers", "expected_etag", "content_length", "metadata"},
	"cmd":      {"probe_cmd", "absent_exit_code"},
	"pack":     {"pack_file", "pack_attestation", "pack_key", "secret_refs"},
}

var commonProbeFields = []string{"timeout", "probe_inputs", "witnesses"}

// compileProbe reads "probe: {<driver>: {...}}". It returns nil if there is no
// probe.
func compileProbe(n *yaml.Node) (*ReconcileConfig, error) {
	if n.Kind == 0 {
		return nil, nil
	}
	drivers, names := strings.Join(sortedKeys(probeFields), ", "), []string{}
	n = target(n)
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			names = append(names, n.Content[i].Value)
		}
	}
	if len(names) != 1 {
		return nil, fmt.Errorf("line %d: name exactly one driver (%s), not %d: which one counts would be a guess", n.Line, drivers, len(names))
	}
	driver, body := names[0], target(n.Content[1])
	fields, ok := probeFields[driver]
	if !ok {
		return nil, fmt.Errorf("line %d: %q is no driver (%s)", n.Line, driver, drivers)
	}
	if body.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: %s needs its fields", body.Line, driver)
	}
	plain := *body
	plain.Content = nil
	var witnesses []ReconcileConfig
	for i := 0; i+1 < len(body.Content); i += 2 {
		k, v := body.Content[i], body.Content[i+1]
		if !slices.Contains(fields, k.Value) && !slices.Contains(commonProbeFields, k.Value) {
			return nil, fmt.Errorf("line %d: %s has no field %s (it has %s)", k.Line, driver, k.Value, strings.Join(slices.Concat(fields, commonProbeFields), ", "))
		}
		if k.Value != "witnesses" {
			plain.Content = append(plain.Content, k, v)
			continue
		}
		list := target(v)
		if list.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("line %d: witnesses must be a list of probes", v.Line)
		}
		for _, w := range list.Content {
			rc, err := compileProbe(w)
			if err != nil {
				return nil, fmt.Errorf("witness: %w", err)
			}
			witnesses = append(witnesses, *rc)
		}
	}
	rc := &ReconcileConfig{}
	if err := plain.Decode(rc); err != nil {
		return nil, err
	}
	rc.Driver, rc.Witnesses = driver, witnesses
	for k := range rc.Headers {
		if sensitiveHeader(k) {
			return nil, fmt.Errorf("the header %s holds a credential: this file holds no secrets, so use secret_refs", k)
		}
	}
	if strings.Contains(rc.DSN, "@") || strings.Contains(strings.ToLower(rc.DSN), "password") {
		return nil, errors.New("dsn holds a credential: this file holds no secrets, so put the DSN in an environment variable and name it in dsn_env")
	}
	return rc, nil
}

// target follows an alias.
func target(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// sensitiveHeader reports whether a header usually carries a credential.
func sensitiveHeader(name string) bool {
	n := strings.ToLower(name)
	return n == "cookie" || slices.ContainsFunc([]string{"authorization", "token", "secret", "password", "api-key", "apikey", "access-key", "signature"}, func(s string) bool { return strings.Contains(n, s) })
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
