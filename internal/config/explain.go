package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sheringfords/seigo/internal/proof"
)

// Explanation is what seigo config explain shows: what a file means after it
// was compiled. It names every place where a secret is expected and never its
// value. Of a URL it holds no user, password, query value or fragment. A secret
// in free text, such as a URL path or a command, cannot be recognized.
type Explanation struct {
	File    string `json:"file"`
	Version int    `json:"version"`
	Project string `json:"project,omitempty"`
	// DefaultDeny is true when an agent reaches only what is granted to it.
	DefaultDeny bool              `json:"default_deny"`
	Agents      []PrincipalAccess `json:"agents"`
	Operators   []PrincipalAccess `json:"operators"`
	Targets     []TargetSummary   `json:"targets"`
	ShadowApps  []ShadowSummary   `json:"shadow_apps,omitempty"`
	Secrets     []SecretPlace     `json:"secrets"`
	Defaults    []Note            `json:"defaults"`
	Warnings    []string          `json:"warnings"`
	// Effective is the result as a version 1 file, without secrets.
	Effective string `json:"effective_yaml"`
}

// PrincipalAccess is one principal and what it may reach.
type PrincipalAccess struct {
	Name    string   `json:"name"`
	Token   string   `json:"token"` // where the token comes from
	Tenant  string   `json:"tenant,omitempty"`
	Targets []string `json:"targets,omitempty"`
	Apps    []string `json:"apps,omitempty"`
}

// TargetSummary is one target as the gates see it.
type TargetSummary struct {
	Name     string `json:"name"`
	Template string `json:"template,omitempty"`
	BaseURL  string `json:"base_url"`
	Worker   bool   `json:"worker,omitempty"`
	// Writes and Tools are nil when no allowlist is in force.
	Writes          []string `json:"writes"`
	Tools           []string `json:"tools"`
	Approval        string   `json:"approval"`
	Intent          string   `json:"intent"` // how a repeat is told from a second write
	DenyIf          []string `json:"deny_if,omitempty"`
	Effect          string   `json:"effect,omitempty"`
	Probe           string   `json:"probe"`
	CredentialReads bool     `json:"credential_on_reads"`
	ShadowOnly      bool     `json:"shadow_only,omitempty"`
	Agents          []string `json:"agents"`
}

// ShadowSummary is one shadow app: who promotes, and what judges a candidate.
type ShadowSummary struct {
	Name     string   `json:"name"`
	Tenant   string   `json:"tenant"`
	Stewards []string `json:"stewards"`
	Command  []string `json:"verify_command,omitempty"`
	// TestPaths are the verifier_test_paths, which no candidate may change.
	TestPaths []string `json:"verifier_test_paths,omitempty"`
	// AbsentTestPaths are those that the repository need not have.
	AbsentTestPaths []string `json:"verifier_absent_test_paths,omitempty"`
}

// SecretPlace is one place where a secret is expected. The value never appears.
type SecretPlace struct {
	For    string `json:"for"`
	Source string `json:"source"` // env:NAME, file:/path, vault:path#field or seigo.yaml
	Status string `json:"status"` // set, missing, not checked or in the file
}

// Everyone stands for all agents in an Explanation without grants.
const Everyone = "(every agent)"

// Explain compiles the file and describes the result.
func Explain(path string) (*Explanation, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	c, comp, err := parse(path, data)
	if err != nil {
		return nil, err
	}
	e := &Explanation{File: path, Version: 1, DefaultDeny: c.AgentTargets != nil,
		Agents: []PrincipalAccess{}, Operators: []PrincipalAccess{}, Targets: []TargetSummary{}, Secrets: []SecretPlace{}, Defaults: []Note{}, Warnings: []string{}}
	if comp != nil {
		e.Version, e.Project, e.Defaults = 2, comp.Project, comp.Notes
	}
	warn := func(format string, args ...any) { e.Warnings = append(e.Warnings, fmt.Sprintf(format, args...)) }

	principals := func(role string, literal, env map[string]string, more []string) []PrincipalAccess {
		out := []PrincipalAccess{}
		names := slices.Concat(sortedKeys(literal), sortedKeys(env), more)
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			p := PrincipalAccess{Name: name, Tenant: c.PrincipalTenants[name], Token: "client certificate or a serve flag"}
			if v := env[name]; v != "" {
				p.Token = "env:" + v
				e.secret(role+" "+name, "env", v)
			} else if _, ok := literal[name]; ok {
				p.Token = "in seigo.yaml"
				e.Secrets = append(e.Secrets, SecretPlace{For: role + " " + name, Source: "seigo.yaml", Status: "in the file"})
				warn("the token of %s %s stands in the file: whoever reads the file has it", role, name)
			}
			if role == "agent" {
				p.Targets, p.Apps = c.AgentTargets[name], c.AgentApps[name]
				if c.AgentTargets == nil {
					p.Targets = sortedKeys(c.Targets)
				}
			}
			out = append(out, p)
		}
		return out
	}
	e.Agents = principals("agent", c.AgentTokens, c.AgentTokenEnv, sortedKeys(c.AgentTargets))
	operators := slices.Clone(c.GlobalOperators)
	if c.Shadow != nil {
		for _, app := range c.Shadow.Apps {
			operators = append(operators, app.Stewards...)
		}
	}
	e.Operators = principals("operator", c.OperatorTokens, c.OperatorTokenEnv, operators)
	if c.AgentTargets == nil && len(c.Targets) > 0 {
		warn("every agent reaches every target; agent_targets, or version: 2, grants targets to agents one by one")
	}

	probeSecrets := func(where string, rc *ReconcileConfig) {
		for _, r := range probes(rc) {
			for _, ref := range r.SecretRefs {
				e.secret(where, ref.Provider, ref.Ref)
			}
			for _, name := range []string{r.APIKeyEnv, r.TokenEnv, r.DSNEnv, r.SigningKeyEnv} {
				if name != "" {
					e.secret(where, "env", name)
				}
			}
			switch {
			case r.Driver == "stripe" && r.APIKeyEnv == "" && r.APIKey == "":
				e.secret(where, "env", "STRIPE_API_KEY")
			case r.Driver == "github" && r.TokenEnv == "" && r.Token == "":
				e.secret(where, "env", "GITHUB_TOKEN")
			case r.APIKey != "" || r.Token != "" || strings.Contains(r.DSN, "@"):
				e.Secrets = append(e.Secrets, SecretPlace{For: where, Source: "seigo.yaml", Status: "in the file"})
				warn("the secret of the %s stands in the file: whoever reads the file has it", where)
			}
		}
	}
	for _, name := range sortedKeys(c.Targets) {
		t := c.Targets[name]
		s := TargetSummary{Name: name, BaseURL: redactURL(t.BaseURL), Worker: t.Worker, Writes: t.AllowRoutes, Tools: t.AllowTools, Effect: t.Effect, Probe: "none", ShadowOnly: c.Shadow.ExclusiveTarget(name), Agents: []string{}}
		if comp != nil {
			s.Template = comp.Templates[name]
		}
		s.Approval, s.Intent = approval(t), t.IntentRule()
		if t.Policy != nil {
			s.DenyIf = t.Policy.DenyIf
			if len(t.Policy.AutoApproveIf) > 0 {
				warn("target %s: auto_approve_if lets writes through without an operator", name)
			}
		}
		if t.Reconcile != nil {
			s.Probe = t.Reconcile.Driver
			probeSecrets("probe of target "+name, t.Reconcile)
		}
		for _, r := range t.SecretRefs {
			e.secret("target "+name, r.Provider, r.Ref)
			s.CredentialReads = s.CredentialReads || r.InjectOnRead
		}
		for k := range t.Headers {
			if sensitiveHeader(k) {
				e.Secrets = append(e.Secrets, SecretPlace{For: "target " + name, Source: "seigo.yaml", Status: "in the file"})
				warn("target %s: the header %s stands in the file: whoever reads the file has it", name, k)
			}
		}
		for _, agent := range sortedKeys(c.AgentTargets) {
			if c.AgentMayReach(agent, name) {
				s.Agents = append(s.Agents, agent)
			}
		}
		if c.AgentTargets == nil {
			s.Agents = []string{Everyone}
		} else if len(s.Agents) == 0 {
			warn("target %s: no agent may reach it", name)
		}
		e.Targets = append(e.Targets, s)
	}
	for _, name := range sortedKeys(c.Actions) {
		if rc := c.Actions[name].Reconcile; rc != nil {
			probeSecrets("probe of action "+name, rc)
		}
	}
	if c.Shadow != nil {
		for _, name := range sortedKeys(c.Shadow.Apps) {
			app := c.Shadow.Apps[name]
			e.ShadowApps = append(e.ShadowApps, ShadowSummary{Name: name, Tenant: app.TenantID(), Stewards: app.Stewards, Command: app.VerifyCommand, TestPaths: app.VerifierTestPaths, AbsentTestPaths: app.VerifierAbsentTestPaths})
			if app.Repository != "" && len(app.VerifierTestPaths) == 0 {
				warn("shadow app %s: no verifier_test_paths, so a candidate may change the tests that judge it", name)
			}
			if db := app.Database; db != nil {
				for _, v := range db.SecretEnv() {
					e.secret("database of shadow app "+name, "env", v)
				}
			}
		}
	}
	if err := e.redactAll(); err != nil {
		return nil, err
	}
	e.Effective, err = effectiveYAML(c)
	return e, err
}

// approval says in words when an operator decides about a write.
func approval(t TargetConfig) string {
	var p PolicyConfig
	if t.Policy != nil {
		p = *t.Policy
	}
	if normalizeEffect(t.Effect) == EffectPivot {
		// It holds whatever the policy would let through. It allows nothing.
		p.RequireApprovalIf = append(slices.Clone(p.RequireApprovalIf), p.AutoApproveIf...)
		p.AutoApproveIf = nil
		if p.Default == DefaultAllow {
			p.Default = DefaultRequireApproval
		}
	}
	var parts []string
	if len(p.RequireApprovalIf) > 0 {
		parts = append(parts, "if "+strings.Join(p.RequireApprovalIf, " or "))
	}
	auto := strings.Join(p.AutoApproveIf, " or ")
	switch {
	case p.Default == DefaultRequireApproval, t.RequireApproval && p.Default != DefaultDeny:
		if auto == "" {
			return "always"
		}
		parts = append(parts, "otherwise unless "+auto)
	case p.Default == DefaultAllow:
		if len(parts) == 0 {
			return "never"
		}
	case auto == "":
		parts = append(parts, "any other write is refused")
	default:
		parts = append(parts, "never if "+auto, "any other write is refused")
	}
	return strings.Join(parts, ", ")
}

func probes(rc *ReconcileConfig) []ReconcileConfig {
	return append([]ReconcileConfig{*rc}, rc.Witnesses...)
}

func (e *Explanation) secret(what, provider, ref string) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	s := SecretPlace{For: what, Source: provider + ":" + ref, Status: "not checked"}
	switch provider {
	case "env":
		s.Status = "missing"
		if strings.TrimSpace(os.Getenv(ref)) != "" {
			s.Status = "set"
		}
	case "file":
		s.Status = "missing"
		if st, err := os.Stat(ref); err == nil {
			s.Status = "set"
			if st.Mode().Perm()&0o077 != 0 {
				e.Warnings = append(e.Warnings, fmt.Sprintf("%s: other users can read %s; run chmod 600", what, ref))
			}
		}
	}
	if !slices.Contains(e.Secrets, s) {
		e.Secrets = append(e.Secrets, s)
	}
}

// publicHeaders are the headers whose values are shown.
var publicHeaders = []string{"accept", "content-type", "user-agent", "x-github-api-version", "stripe-version"}

var (
	anyURL     = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://\S+`)
	queryValue = regexp.MustCompile(`([?&][^=&\s]+=)[^&\s]*`)
)

// redactURL removes the user and password, every query value and the fragment
// of a URL, whatever their names are. It cannot know a secret in the path.
func redactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if _, err := url.Parse(raw); err != nil {
		return redacted
	}
	raw, fragment, _ := strings.Cut(raw, "#")
	raw, query, _ := strings.Cut(raw, "?")
	if scheme, rest, ok := strings.Cut(raw, "://"); ok {
		host, path, slash := strings.Cut(rest, "/")
		if i := strings.LastIndex(host, "@"); i >= 0 {
			host = redacted + host[i:]
		}
		if raw = scheme + "://" + host; slash {
			raw += "/" + path
		}
	}
	if query != "" {
		parts := strings.Split(query, "&")
		for i, p := range parts {
			if name, _, ok := strings.Cut(p, "="); ok {
				parts[i] = name + "=" + redacted
			} else if p != "" {
				parts[i] = redacted
			}
		}
		raw += "?" + strings.Join(parts, "&")
	}
	if fragment != "" {
		raw += "#" + redacted
	}
	return raw
}

// RedactText removes the same from every URL in a text, and bearer tokens. It
// reads up to the next space, so it may take a closing quote along.
func RedactText(s string) string {
	s = anyURL.ReplaceAllStringFunc(proof.RedactTextSecrets(s), redactURL)
	return queryValue.ReplaceAllString(s, "${1}"+redacted)
}

// redactAll does this to every text of an Explanation.
func (e *Explanation) redactAll() error {
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	var walk func(any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case string:
			return RedactText(v)
		case []any:
			for i := range v {
				v[i] = walk(v[i])
			}
		case map[string]any:
			for k := range v {
				v[k] = walk(v[k])
			}
		}
		return v
	}
	if raw, err = json.Marshal(walk(v)); err != nil {
		return err
	}
	*e = Explanation{}
	return json.Unmarshal(raw, e)
}

const redacted = "[redacted]"

// effectiveYAML writes c as a version 1 file in which every value that can be
// a secret is replaced.
func effectiveYAML(c *Config) (string, error) {
	var root yaml.Node
	if err := root.Encode(c); err != nil {
		return "", err
	}
	redactNode(&root, "")
	raw, err := yaml.Marshal(&root)
	return string(raw), err
}

func redactNode(n *yaml.Node, parent string) {
	if n.Kind != yaml.MappingNode {
		for _, child := range n.Content {
			redactNode(child, parent)
		}
		if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
			n.Value = RedactText(n.Value)
		}
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i].Value, n.Content[i+1]
		hide := false
		switch parent {
		case "agent_tokens", "operator_tokens":
			hide = true
		case "headers":
			hide = !slices.Contains(publicHeaders, strings.ToLower(k))
		default:
			hide = k == "api_key" || k == "token" || k == "dsn"
		}
		switch {
		case hide && v.Kind == yaml.ScalarNode:
			v.SetString(redacted)
		case v.Kind == yaml.ScalarNode && (strings.HasSuffix(k, "url")):
			v.Value = redactURL(v.Value)
		default:
			redactNode(v, k)
		}
	}
}
