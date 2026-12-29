package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Grants and allowlists. The version 2 compiler always sets them. A version 1 file
// that has neither agent_targets nor agent_apps leaves every agent every target, as
// it always did, and seigo serve warns about it. With one of the two, what neither
// names is refused. Each gate can only refuse more: none of them lets a call through
// that another one refuses.

// Grants maps the name of an agent to what it may reach. Nil means that no
// grants are in force. A map that is there refuses everyone it does not name.
type Grants map[string][]string

// IsZero keeps an empty map in the written form: it refuses everyone.
func (g Grants) IsZero() bool { return g == nil }

func (g Grants) allows(principal, name string) bool {
	return g == nil || slices.Contains(g[principal], name)
}

// AllowList is a list that refuses what it does not name. Nil means that the
// list is not in force, and an empty one refuses everything.
type AllowList []string

// IsZero keeps an empty list in the written form: it refuses everything.
func (l AllowList) IsZero() bool { return l == nil }

// AgentMayReach reports whether the grants let the agent send to the target,
// reads included.
func (c *Config) AgentMayReach(principal, target string) bool {
	return c == nil || c.AgentTargets.allows(principal, target)
}

// AgentMayUseApp reports whether the grants let the agent open shadow sessions
// of the app or clone it.
func (c *Config) AgentMayUseApp(principal, app string) bool {
	return c == nil || c.AgentApps.allows(principal, app)
}

// closeGrants makes a version 1 file that grants anything refuse everything else:
// a file with agent_targets alone opens no shadow app, and the other way round.
func (c *Config) closeGrants() {
	if c.AgentTargets == nil && c.AgentApps == nil {
		return
	}
	if c.AgentTargets == nil {
		c.AgentTargets = Grants{}
	}
	if c.AgentApps == nil {
		c.AgentApps = Grants{}
	}
}

// OpenToEveryAgent names the targets and shadow apps that every agent token reaches,
// because a version 1 file grants nothing.
func (c *Config) OpenToEveryAgent() []string {
	var out []string
	if c.AgentTargets == nil {
		out = append(out, sortedKeys(c.Targets)...)
	}
	if c.AgentApps == nil && c.Shadow != nil {
		for _, app := range sortedKeys(c.Shadow.Apps) {
			out = append(out, "shadow app "+app)
		}
	}
	return out
}

// AllowsRoute reports whether allow_routes lets a write through. Reads (GET,
// HEAD and OPTIONS) are not its business.
func (t TargetConfig) AllowsRoute(method, path string) bool {
	return t.AllowRoutes == nil || slices.ContainsFunc(t.AllowRoutes, func(rule string) bool {
		m, pattern, _ := strings.Cut(rule, " ")
		return m == method && matchRoute(pattern, path)
	})
}

// AllowsTool reports whether allow_tools lets a call of the MCP tool through.
func (t TargetConfig) AllowsTool(tool string) bool {
	return t.AllowTools == nil || slices.Contains(t.AllowTools, tool)
}

// ServesMCP reports whether the target has any MCP tool to offer.
func (t TargetConfig) ServesMCP() bool { return t.AllowTools == nil || len(t.AllowTools) > 0 }

// matchRoute compares segment by segment. A * stands for one segment that is
// not empty, and as the last one for everything below.
func matchRoute(pattern, path string) bool {
	want, got := strings.Split(pattern, "/"), strings.Split(path, "/")
	for i, w := range want {
		if i >= len(got) || w == "*" && got[i] == "" || w != "*" && w != got[i] {
			return false
		}
		if w == "*" && i == len(want)-1 {
			return true
		}
	}
	return len(got) == len(want)
}

var allowRoute = regexp.MustCompile(`^(POST|PUT|PATCH|DELETE) (/[^\s?#%]*)$`)

func checkRoute(rule string) error {
	m := allowRoute.FindStringSubmatch(rule)
	if m == nil {
		return fmt.Errorf("route %q must be \"METHOD /path\" with POST, PUT, PATCH or DELETE", rule)
	}
	for _, seg := range strings.Split(m[2], "/") {
		if seg == "." || seg == ".." || strings.Contains(seg, "*") && seg != "*" {
			return fmt.Errorf("route %q: a * stands for a whole segment, and . and .. are not allowed", rule)
		}
	}
	return nil
}

func (c *Config) validateGrants() error {
	var errs []error
	for name, t := range c.Targets {
		for _, r := range t.AllowRoutes {
			if err := checkRoute(r); err != nil {
				errs = append(errs, fmt.Errorf("target %q: %w", name, err))
			}
		}
		if slices.Contains(t.AllowTools, "") {
			errs = append(errs, fmt.Errorf("target %q: allow_tools has an empty name", name))
		}
	}
	for agent, targets := range c.AgentTargets {
		for _, t := range targets {
			if _, ok := c.Targets[t]; !ok {
				errs = append(errs, fmt.Errorf("agent %q: target %q is not configured under targets", agent, t))
			}
		}
	}
	for agent, apps := range c.AgentApps {
		for _, a := range apps {
			if c.Shadow == nil {
				errs = append(errs, fmt.Errorf("agent %q: there is no shadow app %q", agent, a))
			} else if _, ok := c.Shadow.Apps[a]; !ok {
				errs = append(errs, fmt.Errorf("agent %q: there is no shadow app %q", agent, a))
			}
		}
	}
	for _, m := range []map[string]string{c.AgentTokenEnv, c.OperatorTokenEnv} {
		for name, env := range m {
			if !reconcileEnvName.MatchString(env) {
				errs = append(errs, fmt.Errorf("the token of %q must be the name of an environment variable", name))
			}
		}
	}
	return errors.Join(errs...)
}

// Resolve returns the configured principals and their tokens: the literal ones
// of version 1 and those that an environment variable holds. A variable that is
// not set is an error. Without it the server would run with one identity less,
// or with no authentication at all.
func (c *Config) Resolve(getenv func(string) string) (agents, operators map[string]string, err error) {
	owner := map[string]string{}
	resolve := func(literal, env map[string]string) map[string]string {
		out := map[string]string{}
		for name, tok := range literal {
			if tok = strings.TrimSpace(tok); tok == "" {
				err = errors.Join(err, fmt.Errorf("the token of %s in seigo.yaml is blank", name))
				continue
			}
			out[strings.TrimSpace(name)] = tok
		}
		for name, v := range env {
			tok := strings.TrimSpace(getenv(v))
			switch other := owner[tok]; {
			case tok == "":
				err = errors.Join(err, fmt.Errorf("%s is not set: it holds the token of %s", v, name))
			case other != "":
				err = errors.Join(err, fmt.Errorf("%s and %s have the same token: nobody could tell them apart", other, name))
			default:
				owner[tok], out[name] = name, tok
			}
		}
		return out
	}
	return resolve(c.AgentTokens, c.AgentTokenEnv), resolve(c.OperatorTokens, c.OperatorTokenEnv), err
}

// rejectNullGrants refuses "allow_routes:" without a value. YAML reads that as
// a key that is not there, which would mean the opposite. It looks only where
// version 1 has these keys: elsewhere unknown keys are ignored.
func rejectNullGrants(root *yaml.Node) error {
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	null := func(m *yaml.Node, keys ...string) error {
		fields := effective(m)
		for _, k := range keys {
			if v, ok := fields[k]; ok && target(v).ShortTag() == "!!null" {
				return fmt.Errorf("line %d: %s has no value; write [] or {} to allow nothing", v.Line, k)
			}
		}
		return nil
	}
	err := null(root, "agent_targets", "agent_apps")
	if targets, ok := effective(root)["targets"]; ok {
		fields := effective(targets)
		for _, name := range sortedKeys(fields) {
			err = errors.Join(err, null(fields[name], "allow_routes", "allow_tools"))
		}
	}
	return err
}

// effective returns the fields of a mapping as YAML decodes them: aliases are
// followed, and a key of its own wins over a merged one (<<). It is only called
// on files that were decoded, so no anchor contains itself.
func effective(n *yaml.Node) map[string]*yaml.Node {
	out := map[string]*yaml.Node{}
	if n = target(n); n.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k := target(n.Content[i]); k.ShortTag() != "!!merge" {
			out[k.Value] = n.Content[i+1]
		}
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].ShortTag() != "!!merge" {
			continue
		}
		from := []*yaml.Node{n.Content[i+1]}
		if v := target(n.Content[i+1]); v.Kind == yaml.SequenceNode {
			from = v.Content
		}
		for _, m := range from {
			for k, v := range effective(m) {
				if _, ok := out[k]; !ok { // the first one wins
					out[k] = v
				}
			}
		}
	}
	return out
}
