package config

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultIdentityWindow is for how long a call that is over counts as the same effect.
const DefaultIdentityWindow = 24 * time.Hour

// EffectIdentity says which parameters name an effect. A new key with the same values
// as another recent call waits for an operator.
type EffectIdentity struct {
	Fields []string
	Window time.Duration
}

// IdentityFields are the names of an effect_identity.
type IdentityFields []string

// IdentityFor returns the identity of a call of an MCP tool or worker action, or, if
// tool is empty, of a REST write. The one of the tool or route counts before the one
// of the target, also when it is empty: then the call has no identity.
func (t TargetConfig) IdentityFor(tool, method, path string) EffectIdentity {
	fields := t.EffectIdentity
	if own, ok := t.ToolEffectIdentity[tool]; ok && tool != "" {
		fields = own
	} else if tool == "" {
		// Sorted backwards a * comes after every name, so the exact route wins.
		for _, rule := range slices.Backward(slices.Sorted(maps.Keys(t.RouteEffectIdentity))) {
			if m, pattern, _ := strings.Cut(rule, " "); m == method && matchRoute(pattern, path) {
				fields = t.RouteEffectIdentity[rule]
				break
			}
		}
	}
	return EffectIdentity{Fields: fields, Window: identityWindow(t.EffectIdentityWindow)}
}

// Identity is the declared identity of the action.
func (a Action) Identity() EffectIdentity {
	return EffectIdentity{Fields: a.EffectIdentity, Window: identityWindow(a.EffectIdentityWindow)}
}

func identityWindow(s string) time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(s)); err == nil && d > 0 {
		return d
	}
	return DefaultIdentityWindow
}

// LongestWindow is the longest time after its end for which some rule of c still counts a
// run: an effect_identity_window, a dedupe_retention or the window of a policy.
func (c *Config) LongestWindow() time.Duration {
	longest := DefaultIdentityWindow
	count := func(windows ...string) {
		for _, w := range windows {
			if d, err := time.ParseDuration(strings.TrimSpace(w)); err == nil {
				longest = max(longest, d)
			}
		}
	}
	if c.CircuitBreaker != nil {
		count(c.CircuitBreaker.Window)
	}
	for _, a := range c.Actions {
		count(a.EffectIdentityWindow, a.DedupeRetention)
		if a.Policy != nil {
			count(a.Policy.Window)
		}
	}
	for _, t := range c.Targets {
		count(t.EffectIdentityWindow, t.DedupeRetention)
		for _, d := range t.ToolDedupeRetention {
			count(d)
		}
		if t.Policy != nil {
			count(t.Policy.Window)
		}
	}
	return longest
}

var identityField = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

func (f IdentityFields) check() error {
	seen := map[string]bool{}
	for _, name := range f {
		if !identityField.MatchString(name) {
			return fmt.Errorf("effect_identity: %q is no name of a parameter", name)
		}
		if seen[name] {
			return fmt.Errorf("effect_identity names %q twice", name)
		}
		seen[name] = true
	}
	return nil
}

func checkIdentityWindow(window string, declared bool) error {
	if window == "" {
		return nil
	}
	if d, err := time.ParseDuration(strings.TrimSpace(window)); err != nil || d <= 0 {
		return fmt.Errorf("effect_identity_window %q must be a positive duration", window)
	}
	if !declared {
		return errors.New("effect_identity_window has no use without effect_identity")
	}
	return nil
}

func (t TargetConfig) validateIdentity() error {
	errs := []error{t.EffectIdentity.check()}
	for tool, fields := range t.ToolEffectIdentity {
		if strings.TrimSpace(tool) == "" || !t.AllowsTool(tool) {
			errs = append(errs, fmt.Errorf("tool_effect_identity names the tool %q, which may not be called", tool))
		}
		errs = append(errs, fields.check())
	}
	for route, fields := range t.RouteEffectIdentity {
		errs = append(errs, checkRoute(route), fields.check())
	}
	if t.Worker && len(t.RouteEffectIdentity) > 0 {
		errs = append(errs, errors.New("a worker target has no route_effect_identity: name its actions in tool_effect_identity"))
	}
	declared := len(t.EffectIdentity)+len(t.ToolEffectIdentity)+len(t.RouteEffectIdentity) > 0
	return errors.Join(append(errs, checkIdentityWindow(t.EffectIdentityWindow, declared))...)
}

func (a Action) validateIdentity() error {
	return errors.Join(a.EffectIdentity.check(), checkIdentityWindow(a.EffectIdentityWindow, len(a.EffectIdentity) > 0))
}

// CallersNeedKeys returns the targets with writes for which no effect_identity is
// declared, not even for a tool or a route: a call to them without a key of its own is
// refused.
func (c *Config) CallersNeedKeys() (names []string) {
	for _, name := range sortedKeys(c.Targets) {
		if t := c.Targets[name]; !t.Worker && len(t.EffectIdentity)+len(t.ToolEffectIdentity)+len(t.RouteEffectIdentity) == 0 && (normalizeEffect(t.Effect) != EffectReadOnly || t.ServesMCP()) && !t.takesNoWrites() {
			names = append(names, name)
		}
	}
	return names
}

// takesNoWrites reports whether lists of routes and tools leave no write.
func (t TargetConfig) takesNoWrites() bool {
	if t.AllowRoutes == nil || t.AllowTools == nil || len(t.AllowRoutes) > 0 {
		return false
	}
	for _, tool := range t.AllowTools {
		if t.EffectFor(tool) != EffectReadOnly {
			return false
		}
	}
	return true
}

// IntentRule says how the writes of a target name their intent.
func (t TargetConfig) IntentRule() string {
	if len(t.EffectIdentity) == 0 {
		return "each write brings a key of its own"
	}
	return "a key of the caller, or else " + strings.Join(t.EffectIdentity, ", ")
}
