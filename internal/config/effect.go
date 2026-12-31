package config

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"
)

// EffectClass is the RFC-002 effect taxonomy of an action, target, or MCP tool.
type EffectClass string

const (
	// EffectUnspecified keeps v0.5 semantics (probe-gated retry, policy-driven approval).
	EffectUnspecified EffectClass = ""
	// EffectReadOnly performs no external write: free to retry, never fenced.
	EffectReadOnly EffectClass = "read_only"
	// EffectIdempotent writes, but the target dedupes on Idempotency-Key, so a
	// bounded same-key re-dispatch of an UNCERTAIN run is safe without a probe.
	EffectIdempotent EffectClass = "idempotent"
	// EffectCompensatable writes and can be semantically undone by an inverse
	// action; UNCERTAIN runs are retried only after an authoritative probe.
	EffectCompensatable EffectClass = "compensatable"
	// EffectPivot is irreversible: always approved, always fenced, never
	// retried automatically (even on CONFIRMED_ABSENT).
	EffectPivot EffectClass = "pivot"
)

// EffectRules are the kernel rules derived from an EffectClass (RFC-002 §3).
type EffectRules struct {
	// Passthrough: proxies forward the call without creating a durable run.
	Passthrough bool
	// ForceApproval: an operator approval is required regardless of policy.
	ForceApproval bool
	// ForceFencing: a resource fence is mandatory; when no resource key is
	// supplied the action/target operation itself is used as the resource.
	ForceFencing bool
	// RequireReconcile: config must declare an authoritative reconcile driver
	// (or, for CLI actions, a verify_cmd).
	RequireReconcile bool
	// RequireCompensation: CLI actions must declare compensate_action.
	RequireCompensation bool
	// ForbidReconcile: declaring a reconcile driver/compensation is a config error.
	ForbidReconcile bool
	// RetryWithoutProbe: an UNCERTAIN run may be re-dispatched (bounded, same
	// idempotency key, fresh lease generation) without an authoritative probe.
	RetryWithoutProbe bool
	// AllowAbsentRetry: a CONFIRMED_ABSENT probe verdict can permit one
	// controlled retry (see AbsentRetryAllowed).
	AllowAbsentRetry bool
}

// AllEffectClasses lists the declarable effect classes in deterministic order.
func AllEffectClasses() []EffectClass {
	return []EffectClass{EffectReadOnly, EffectIdempotent, EffectCompensatable, EffectPivot}
}

// AbsentRetryAllowed reports whether a CONFIRMED_ABSENT probe may lead to one
// automatic retry of an effect of class c, and why not. A target that dedupes
// makes a late first request harmless (idempotent), and there is nothing to
// repeat for read_only. For the other classes only time says that the first
// request cannot arrive any more, so an operator has to opt in
// (allow_timed_absent_retry). A pivot is never retried.
func AbsentRetryAllowed(c EffectClass, optIn bool) (bool, string) {
	switch {
	case !RulesFor(c).AllowAbsentRetry:
		return false, fmt.Sprintf("effect class %s: CONFIRMED_ABSENT requires human reconciliation, never automatic retry", c)
	case optIn || c == EffectIdempotent || c == EffectReadOnly:
		return true, ""
	}
	return false, "CONFIRMED_ABSENT leads to no automatic retry here, since only time says that the first request cannot still arrive: reconcile the run, or let an operator set allow_timed_absent_retry"
}

// ParseEffect parses a configured effect class name ("" = unspecified).
func ParseEffect(s string) (EffectClass, error) {
	switch c := EffectClass(strings.ToLower(strings.TrimSpace(s))); c {
	case EffectUnspecified, EffectReadOnly, EffectIdempotent, EffectCompensatable, EffectPivot:
		return c, nil
	default:
		return EffectPivot, fmt.Errorf("unknown effect class %q (expected read_only, idempotent, compensatable, or pivot)", s)
	}
}

// normalizeEffect parses s, failing closed to the most restrictive class (pivot)
// for values that were never validated (e.g. programmatically built configs).
func normalizeEffect(s string) EffectClass {
	c, err := ParseEffect(s)
	if err != nil {
		return EffectPivot
	}
	return c
}

// RulesFor returns the kernel rules for an effect class.
func RulesFor(c EffectClass) EffectRules {
	switch c {
	case EffectReadOnly:
		return EffectRules{Passthrough: true, ForbidReconcile: true, RetryWithoutProbe: true, AllowAbsentRetry: true}
	case EffectIdempotent:
		return EffectRules{RetryWithoutProbe: true, AllowAbsentRetry: true}
	case EffectCompensatable:
		return EffectRules{RequireReconcile: true, RequireCompensation: true, AllowAbsentRetry: true}
	case EffectPivot:
		return EffectRules{ForceApproval: true, ForceFencing: true, RequireReconcile: true}
	default:
		return EffectRules{AllowAbsentRetry: true}
	}
}

// ActionRules adapts RulesFor to a local CLI action. Seigo cannot observe that a
// shell command is side-effect free, so a read_only action is NOT a passthrough
// and its UNCERTAIN runs stay probe-gated: it must declare a reconcile driver
// (RFC-002 §3.2).
func ActionRules(c EffectClass) EffectRules {
	r := RulesFor(c)
	if c == EffectReadOnly {
		r.Passthrough = false
		r.RetryWithoutProbe = false
		r.ForbidReconcile = false
		r.RequireReconcile = true
	}
	return r
}

// EffectClass returns the action's declared effect class.
func (a Action) EffectClass() EffectClass { return normalizeEffect(a.Effect) }

// EffectRules returns the kernel rules for the action (see ActionRules).
func (a Action) EffectRules() EffectRules { return ActionRules(a.EffectClass()) }

// EffectFor resolves the effect class of a target operation: the per-tool
// override in tool_effects (MCP), else the target-level effect. A target-level
// read_only is never inherited by an MCP tool (RFC-002 §3.2): a tool is
// read_only only when tool_effects names it explicitly.
//
// A tool counts as idempotent only if its call carries the key (KeyPlaceFor): without
// that, nothing keeps a second call from having a second effect.
func (t TargetConfig) EffectFor(tool string) EffectClass {
	c := t.declaredEffect(tool)
	if _, ok := t.KeyPlaceFor(tool); c == EffectIdempotent && tool != "" && !t.Worker && !ok {
		return EffectUnspecified
	}
	return c
}

func (t TargetConfig) declaredEffect(tool string) EffectClass {
	if tool != "" {
		if v, ok := t.ToolEffects[tool]; ok {
			return normalizeEffect(v)
		}
		if c := normalizeEffect(t.Effect); c != EffectReadOnly {
			return c
		}
		return EffectUnspecified
	}
	return normalizeEffect(t.Effect)
}

// EffectForRequest resolves the effect class of a REST request. A target-level
// read_only applies only to requests that match a read_only_routes entry
// (method + segment-aware path prefix); every other mutating request on the
// target keeps the unspecified (durable, probe-gated) semantics.
func (t TargetConfig) EffectForRequest(method, cleanPath string) EffectClass {
	c := normalizeEffect(t.Effect)
	if c != EffectReadOnly {
		return c
	}
	for _, rt := range t.ReadOnlyRoutes {
		m, prefix, err := parseReadOnlyRoute(rt)
		if err == nil && m == strings.ToUpper(method) && pathHasPrefix(cleanPath, prefix) {
			return EffectReadOnly
		}
	}
	return EffectUnspecified
}

// DeclaresEffect reports whether the target declares an effect for tool
// (either via tool_effects or a non-read_only target-level effect).
func (t TargetConfig) DeclaresEffect(tool string) bool {
	if _, ok := t.ToolEffects[tool]; ok && tool != "" {
		return true
	}
	c := normalizeEffect(t.Effect)
	if tool != "" && c == EffectReadOnly {
		return false
	}
	return strings.TrimSpace(t.Effect) != ""
}

// DedupeRetentionFor returns the declared upstream Idempotency-Key retention
// for a target operation (per-tool override, else target-level). Zero means
// undeclared.
func (t TargetConfig) DedupeRetentionFor(tool string) time.Duration {
	if tool != "" {
		if v, ok := t.ToolDedupeRetention[tool]; ok {
			d, _ := time.ParseDuration(strings.TrimSpace(v))
			return d
		}
	}
	d, _ := time.ParseDuration(strings.TrimSpace(t.DedupeRetention))
	return d
}

// DedupeRetentionDuration returns the action's declared dedupe retention.
func (a Action) DedupeRetentionDuration() time.Duration {
	d, _ := time.ParseDuration(strings.TrimSpace(a.DedupeRetention))
	return d
}

// IdempotentRetryWindow is how long after a run was created a probe-free
// same-key retry of an idempotent effect stays safe: half of the target's
// declared dedupe retention, so the retry always lands well inside the window
// in which the target still remembers the key (RFC-002 §4.3).
func IdempotentRetryWindow(retention time.Duration) time.Duration {
	if retention <= 0 {
		return 0
	}
	return retention / 2
}

// ProbeFreeRetryAllowed reports whether rules permit re-dispatching an UNCERTAIN
// run created at createdAt (RFC3339) without an authoritative probe. For an
// idempotent effect the run must still be inside IdempotentRetryWindow.
func ProbeFreeRetryAllowed(c EffectClass, rules EffectRules, retention time.Duration, createdAt string, now time.Time) bool {
	if !rules.RetryWithoutProbe {
		return false
	}
	if c != EffectIdempotent {
		return true
	}
	window := IdempotentRetryWindow(retention)
	created, err := time.Parse(time.RFC3339Nano, createdAt)
	if window <= 0 || err != nil {
		return false
	}
	// A clock that went back does not say how old the run is.
	age := now.Sub(created)
	return age >= 0 && age < window
}

// ClockWentBack reports whether now is before a time that was recorded already. An age
// that such a clock measures is too small, and says nothing about a retention window.
func ClockWentBack(recordedAt string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(recordedAt))
	return err == nil && now.Before(t)
}

// AllowsReadRoute reports whether (method, cleanPath) matches an entry in
// read_only_routes.
func (t TargetConfig) AllowsReadRoute(method, cleanPath string) bool {
	upper := strings.ToUpper(method)
	for _, rt := range t.ReadOnlyRoutes {
		m, prefix, err := parseReadOnlyRoute(rt)
		if err == nil && m == upper && pathHasPrefix(cleanPath, prefix) {
			return true
		}
	}
	return false
}

// parseReadOnlyRoute parses "METHOD /path/prefix".
func parseReadOnlyRoute(s string) (method, prefix string, err error) {
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return "", "", fmt.Errorf("read_only_routes entry %q must be \"METHOD /path\"", s)
	}
	method = strings.ToUpper(fields[0])
	switch method {
	case "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE":
	default:
		return "", "", fmt.Errorf("read_only_routes entry %q: method must be GET, HEAD, OPTIONS, POST, PUT, PATCH, or DELETE", s)
	}
	prefix = fields[1]
	if !strings.HasPrefix(prefix, "/") || strings.ContainsAny(prefix, "?#%*") || path.Clean(prefix) != strings.TrimSuffix(prefix, "/") && prefix != "/" {
		return "", "", fmt.Errorf("read_only_routes entry %q: path must be a clean absolute path without query, fragment, escapes, or wildcards", s)
	}
	return method, strings.TrimSuffix(prefix, "/"), nil
}

// DefaultQuiescenceGrace is the grace margin added to a target/action timeout
// before a CONFIRMED_ABSENT probe may authorize an automatic retry on a
// non-idempotent operation (RFC-001/SeigoKernel.tla quiescence invariant).
const DefaultQuiescenceGrace = 5 * time.Second

// AbsentRetryQuiescenceCheck enforces the RFC-001/SeigoKernel.tla delivery
// quiescence rule before permitting an absence-based controlled retry:
//   - If class == EffectIdempotent and run age since createdAtUTC is within
//     dedupeRetention, target dedupe protects against delayed delivery so retry
//     is safe immediately (B5: uses CreatedAt so dispatch timeout never stretches
//     the dedupe retention window).
//   - Otherwise (non-idempotent), elapsed time since last dispatch/update
//     (updatedAtUTC) must exceed dispatchTimeout + grace; before that window,
//     the original request may still be queued in flight, so Seigo fails closed.
func AbsentRetryQuiescenceCheck(class EffectClass, createdAtUTC, updatedAtUTC string, now time.Time, dispatchTimeout, grace, dedupeRetention time.Duration) (bool, string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if class == EffectIdempotent {
		if ClockWentBack(updatedAtUTC, now) {
			return false, "the clock is behind the last change of the run, so the age of the key is not known"
		}
		if ProbeFreeRetryAllowed(class, RulesFor(class), dedupeRetention, createdAtUTC, now) {
			return true, ""
		}
		return false, fmt.Sprintf("effect idempotent dedupe_retention (%s) elapsed since created_at", dedupeRetention)
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(updatedAtUTC))
	if err != nil {
		t, err = time.Parse(time.RFC3339, strings.TrimSpace(updatedAtUTC))
	}
	if err != nil {
		return false, "delivery quiescence cannot be verified (missing/invalid run timestamp)"
	}
	elapsed := now.Sub(t)
	if elapsed < 0 {
		elapsed = 0
	}
	if dispatchTimeout <= 0 {
		dispatchTimeout = DefaultTimeout
	}
	if grace < 0 {
		grace = DefaultQuiescenceGrace
	}
	window := dispatchTimeout + grace
	if elapsed < window {
		rem := (window - elapsed).Round(time.Millisecond)
		return false, fmt.Sprintf("delivery quiescence window not yet elapsed (%s remaining of %s; original effect may still be in flight)", rem, window)
	}
	return true, ""
}

// pathHasPrefix is a segment-aware prefix match: "/search" matches "/search"
// and "/search/x" but never "/searches".
func pathHasPrefix(p, prefix string) bool {
	if prefix == "" {
		return true
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

func validateActionEffect(name string, act Action, all map[string]Action) error {
	c, err := ParseEffect(act.Effect)
	if err != nil {
		return fmt.Errorf("action %q: %w", name, err)
	}
	comp := strings.TrimSpace(act.CompensateAction)
	if comp != "" {
		if comp == name {
			return fmt.Errorf("action %q: compensate_action cannot reference itself", name)
		}
		if _, ok := all[comp]; !ok {
			return fmt.Errorf("action %q: compensate_action %q is not a configured action", name, comp)
		}
	}
	rules := ActionRules(c)
	hasCheck := act.Reconcile != nil || strings.TrimSpace(act.VerifyCmd) != ""
	if c == EffectReadOnly {
		if act.Reconcile == nil {
			return fmt.Errorf("action %q: effect read_only on a CLI action requires a reconcile driver (Seigo cannot observe that a command is side-effect free)", name)
		}
		if comp != "" {
			return fmt.Errorf("action %q: effect read_only has no external effect to compensate", name)
		}
	}
	if rules.RequireReconcile && !hasCheck {
		return fmt.Errorf("action %q: effect %s requires a reconcile driver or verify_cmd", name, c)
	}
	if rules.RequireCompensation && comp == "" {
		return fmt.Errorf("action %q: effect %s requires compensate_action", name, c)
	}
	if c == EffectPivot && comp != "" {
		return fmt.Errorf("action %q: effect pivot is irreversible and cannot declare compensate_action", name)
	}
	if err := validateRetention(fmt.Sprintf("action %q", name), c, act.DedupeRetention); err != nil {
		return err
	}
	if act.AllowTimedAbsentRetry && c == EffectPivot {
		return fmt.Errorf("action %q: allow_timed_absent_retry has no use here: a pivot is never retried", name)
	}
	return nil
}

func validateRetention(where string, c EffectClass, v string) error {
	v = strings.TrimSpace(v)
	if v == "" {
		if c == EffectIdempotent {
			return fmt.Errorf("%s: effect idempotent requires dedupe_retention (how long the target remembers an Idempotency-Key)", where)
		}
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fmt.Errorf("%s: dedupe_retention %q must be a positive duration", where, v)
	}
	if c != EffectIdempotent {
		return fmt.Errorf("%s: dedupe_retention only applies to effect idempotent", where)
	}
	return nil
}

func validateTargetEffect(name string, tgt TargetConfig) error {
	c, err := ParseEffect(tgt.Effect)
	if err != nil {
		return fmt.Errorf("target %q: %w", name, err)
	}
	classes := []EffectClass{c}
	tools := make([]string, 0, len(tgt.ToolEffects))
	for tool := range tgt.ToolEffects {
		tools = append(tools, tool)
	}
	sort.Strings(tools)
	for _, tool := range tools {
		if strings.TrimSpace(tool) == "" {
			return fmt.Errorf("target %q: tool_effects has an empty tool name", name)
		}
		tc, err := ParseEffect(tgt.ToolEffects[tool])
		if err != nil {
			return fmt.Errorf("target %q tool %q: %w", name, tool, err)
		}
		if tc == EffectUnspecified {
			return fmt.Errorf("target %q tool %q: tool_effects entries must name an effect class", name, tool)
		}
		classes = append(classes, tc)
	}
	for _, cl := range classes {
		if RulesFor(cl).RequireReconcile && tgt.Reconcile == nil {
			return fmt.Errorf("target %q: effect %s requires a reconcile driver", name, cl)
		}
	}
	if tgt.AllowTimedAbsentRetry && c == EffectPivot && !slices.ContainsFunc(classes, func(cl EffectClass) bool { return cl != EffectPivot }) {
		return fmt.Errorf("target %q: allow_timed_absent_retry has no use here: a pivot is never retried", name)
	}
	if c == EffectReadOnly && len(tgt.ReadOnlyRoutes) == 0 {
		return fmt.Errorf("target %q: effect read_only requires an explicit read_only_routes allowlist (\"METHOD /path\")", name)
	}
	for _, rt := range tgt.ReadOnlyRoutes {
		m, _, err := parseReadOnlyRoute(rt)
		if err != nil {
			return fmt.Errorf("target %q: %w", name, err)
		}
		if c != EffectReadOnly && m != "GET" && m != "HEAD" && m != "OPTIONS" {
			return fmt.Errorf("target %q: read_only_routes with %s requires effect read_only", name, m)
		}
	}
	if err := validateKeepAliveReads(name, tgt); err != nil {
		return err
	}
	if err := validateRetention(fmt.Sprintf("target %q", name), c, tgt.DedupeRetention); err != nil {
		// A target-level retention also serves idempotent tools.
		if !(c != EffectIdempotent && strings.TrimSpace(tgt.DedupeRetention) != "" && hasToolClass(tgt, EffectIdempotent)) {
			return err
		}
	}
	for _, tool := range tools {
		tc, _ := ParseEffect(tgt.ToolEffects[tool])
		v := tgt.ToolDedupeRetention[tool]
		if strings.TrimSpace(v) == "" && tc == EffectIdempotent {
			v = tgt.DedupeRetention
		}
		if err := validateRetention(fmt.Sprintf("target %q tool %q", name, tool), tc, v); err != nil {
			return err
		}
	}
	for tool := range tgt.ToolDedupeRetention {
		if _, ok := tgt.ToolEffects[tool]; !ok {
			return fmt.Errorf("target %q: tool_dedupe_retention names %q, which has no tool_effects entry", name, tool)
		}
	}
	return nil
}

func hasToolClass(tgt TargetConfig, want EffectClass) bool {
	for _, v := range tgt.ToolEffects {
		if c, err := ParseEffect(v); err == nil && c == want {
			return true
		}
	}
	return false
}
