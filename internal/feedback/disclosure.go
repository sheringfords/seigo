package feedback

import (
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/store"
)

// Rule describes a policy rule as far as level allows. rules is the list that
// holds it, and kind ("deny" or "approve") names that list. The rule of the risk
// classifier is only ever called "risk": its reason is free text that a model
// may have written.
func Rule(level, target, kind, rule string, rules []string) map[string]any {
	out := map[string]any{}
	if level == config.DiscloseNone || rule == "" {
		return out
	}
	if rule == guard.RiskRule {
		out["limit_class"] = "risk"
		return out
	}
	if rule == policy.IdentityRule { // the other run is not named: it can be of another agent
		out["limit_class"] = rule
		return out
	}
	if r, err := policy.ParseRule(rule); err == nil {
		out["limit_class"] = r.Field
	}
	if level == config.DiscloseRuleID || level == config.DiscloseRuleText {
		for i, known := range rules {
			if known == rule {
				out["rule"] = fmt.Sprintf("%s/%s#%d", target, kind, i+1)
				break
			}
		}
	}
	if level == config.DiscloseRuleText {
		out["rule_text"] = rule
	}
	return out
}

// denyRuleIn finds the deny rule that a stored refusal names.
func denyRuleIn(summary string, pol *config.PolicyConfig) string {
	if strings.Contains(summary, ": risk classifier") || strings.Contains(summary, ": the risk classifier") {
		return guard.RiskRule
	}
	if pol != nil {
		for _, rule := range pol.DenyIf {
			if strings.HasSuffix(summary, fmt.Sprintf("deny_if rule %q", rule)) || strings.Contains(summary, fmt.Sprintf("deny_if rule %q: ", rule)) {
				return rule
			}
		}
	}
	return ""
}

// Denied is the body of a policy refusal. summary is the refusal as it is
// stored with the run, so the first answer and every later one are the same.
// params are the arguments of the call.
func Denied(level, target, summary string, pol *config.PolicyConfig, params map[string]any) map[string]any {
	rule := denyRuleIn(summary, pol)
	var deny []string
	if pol != nil {
		deny = pol.DenyIf
	}
	out := Rule(level, target, "deny", rule, deny)
	out["error"] = CodePolicyDenied
	if level != config.DiscloseNone && strings.Contains(summary, "indeterminate operand") {
		if r, err := policy.ParseRule(rule); err == nil {
			if _, given, err := policy.LookupFieldStrict(params, r.Field); err == nil && !given {
				out["error"] = CodeMissingOperand
			}
		}
	}
	return out
}

// RefusedBefore returns the code of a run that Seigo ended before it was ever
// sent, or "" for a run that failed at the target.
func RefusedBefore(run store.RunRecord) string {
	if run.State != store.StateFailed || run.ExitCode != nil {
		return ""
	}
	s := run.ErrorSummary
	// The last gate refuses a call that is already claimed.
	if code, _, ok := strings.Cut(s, " (not dispatched): "); ok && codeForm.MatchString(code) {
		return code
	}
	if run.DispatchGeneration != 0 {
		return ""
	}
	for _, p := range []struct{ prefix, code string }{
		{policy.ErrPolicyDenied.Error(), CodePolicyDenied},
		{"policy denied at approval time", CodePolicyDenied},
		{policy.ErrCircuitBreakerOpen.Error(), CodeCircuitOpen},
		{guard.ErrQuarantined.Error(), "quarantined"},
		{guard.ErrLeaseDenied.Error(), "lease_denied"},
		{guard.ErrEpochRejected.Error(), "stale_epoch_replay"},
		{guard.ErrInvalidGuardInput.Error(), "invalid_guard_input"},
		{"epoch intent registration failed", "epoch_abandoned"},
	} {
		if strings.HasPrefix(s, p.prefix) {
			return p.code
		}
	}
	return CodeRefused
}
