package policy

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// For every rule, default and request body: a write is allowed only by
// "default: allow" or by an auto_approve_if rule that is surely true, never
// against a deny rule that is true or cannot be decided.
func FuzzPolicyEval(f *testing.F) {
	for _, s := range []struct {
		deny, hold, auto, def, body string
		approve                     bool
	}{
		{"amount > 1000", "amount > 100", "amount < 10", "", `{"amount":5}`, false},
		{"amount > 1000", "", "", "allow", `{"amount":"1e999"}`, false},
		{"", "", "", "", `{}`, true},
		{"a.b == x", "", "a.b != x", "allow", `{"a":{"b":["x"]},"a.b":"y"}`, false},
		{"currency in [usd, eur]", "", "", "require_approval", `{"currency":"USD"}`, false},
		{"x", "> 1", "a ==", "allow", `{"a":null}`, false},
		{"", "", "n >= 0", "deny", `{"n":-0}`, true},
		{"", "", "n < 5", "Allow", `{"n":"0x1"}`, false},
	} {
		f.Add(s.deny, s.hold, s.auto, s.def, s.body, s.approve)
	}
	list := func(rule string) config.StringList {
		if rule == "" {
			return nil
		}
		return config.StringList{rule}
	}
	f.Fuzz(func(t *testing.T, deny, hold, auto, def, body string, approve bool) {
		params, err := ParamsFromJSONStrict([]byte(body))
		if err != nil {
			return // such a request is refused before its policy is asked
		}
		pol := &config.PolicyConfig{Default: def, DenyIf: list(deny), RequireApprovalIf: list(hold), AutoApproveIf: list(auto)}
		res, err := Decide(pol, params, approve)
		if (res.Decision == DecisionDeny) != errors.Is(err, ErrPolicyDenied) || err != nil && res.Decision != DecisionDeny {
			t.Fatalf("%+v %v", res, err)
		}
		again, _ := Decide(pol, params, approve)
		if again != res {
			t.Fatalf("two decisions about one call: %+v and %+v", res, again)
		}
		// mayBe is false only for a rule that is surely not true.
		mayBe := func(rule string) bool {
			if rule == "" {
				return false
			}
			matched, indeterminate, err := EvalRuleDetailed(rule, params)
			return matched || indeterminate || err != nil
		}
		surely := func(rule string) bool {
			if rule == "" {
				return false
			}
			matched, indeterminate, err := EvalRuleDetailed(rule, params)
			return matched && !indeterminate && err == nil
		}
		if mayBe(deny) && res.Decision != DecisionDeny {
			t.Fatalf("a deny rule was passed: %+v", res)
		}
		if res.Decision == DecisionAllow && (mayBe(hold) || !surely(auto) && (def != config.DefaultAllow || approve)) {
			t.Fatalf("nothing allows it: %+v", res)
		}
	})
}
