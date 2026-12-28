package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// What happens to a call that no rule matches. Only a literal "allow" lets it
// through.
func TestPolicyDefault(t *testing.T) {
	for _, c := range []struct {
		name    string
		pol     *config.PolicyConfig
		approve bool // require_approval: true
		want    Decision
	}{
		{"no policy", nil, false, DecisionDeny},
		{"an empty policy", &config.PolicyConfig{}, false, DecisionDeny},
		{"rules that do not match", &config.PolicyConfig{DenyIf: config.StringList{"amount > 100"}, RequireApprovalIf: config.StringList{"amount > 50"}, AutoApproveIf: config.StringList{"amount < 1"}}, false, DecisionDeny},
		{"deny", &config.PolicyConfig{Default: "deny"}, false, DecisionDeny},
		{"require_approval", &config.PolicyConfig{Default: "require_approval"}, false, DecisionRequireApproval},
		{"allow", &config.PolicyConfig{Default: "allow"}, false, DecisionAllow},
		{"a value that nobody knows", &config.PolicyConfig{Default: "ALLOW"}, false, DecisionDeny},
		{"no policy, require_approval: true", nil, true, DecisionRequireApproval},
		{"allow, require_approval: true", &config.PolicyConfig{Default: "allow"}, true, DecisionRequireApproval},
		{"deny, require_approval: true", &config.PolicyConfig{Default: "deny"}, true, DecisionDeny},
		{"unknown, require_approval: true", &config.PolicyConfig{Default: "yes"}, true, DecisionDeny},
		{"allow, deny_if", &config.PolicyConfig{Default: "allow", DenyIf: config.StringList{"amount > 5"}}, false, DecisionDeny},
		{"allow, require_approval_if", &config.PolicyConfig{Default: "allow", RequireApprovalIf: config.StringList{"amount > 5"}}, false, DecisionRequireApproval},
		{"deny, require_approval_if", &config.PolicyConfig{Default: "deny", RequireApprovalIf: config.StringList{"amount > 5"}}, false, DecisionRequireApproval},
		{"deny, auto_approve_if", &config.PolicyConfig{AutoApproveIf: config.StringList{"amount < 100"}}, false, DecisionAllow},
		{"deny, auto_approve_if on a field that is not there", &config.PolicyConfig{AutoApproveIf: config.StringList{"total < 100"}}, false, DecisionDeny},
	} {
		params := map[string]any{"amount": 10}
		res, err := Decide(c.pol, params, c.approve)
		if res.Decision != c.want || errors.Is(err, ErrPolicyDenied) != (c.want == DecisionDeny) {
			t.Errorf("Decide, %s: %s %v, want %s", c.name, res.Decision, err, c.want)
		}
		again, err := EvaluateAt(t.Context(), time.Now(), nil, "s", c.pol, params, c.approve)
		if again != res || errors.Is(err, ErrPolicyDenied) != (c.want == DecisionDeny) {
			t.Errorf("Evaluate, %s: %+v %v, want %+v", c.name, again, err, res)
		}
	}
}

// A call that is refused takes nothing from the budget of the calls that are
// not, and the circuit breaker block neither allows nor refuses on its own.
func TestDefaultDenyAndLimits(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pol := &config.PolicyConfig{AutoApproveIf: config.StringList{"amount < 100"}, MaxRunsPerWindow: 1, Window: "1h"}
	for range 3 {
		if _, err := EvaluateAt(t.Context(), time.Now(), st, "s", pol, map[string]any{"amount": 500}, false); !errors.Is(err, ErrPolicyDenied) {
			t.Fatalf("no rule allows it: %v", err)
		}
	}
	small := map[string]any{"amount": 5}
	if res, err := EvaluateAt(t.Context(), time.Now(), st, "s", pol, small, false); err != nil || res.Decision != DecisionAllow {
		t.Fatalf("refused calls used up the rate limit: %+v %v", res, err)
	}
	if _, err := EvaluateAt(t.Context(), time.Now(), st, "s", pol, small, false); !errors.Is(err, ErrCircuitBreakerOpen) {
		t.Fatalf("the rate limit: %v", err)
	}

	now := time.Now()
	if err := EvaluateLimits(t.Context(), now, st, "s", nil, small); err != nil {
		t.Errorf("no breaker: %v", err)
	}
	if err := EvaluateLimits(t.Context(), now, st, "s", &config.PolicyConfig{MaxOpenUncertain: 3}, small); err != nil {
		t.Errorf("a breaker that is closed: %v", err)
	}
	if err := EvaluateLimits(t.Context(), now, st, "s", &config.PolicyConfig{DenyIf: config.StringList{"amount < 100"}}, small); !errors.Is(err, ErrPolicyDenied) {
		t.Errorf("a deny rule of the breaker: %v", err)
	}
}
