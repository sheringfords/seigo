package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// Decision is the deterministic outcome of policy & circuit-breaker evaluation.
type Decision string

const (
	DecisionAllow           Decision = "ALLOW"
	DecisionRequireApproval Decision = "REQUIRE_APPROVAL"
	DecisionDeny            Decision = "DENY"
	DecisionCircuitOpen     Decision = "CIRCUIT_OPEN"
)

var (
	ErrPolicyDenied       = errors.New("policy denied operation")
	ErrCircuitBreakerOpen = errors.New("circuit breaker open")
)

// Result captures the evaluated decision, reason, and circuit telemetry.
type Result struct {
	Decision      Decision `json:"decision"`
	Reason        string   `json:"reason,omitempty"`
	MatchedRule   string   `json:"matched_rule,omitempty"`
	OpenUncertain int      `json:"open_uncertain,omitempty"`
	RunsInWindow  int      `json:"runs_in_window,omitempty"`
}

// CircuitStatus reports live circuit breaker state for Control Plane / UI display.
type CircuitStatus struct {
	Open            bool   `json:"open"`
	OpenUncertain   int    `json:"open_uncertain"`
	MaxUncertain    int    `json:"max_open_uncertain"`
	Reason          string `json:"reason,omitempty"`
}

// Evaluate checks circuit breakers, sliding-window rate limits, and parameter-aware
// threshold rules in strict fail-closed order:
//  1. Circuit breaker (max_open_uncertain)
//  2. Sliding-window rate limit (max_runs_per_window + window)
//  3. deny_if rules
//  4. require_approval_if rules
//  5. auto_approve_if rules
//  6. defaultRequireApproval fallback
func Evaluate(
	ctx context.Context,
	be store.Backend,
	actionName string,
	pol *config.PolicyConfig,
	params map[string]any,
	defaultRequireApproval bool,
) (Result, error) {
	if pol == nil {
		if defaultRequireApproval {
			return Result{Decision: DecisionRequireApproval, Reason: "action requires approval"}, nil
		}
		return Result{Decision: DecisionAllow}, nil
	}

	// 1. Circuit breaker: halt if too many runs are stuck UNCERTAIN.
	if pol.MaxOpenUncertain > 0 && be != nil {
		scopeAction := ""
		if !pol.GlobalCircuit {
			scopeAction = actionName
		}
		openUnc, err := be.CountOpenUncertain(ctx, scopeAction)
		if err != nil {
			// Fail closed if store cannot be queried.
			return Result{Decision: DecisionCircuitOpen, Reason: fmt.Sprintf("circuit check failed: %v", err)},
				fmt.Errorf("%w: %v", ErrCircuitBreakerOpen, err)
		}
		if openUnc >= pol.MaxOpenUncertain {
			reason := fmt.Sprintf("circuit breaker tripped: %d open UNCERTAIN runs (limit=%d)", openUnc, pol.MaxOpenUncertain)
			return Result{
				Decision:      DecisionCircuitOpen,
				Reason:        reason,
				OpenUncertain: openUnc,
			}, fmt.Errorf("%w: %s", ErrCircuitBreakerOpen, reason)
		}
	}

	// 2. Sliding-window rate limit.
	if pol.MaxRunsPerWindow > 0 && strings.TrimSpace(pol.Window) != "" && be != nil {
		win, err := time.ParseDuration(strings.TrimSpace(pol.Window))
		if err != nil || win <= 0 {
			return Result{Decision: DecisionCircuitOpen, Reason: "invalid policy window"},
				fmt.Errorf("%w: invalid policy window %q", ErrCircuitBreakerOpen, pol.Window)
		}
		sinceUTC := time.Now().UTC().Add(-win).Format("2006-01-02T15:04:05.000000Z")
		count, err := be.CountRunsSince(ctx, actionName, sinceUTC)
		if err != nil {
			return Result{Decision: DecisionCircuitOpen, Reason: fmt.Sprintf("rate limit check failed: %v", err)},
				fmt.Errorf("%w: %v", ErrCircuitBreakerOpen, err)
		}
		if count >= pol.MaxRunsPerWindow {
			reason := fmt.Sprintf("rate limit exceeded: %d runs in last %s (limit=%d)", count, win, pol.MaxRunsPerWindow)
			return Result{
				Decision:     DecisionCircuitOpen,
				Reason:       reason,
				RunsInWindow: count,
			}, fmt.Errorf("%w: %s", ErrCircuitBreakerOpen, reason)
		}
	}

	// 3. deny_if (fail-closed on match or malformed rule).
	for _, ruleStr := range pol.DenyIf {
		matched, err := EvalRule(ruleStr, params)
		if err != nil {
			return Result{Decision: DecisionDeny, Reason: err.Error(), MatchedRule: ruleStr},
				fmt.Errorf("%w: invalid deny_if rule %q: %v", ErrPolicyDenied, ruleStr, err)
		}
		if matched {
			reason := fmt.Sprintf("matched deny_if rule %q", ruleStr)
			return Result{Decision: DecisionDeny, Reason: reason, MatchedRule: ruleStr},
				fmt.Errorf("%w: %s", ErrPolicyDenied, reason)
		}
	}

	// 4. require_approval_if.
	for _, ruleStr := range pol.RequireApprovalIf {
		matched, err := EvalRule(ruleStr, params)
		if err != nil {
			return Result{Decision: DecisionRequireApproval, Reason: fmt.Sprintf("fail-closed on rule %q: %v", ruleStr, err), MatchedRule: ruleStr}, nil
		}
		if matched {
			return Result{
				Decision:    DecisionRequireApproval,
				Reason:      fmt.Sprintf("matched require_approval_if rule %q", ruleStr),
				MatchedRule: ruleStr,
			}, nil
		}
	}

	// 5. auto_approve_if.
	for _, ruleStr := range pol.AutoApproveIf {
		matched, err := EvalRule(ruleStr, params)
		if err == nil && matched {
			return Result{
				Decision:    DecisionAllow,
				Reason:      fmt.Sprintf("matched auto_approve_if rule %q", ruleStr),
				MatchedRule: ruleStr,
			}, nil
		}
	}

	if defaultRequireApproval {
		return Result{Decision: DecisionRequireApproval, Reason: "action requires approval"}, nil
	}
	return Result{Decision: DecisionAllow}, nil
}

// ParseRule parses a simple deterministic threshold expression:
//   `<field> <op> <value>`
// where <op> is one of: >, >=, <, <=, ==, !=, in
type Rule struct {
	Field string
	Op    string
	Value string
}

func ParseRule(expr string) (Rule, error) {
	s := strings.TrimSpace(expr)
	if s == "" {
		return Rule{}, errors.New("empty policy rule")
	}
	// Check two-character operators before single-character ones.
	ops := []string{">=", "<=", "==", "!=", ">", "<", " in "}
	for _, op := range ops {
		idx := strings.Index(s, op)
		if idx <= 0 {
			continue
		}
		field := strings.TrimSpace(s[:idx])
		val := strings.TrimSpace(s[idx+len(op):])
		if field == "" || val == "" {
			return Rule{}, fmt.Errorf("malformed policy rule %q", expr)
		}
		return Rule{Field: field, Op: strings.TrimSpace(op), Value: val}, nil
	}
	return Rule{}, fmt.Errorf("unsupported or missing operator in policy rule %q", expr)
}

// EvalRule evaluates a single deterministic threshold rule against params.
func EvalRule(expr string, params map[string]any) (bool, error) {
	r, err := ParseRule(expr)
	if err != nil {
		return false, err
	}
	raw, ok := lookupField(params, r.Field)
	if !ok {
		return false, nil
	}

	switch r.Op {
	case ">", ">=", "<", "<=":
		lhs, ok1 := toFloat(raw)
		rhs, err2 := strconv.ParseFloat(strings.Trim(r.Value, `"'`), 64)
		if !ok1 || err2 != nil {
			return false, nil
		}
		switch r.Op {
		case ">":
			return lhs > rhs, nil
		case ">=":
			return lhs >= rhs, nil
		case "<":
			return lhs < rhs, nil
		case "<=":
			return lhs <= rhs, nil
		}

	case "==", "!=":
		// Try numeric comparison first if both parse cleanly as numbers.
		if lhs, ok1 := toFloat(raw); ok1 {
			if rhs, err2 := strconv.ParseFloat(strings.Trim(r.Value, `"'`), 64); err2 == nil {
				eq := lhs == rhs
				if r.Op == "!=" {
					return !eq, nil
				}
				return eq, nil
			}
		}
		lhsStr := toString(raw)
		rhsStr := strings.Trim(r.Value, `"'`)
		eq := lhsStr == rhsStr
		if r.Op == "!=" {
			return !eq, nil
		}
		return eq, nil

	case "in":
		lhsStr := toString(raw)
		listStr := strings.TrimSpace(r.Value)
		listStr = strings.TrimPrefix(listStr, "[")
		listStr = strings.TrimSuffix(listStr, "]")
		for _, item := range strings.Split(listStr, ",") {
			if lhsStr == strings.Trim(strings.TrimSpace(item), `"'`) {
				return true, nil
			}
		}
		return false, nil
	}
	return false, fmt.Errorf("unsupported operator %q", r.Op)
}

// ParamsFromStrings converts string input maps to generic policy parameter maps.
func ParamsFromStrings(inputs map[string]string) map[string]any {
	out := make(map[string]any, len(inputs))
	for k, v := range inputs {
		out[k] = v
	}
	return out
}

// ParamsFromJSON parses a JSON object into a parameter map preserving json.Number.
func ParamsFromJSON(raw []byte) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return map[string]any{}
	}
	return m
}

func lookupField(params map[string]any, path string) (any, bool) {
	if params == nil {
		return nil, false
	}
	if v, ok := params[path]; ok {
		return v, true
	}
	var curr any = params
	for _, seg := range strings.Split(path, ".") {
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[seg]
		if !exists {
			return nil, false
		}
		curr = next
	}
	return curr, true
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", v)
	}
}
