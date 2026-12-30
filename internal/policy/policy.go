package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/model"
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

// ReasonDefaultDeny is the reason of a refusal that no rule made.
const ReasonDefaultDeny = "no rule allows this call, and the policy default is deny"

// Result captures the evaluated decision, reason, and circuit telemetry.
type Result struct {
	Decision      Decision `json:"decision"`
	Reason        string   `json:"reason,omitempty"`
	MatchedRule   string   `json:"matched_rule,omitempty"`
	OpenUncertain int      `json:"open_uncertain,omitempty"`
	RunsInWindow  int      `json:"runs_in_window,omitempty"`
	// Classifier is set when the optional risk classifier was asked.
	Classifier *ClassifierVerdict `json:"classifier,omitempty"`
}

// IdentityRule is the MatchedRule of a call that is held because another run has the
// same declared effect_identity.
const IdentityRule = "effect_identity"

// ClassifierVerdict is what the risk classifier said about a call. It is not
// reproducible, so it is recorded: together with PolicyDecision, which is, it
// determines the decision.
type ClassifierVerdict struct {
	URLDigest      string   `json:"classifier_url_digest"` // hex SHA-256 of the configured URL
	PolicyDecision Decision `json:"policy_decision"`
	// Opinion is the classifier's, or the fail mode's when Usable is false.
	Opinion Decision `json:"opinion"`
	Usable  bool     `json:"usable"`
	Reason  string   `json:"reason,omitempty"`
}

// CircuitStatus reports live circuit breaker state for Control Plane / UI display.
type CircuitStatus struct {
	Open          bool   `json:"open"`
	OpenUncertain int    `json:"open_uncertain"`
	MaxUncertain  int    `json:"max_open_uncertain"`
	Reason        string `json:"reason,omitempty"`
}

// Runs is what the limits need to know about other runs. A store implements it.
type Runs interface {
	CountOpenUncertain(ctx context.Context, actionName string) (int, error)
	// ReserveRate gives a call a place in the window of l that ends now, if one
	// is free. However many callers come at once, no window of that length has
	// more than l.Max. used is the number of places that others have.
	ReserveRate(ctx context.Context, l model.RateLimit, now time.Time) (used int, ok bool, err error)
}

// EvaluateDeny evaluates only the deny_if rules of pol against params.
func EvaluateDeny(pol *model.PolicyConfig, params map[string]any) (Result, error) {
	if pol == nil {
		return Result{Decision: DecisionAllow}, nil
	}
	for _, ruleStr := range pol.DenyIf {
		matched, indeterminate, err := EvalRuleDetailed(ruleStr, params)
		if err != nil {
			return Result{Decision: DecisionDeny, Reason: err.Error(), MatchedRule: ruleStr},
				fmt.Errorf("%w: invalid deny_if rule %q: %v", ErrPolicyDenied, ruleStr, err)
		}
		if indeterminate {
			reason := fmt.Sprintf("fail-closed: indeterminate operand for deny_if rule %q", ruleStr)
			return Result{Decision: DecisionDeny, Reason: reason, MatchedRule: ruleStr},
				fmt.Errorf("%w: %s", ErrPolicyDenied, reason)
		}
		if matched {
			reason := fmt.Sprintf("matched deny_if rule %q", ruleStr)
			return Result{Decision: DecisionDeny, Reason: reason, MatchedRule: ruleStr},
				fmt.Errorf("%w: %s", ErrPolicyDenied, reason)
		}
	}
	if err := checkCurrency(pol, params); err != nil {
		return Result{Decision: DecisionDeny, Reason: err.Error()}, fmt.Errorf("%w: %w", ErrPolicyDenied, err)
	}
	return Result{Decision: DecisionAllow}, nil
}

// checkCurrency refuses a call that is not in the currency of pol. The amounts in the
// rules mean nothing in another one.
func checkCurrency(pol *model.PolicyConfig, params map[string]any) error {
	if pol.Currency == "" {
		return nil
	}
	want, err := model.ParseCurrency(pol.Currency)
	if err != nil {
		return fmt.Errorf("the currency of the policy: %w", err)
	}
	field := CurrencyFieldOr(pol.CurrencyField)
	got, err := CurrencyOf(params, field)
	switch {
	case err != nil:
		return err
	case got == "":
		return fmt.Errorf("the call does not state its currency in %q, and only %s is allowed", field, want)
	case got != want:
		return fmt.Errorf("the call is in %s, and only %s is allowed", got, want)
	}
	return nil
}

// CurrencyFieldOr is the name of the parameter that states the currency.
func CurrencyFieldOr(field string) string {
	if field = strings.TrimSpace(field); field != "" {
		return field
	}
	return "currency"
}

// CurrencyOf returns the ISO 4217 code that params state in field, in capitals, or ""
// if they state none.
func CurrencyOf(params map[string]any, field string) (string, error) {
	v, ok, err := LookupFieldStrict(params, field)
	if err != nil || !ok {
		return "", err
	}
	text, isText := v.(string)
	if !isText {
		return "", fmt.Errorf("the currency in %q is no text", field)
	}
	return model.ParseCurrency(text)
}

// fallback is the decision about a call that no rule matched. Only a literal
// "allow" lets one through, and require_approval: true still holds that one. A
// policy that says neither refuses, and so does a value that is not known.
func fallback(pol *model.PolicyConfig, requireApproval bool) (Result, error) {
	def := ""
	if pol != nil {
		def = pol.Default
	}
	switch {
	case def == model.DefaultAllow && !requireApproval:
		return Result{Decision: DecisionAllow}, nil
	case def == model.DefaultRequireApproval, requireApproval && (def == model.DefaultAllow || def == ""):
		return Result{Decision: DecisionRequireApproval, Reason: "action requires approval"}, nil
	}
	return Result{Decision: DecisionDeny, Reason: ReasonDefaultDeny}, fmt.Errorf("%w: %s", ErrPolicyDenied, ReasonDefaultDeny)
}

// Decide evaluates the content rules of pol and its default, and nothing that
// depends on other runs. requireApproval is the configured require_approval: it
// is itself a decision of the operator, so it takes the place of a missing
// default. A caller that needs an approval for a reason of its own (the effect
// class, the risk classifier) must not pass it here: that would turn a refusal
// into a question.
//
// Every dispatch that is not the first one uses it (after an approval, and for
// a retry), so that the bytes that leave the gateway satisfy the policy in
// force at that time (RFC-001 NoPolicyBypass, Round 5 B1-H3) without taking
// from the rate limit again or counting the run's own UNCERTAIN state against
// the breaker.
func Decide(pol *model.PolicyConfig, params map[string]any, requireApproval bool) (Result, error) {
	if pol == nil {
		return fallback(nil, requireApproval)
	}
	if res, err := EvaluateDeny(pol, params); err != nil {
		return res, err
	}
	// require_approval_if (fail-closed on malformed rule or indeterminate operand).
	for _, ruleStr := range pol.RequireApprovalIf {
		matched, indeterminate, err := EvalRuleDetailed(ruleStr, params)
		if err != nil {
			return Result{Decision: DecisionRequireApproval, Reason: fmt.Sprintf("fail-closed on rule %q: %v", ruleStr, err), MatchedRule: ruleStr}, nil
		}
		if indeterminate {
			return Result{
				Decision:    DecisionRequireApproval,
				Reason:      fmt.Sprintf("fail-closed: indeterminate operand for require_approval_if rule %q", ruleStr),
				MatchedRule: ruleStr,
			}, nil
		}
		if matched {
			return Result{
				Decision:    DecisionRequireApproval,
				Reason:      fmt.Sprintf("matched require_approval_if rule %q", ruleStr),
				MatchedRule: ruleStr,
			}, nil
		}
	}
	// auto_approve_if (only allows when deterministically true; indeterminate -> false).
	for _, ruleStr := range pol.AutoApproveIf {
		matched, indeterminate, err := EvalRuleDetailed(ruleStr, params)
		if err == nil && !indeterminate && matched {
			return Result{
				Decision:    DecisionAllow,
				Reason:      fmt.Sprintf("matched auto_approve_if rule %q", ruleStr),
				MatchedRule: ruleStr,
			}, nil
		}
	}
	return fallback(pol, requireApproval)
}

// EvaluateLimits applies the global circuit_breaker block. It only limits: a
// call within the limits still needs the policy of its own target, so what the
// block does not name passes here.
func EvaluateLimits(ctx context.Context, now time.Time, be Runs, actionName string, breaker *model.PolicyConfig, params map[string]any) error {
	if breaker == nil {
		return nil
	}
	limits := *breaker
	limits.Default = model.DefaultAllow
	_, err := evaluateAt(ctx, now, be, model.BreakerLimit, actionName, &limits, params, false)
	return err
}

// CircuitLimits returns the circuit breaker limits of pols for a run of
// actionName. EvaluateAt only looks whether the breaker is open. The claim
// that dispatches the run (ClaimDispatchLease of a store) enforces these
// limits together with every other claim, so that calls that arrive together
// cannot overshoot them.
func CircuitLimits(actionName string, pols ...*model.PolicyConfig) []model.CircuitLimit {
	var out []model.CircuitLimit
	for _, pol := range pols {
		if pol != nil && pol.MaxOpenUncertain > 0 {
			out = append(out, model.CircuitLimit{Scope: circuitScope(actionName, pol), Max: pol.MaxOpenUncertain})
		}
	}
	return out
}

func circuitScope(actionName string, pol *model.PolicyConfig) string {
	if pol.GlobalCircuit {
		return ""
	}
	return actionName
}

// EvaluateAt evaluates pol at the caller's time now, in strict fail-closed
// order:
//  1. circuit breaker (max_open_uncertain)
//  2. deny_if, require_approval_if, auto_approve_if and the default (Decide)
//  3. sliding-window rate limit (max_runs_per_window + window)
//
// A refusal by 2 takes nothing from the rate limit, so refused calls cannot use
// up the budget of others.
func EvaluateAt(
	ctx context.Context,
	now time.Time,
	be Runs,
	actionName string,
	pol *model.PolicyConfig,
	params map[string]any,
	defaultRequireApproval bool,
) (Result, error) {
	return evaluateAt(ctx, now, be, model.TargetLimit, actionName, pol, params, defaultRequireApproval)
}

func evaluateAt(ctx context.Context, now time.Time, be Runs, limit, actionName string, pol *model.PolicyConfig, params map[string]any, defaultRequireApproval bool) (Result, error) {
	if pol == nil {
		return Decide(nil, params, defaultRequireApproval)
	}

	// 1. Circuit breaker: halt if too many runs are stuck UNCERTAIN.
	if pol.MaxOpenUncertain > 0 && be != nil {
		openUnc, err := be.CountOpenUncertain(ctx, circuitScope(actionName, pol))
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

	// 2. The rules and the default.
	decided, err := Decide(pol, params, defaultRequireApproval)
	if err != nil {
		return decided, err
	}

	// 3. The sliding-window rate limit.
	if pol.MaxRunsPerWindow > 0 && strings.TrimSpace(pol.Window) != "" && be != nil {
		win, err := time.ParseDuration(strings.TrimSpace(pol.Window))
		if err != nil || win <= 0 {
			return Result{Decision: DecisionCircuitOpen, Reason: "invalid policy window"},
				fmt.Errorf("%w: invalid policy window %q", ErrCircuitBreakerOpen, pol.Window)
		}
		inWindow, ok, err := be.ReserveRate(ctx, model.RateLimit{Name: limit, Action: actionName, Max: pol.MaxRunsPerWindow, Window: win}, now)
		if err != nil {
			return Result{Decision: DecisionCircuitOpen, Reason: fmt.Sprintf("rate limit check failed: %v", err)},
				fmt.Errorf("%w: %v", ErrCircuitBreakerOpen, err)
		}
		if !ok {
			reason := fmt.Sprintf("rate limit exceeded: %d runs in last %s (limit=%d)", inWindow, win, pol.MaxRunsPerWindow)
			return Result{
				Decision:     DecisionCircuitOpen,
				Reason:       reason,
				RunsInWindow: inWindow,
			}, fmt.Errorf("%w: %s", ErrCircuitBreakerOpen, reason)
		}
	}

	return decided, nil
}

// ParseRule parses a simple deterministic threshold expression:
//
//	`<field> <op> <value>`
//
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
	matched, _, err := EvalRuleDetailed(expr, params)
	return matched, err
}

// EvalRuleDetailed evaluates expr and explicitly distinguishes indeterminate
// predicates (missing field, a list, object or null, or a non-numeric operand on
// numeric comparisons) from
// deterministic false predicates so callers can fail closed on DENY/REQUIRE_APPROVAL.
func EvalRuleDetailed(expr string, params map[string]any) (matched bool, indeterminate bool, err error) {
	r, err := ParseRule(expr)
	if err != nil {
		return false, false, err
	}
	raw, ok, lErr := LookupFieldStrict(params, r.Field)
	if lErr != nil || !ok {
		return false, true, nil
	}
	// A target may read x[0]=v, {"x":["v"]} or a repeated x as v. No operator can
	// decide on such a value: "==" and "in" would be false, and "!=" true.
	if !scalar(raw) {
		return false, true, nil
	}

	switch r.Op {
	case ">", ">=", "<", "<=":
		lhs, ok1 := StrictDecimal(raw)
		rhs, err2 := model.ParseDecimal(strings.Trim(r.Value, `"'`))
		if err2 != nil {
			return false, false, fmt.Errorf("numeric rule %q has non-numeric threshold %q", expr, r.Value)
		}
		if !ok1 {
			return false, true, nil
		}
		order := lhs.Cmp(rhs)
		switch r.Op {
		case ">":
			return order > 0, false, nil
		case ">=":
			return order >= 0, false, nil
		case "<":
			return order < 0, false, nil
		case "<=":
			return order <= 0, false, nil
		}

	case "==", "!=":
		// Try numeric comparison first if both parse cleanly as numbers.
		if lhs, ok1 := StrictDecimal(raw); ok1 {
			if rhs, err2 := model.ParseDecimal(strings.Trim(r.Value, `"'`)); err2 == nil {
				eq := lhs == rhs
				if r.Op == "!=" {
					return !eq, false, nil
				}
				return eq, false, nil
			}
		}
		lhsStr := toString(raw)
		rhsStr := strings.Trim(r.Value, `"'`)
		eq := lhsStr == rhsStr
		if r.Op == "!=" {
			return !eq, false, nil
		}
		return eq, false, nil

	case "in":
		lhsStr := toString(raw)
		listStr := strings.TrimSpace(r.Value)
		listStr = strings.TrimPrefix(listStr, "[")
		listStr = strings.TrimSuffix(listStr, "]")
		for _, item := range strings.Split(listStr, ",") {
			if lhsStr == strings.Trim(strings.TrimSpace(item), `"'`) {
				return true, false, nil
			}
		}
		return false, false, nil
	}
	return false, false, fmt.Errorf("unsupported operator %q", r.Op)
}

// trimBlank cuts the four characters that JSON allows around a value (RFC 8259) and no
// others: strings.TrimSpace also cuts \v, \f and Unicode spaces, which a target reads as
// part of the body.
func trimBlank(body []byte) string { return strings.Trim(string(body), " \t\r\n") }

// ParamsFromJSONStrict parses a single JSON object strictly, failing closed on
// malformed JSON, trailing JSON values, or duplicate object keys.
// Empty/whitespace bodies return an empty map without error.
func ParamsFromJSONStrict(raw []byte) (map[string]any, error) {
	trimmed := trimBlank(raw)
	if trimmed == "" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	val, err := decodeUniqueJSON(dec)
	if err != nil {
		return nil, fmt.Errorf("malformed JSON body: %w", err)
	}
	// Reject any trailing tokens (e.g. `{"a":1}{"a":2}`).
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, errors.New("malformed JSON body: trailing data after JSON value")
	}
	if val == nil {
		return map[string]any{}, nil
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("malformed JSON body: expected JSON object")
	}
	return m, nil
}

func decodeUniqueJSON(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeUniqueJSONWithFirst(dec, tok)
}

func decodeUniqueJSONWithFirst(dec *json.Decoder, tok json.Token) (any, error) {
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		seenLower := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected string key, got %T", kTok)
			}
			// seigo.profile.v1 fold (shared with protocol.FoldKey and the
			// SDKs): one rule every client can reproduce exactly.
			lower := foldKey(key)
			if prev, dup := seenLower[lower]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q (conflicts with %q)", key, prev)
			}
			seenLower[lower] = key
			v, err := decodeUniqueJSON(dec)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, fmt.Errorf("expected '}', got %v", end)
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			v, err := decodeUniqueJSON(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, fmt.Errorf("expected ']', got %v", end)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %q", delim)
	}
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

var (
	ErrAmbiguousField = errors.New("ambiguous dotted field: literal key shadows nested path")
	jsonNumberRe      = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)
)

// LookupFieldStrict resolves a top-level or dot-separated nested field from params.
// For dotted paths (e.g. "a.b.c"), it resolves ONLY the nested path and fails closed
// with ErrAmbiguousField if a literal key matches the full path OR any partial dotted
// prefix at any object level (e.g. "a.b" alongside {"a":{"b":{"c":1}}}).
func LookupFieldStrict(params map[string]any, path string) (any, bool, error) {
	if params == nil {
		return nil, false, nil
	}
	if !strings.Contains(path, ".") {
		v, ok := params[path]
		return v, ok, nil
	}
	segs := strings.Split(path, ".")
	var curr any = params
	for i := 0; i < len(segs); i++ {
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false, nil
		}
		// Reject any literal dotted prefix at this level (e.g. "a.b" or "a.b.c").
		for end := i + 2; end <= len(segs); end++ {
			dotted := strings.Join(segs[i:end], ".")
			if _, hasLiteral := m[dotted]; hasLiteral {
				return nil, false, fmt.Errorf("%w: %q (literal key %q)", ErrAmbiguousField, path, dotted)
			}
		}
		next, exists := m[segs[i]]
		if !exists {
			return nil, false, nil
		}
		curr = next
	}
	return curr, true, nil
}

// LookupField resolves a top-level or dot-separated nested field from params.
func LookupField(params map[string]any, path string) (any, bool) {
	v, ok, err := LookupFieldStrict(params, path)
	if err != nil {
		return nil, false
	}
	return v, ok
}

// StrictDecimal converts a number, or a text that JSON would read as one, without
// rounding. NaN, infinity and forms that JSON does not have (0x1p10, 1_000, 5,000)
// are refused.
func StrictDecimal(v any) (model.Decimal, bool) {
	var text string
	switch x := v.(type) {
	case float64:
		return model.DecimalFromFloat(x)
	case int, int64:
		text = fmt.Sprint(x)
	case json.Number:
		text = x.String()
	case string:
		text = x
	default:
		return model.Decimal{}, false
	}
	if text = strings.TrimSpace(text); !jsonNumberRe.MatchString(text) {
		return model.Decimal{}, false
	}
	d, err := model.ParseDecimal(text)
	return d, err == nil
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

// foldKey mirrors protocol.FoldKey (policy cannot import protocol).
func foldKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == '\u212a':
			return 'k'
		case r == '\u017f':
			return 's'
		}
		return r
	}, k)
}
