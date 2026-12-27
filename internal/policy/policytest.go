package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/sheringfords/seigo/internal/config"
)

// Deterministic policy testing for `seigo policy test` (Phase A item 5).
//
// A suite is a policy (a bare PolicyConfig plus an optional
// require_approval default) and fixtures: named parameter objects with the
// decision each must produce. Evaluation uses the same content rules as the
// gateway (deny_if, require_approval_if, auto_approve_if, default and
// require_approval) on parameters decoded exactly as request
// bodies are (ParamsFromJSON). The circuit breaker and rate limit need live
// run state and are not evaluated.
//
// For every fixture whose expected decision is DENY or REQUIRE_APPROVAL the
// runner also evaluates adversarial variants of its parameters (key case
// variant, number sent as a string, number in exponent form, nested field
// sent as a literal dotted key, missing field, padded string, string case
// variant). A variant that yields a more permissive decision than the
// original is a blind spot: an agent could send it to get past the rule.

// TestPolicy is the policy file of a suite.
type TestPolicy struct {
	config.PolicyConfig `yaml:",inline"`
	RequireApproval     bool `yaml:"require_approval,omitempty"`
}

// TestCase is one fixture.
type TestCase struct {
	Name   string          `json:"name"`
	Params json.RawMessage `json:"params"`
	Expect Decision        `json:"expect"`
}

// TestFixtures is the fixtures file of a suite.
type TestFixtures struct {
	Cases []TestCase `json:"cases"`
}

// CaseResult is the outcome of one fixture.
type CaseResult struct {
	Name        string   `json:"name"`
	Expect      Decision `json:"expect"`
	Got         Decision `json:"got"`
	MatchedRule string   `json:"matched_rule,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Pass        bool     `json:"pass"`
}

// BlindSpot is an adversarial variant that weakened a decision.
type BlindSpot struct {
	Case      string          `json:"case"`
	Mutation  string          `json:"mutation"`
	Params    json.RawMessage `json:"params"`
	Original  Decision        `json:"original"`
	Got       Decision        `json:"got"`
	GotReason string          `json:"got_reason,omitempty"`
}

// TestReport is the full result of a suite.
type TestReport struct {
	Cases          []CaseResult `json:"cases"`
	Failed         int          `json:"failed"`
	UnmatchedRules []string     `json:"unmatched_rules"`
	MutantsRun     int          `json:"mutants_run"`
	BlindSpots     []BlindSpot  `json:"blind_spots"`
	NotEvaluated   []string     `json:"not_evaluated,omitempty"`
}

// LoadTestPolicy parses a policy file strictly (unknown keys are errors)
// and validates every rule.
func LoadTestPolicy(data []byte) (*TestPolicy, error) {
	var p TestPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("policy: %w", err)
	}
	switch p.Default {
	case "", config.DefaultDeny, config.DefaultRequireApproval, config.DefaultAllow:
	default:
		return nil, fmt.Errorf("policy: default %q must be deny, require_approval or allow", p.Default)
	}
	for _, group := range [][]string{p.DenyIf, p.RequireApprovalIf, p.AutoApproveIf} {
		for _, r := range group {
			if _, err := ParseRule(r); err != nil {
				return nil, fmt.Errorf("policy rule %q: %w", r, err)
			}
		}
	}
	return &p, nil
}

// LoadTestFixtures parses a fixtures file strictly.
func LoadTestFixtures(data []byte) (*TestFixtures, error) {
	var f TestFixtures
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("fixtures: %w", err)
	}
	if len(f.Cases) == 0 {
		return nil, errors.New("fixtures: no cases")
	}
	for i, c := range f.Cases {
		switch c.Expect {
		case DecisionAllow, DecisionRequireApproval, DecisionDeny:
		default:
			return nil, fmt.Errorf("fixtures: case %d (%q): expect must be ALLOW, REQUIRE_APPROVAL or DENY", i, c.Name)
		}
		var obj map[string]any
		if err := json.Unmarshal(c.Params, &obj); err != nil || obj == nil {
			return nil, fmt.Errorf("fixtures: case %d (%q): params must be a JSON object", i, c.Name)
		}
	}
	return &f, nil
}

func decisionRank(d Decision) int {
	switch d {
	case DecisionDeny, DecisionCircuitOpen:
		return 3
	case DecisionRequireApproval:
		return 2
	default:
		return 1
	}
}

func (p *TestPolicy) evaluate(raw json.RawMessage) Result {
	pc := p.PolicyConfig
	// Live-state checks are out of scope for a fixture run.
	pc.MaxOpenUncertain, pc.MaxRunsPerWindow, pc.Window = 0, 0, ""
	res, _ := Evaluate(context.Background(), nil, "policy-test", &pc, ParamsFromJSON(raw), p.RequireApproval)
	return res
}

// RunPolicyTests evaluates every fixture and its adversarial variants.
func RunPolicyTests(p *TestPolicy, f *TestFixtures) TestReport {
	rep := TestReport{UnmatchedRules: []string{}, BlindSpots: []BlindSpot{}}
	if p.MaxOpenUncertain > 0 || p.MaxRunsPerWindow > 0 {
		rep.NotEvaluated = append(rep.NotEvaluated, "max_open_uncertain / max_runs_per_window need live run state and are not evaluated")
	}
	matched := map[string]bool{}
	for _, c := range f.Cases {
		res := p.evaluate(c.Params)
		if res.MatchedRule != "" {
			matched[res.MatchedRule] = true
		}
		cr := CaseResult{Name: c.Name, Expect: c.Expect, Got: res.Decision, MatchedRule: res.MatchedRule, Reason: res.Reason, Pass: res.Decision == c.Expect}
		if !cr.Pass {
			rep.Failed++
		}
		rep.Cases = append(rep.Cases, cr)
		if c.Expect == DecisionAllow || !cr.Pass {
			continue
		}
		for _, m := range paramMutants(c.Params) {
			rep.MutantsRun++
			mres := p.evaluate(m.params)
			if decisionRank(mres.Decision) < decisionRank(res.Decision) {
				rep.BlindSpots = append(rep.BlindSpots, BlindSpot{Case: c.Name, Mutation: m.name, Params: m.params, Original: res.Decision, Got: mres.Decision, GotReason: mres.Reason})
			}
		}
	}
	for _, group := range [][]string{p.DenyIf, p.RequireApprovalIf, p.AutoApproveIf} {
		for _, r := range group {
			if !matched[r] {
				rep.UnmatchedRules = append(rep.UnmatchedRules, r)
			}
		}
	}
	return rep
}

type paramMutant struct {
	name   string
	params json.RawMessage
}

// paramMutants returns adversarial variants of a parameter object. Paths
// are visited in sorted order so the output is deterministic.
func paramMutants(raw json.RawMessage) []paramMutant {
	var out []paramMutant
	base := decodeParams(raw)
	add := func(name string, v map[string]any) {
		b, err := json.Marshal(v)
		if err == nil {
			out = append(out, paramMutant{name: name, params: b})
		}
	}
	for _, path := range leafPaths(base, nil) {
		dotted := strings.Join(path, ".")
		leaf := getPath(base, path)
		// Key case variant of the last path element.
		if last := path[len(path)-1]; strings.ToUpper(last) != last {
			v := decodeParams(raw)
			parent := getParent(v, path)
			val := parent[last]
			delete(parent, last)
			parent[strings.ToUpper(last[:1])+last[1:]] = val
			add("key case variant "+dotted, v)
		}
		// Missing field.
		v := decodeParams(raw)
		delete(getParent(v, path), path[len(path)-1])
		add("missing field "+dotted, v)
		// Nested field sent as a literal dotted key.
		if len(path) > 1 {
			v := decodeParams(raw)
			delete(getParent(v, path), path[len(path)-1])
			v[dotted] = leaf
			add("literal dotted key "+dotted, v)
		}
		switch x := leaf.(type) {
		case json.Number:
			v := decodeParams(raw)
			getParent(v, path)[path[len(path)-1]] = x.String()
			add("number as string "+dotted, v)
			if f, err := x.Float64(); err == nil {
				v := decodeParams(raw)
				getParent(v, path)[path[len(path)-1]] = json.Number(fmt.Sprintf("%e", f))
				add("number in exponent form "+dotted, v)
			}
		case string:
			v := decodeParams(raw)
			getParent(v, path)[path[len(path)-1]] = " " + x + " "
			add("padded string "+dotted, v)
			if up := strings.ToUpper(x); up != x {
				v := decodeParams(raw)
				getParent(v, path)[path[len(path)-1]] = up
				add("string case variant "+dotted, v)
			} else if low := strings.ToLower(x); low != x {
				v := decodeParams(raw)
				getParent(v, path)[path[len(path)-1]] = low
				add("string case variant "+dotted, v)
			}
		}
	}
	return out
}

func decodeParams(raw json.RawMessage) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	_ = dec.Decode(&m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func leafPaths(m map[string]any, prefix []string) [][]string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out [][]string
	for _, k := range keys {
		p := append(append([]string(nil), prefix...), k)
		if sub, ok := m[k].(map[string]any); ok && len(sub) > 0 {
			out = append(out, leafPaths(sub, p)...)
			continue
		}
		out = append(out, p)
	}
	return out
}

func getParent(m map[string]any, path []string) map[string]any {
	cur := m
	for _, k := range path[:len(path)-1] {
		cur = cur[k].(map[string]any)
	}
	return cur
}

func getPath(m map[string]any, path []string) any {
	return getParent(m, path)[path[len(path)-1]]
}
