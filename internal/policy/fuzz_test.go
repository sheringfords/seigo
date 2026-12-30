package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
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

// FuzzParamsFromJSONStrict: what a policy judges is what the target reads. An object
// that is accepted is JSON, means the same to encoding/json, and repeats no member.
func FuzzParamsFromJSONStrict(f *testing.F) {
	for _, s := range []string{``, ` `, `null`, `{}`, `{"a":1}`, `{"a":1,"a":2}`, `{"a":{"b":1,"\u0062":2}}`, `{"a":[{"b":1,"b":2}]}`, `[]`, `1`, `{"a":1}{"a":2}`,
		`{"a":1} x`, `{"a":1e999}`, `{"A":1,"a":2}`, `{"a":`, `{"a":"\ud800"}`, "{\"a\":\"\xff\"}",
		"\v\v{\"a\":1}", "\v\v{\"\xff\":\"\xff00\"}", "{\"a\":1}\f", "\u00a0{}", "\v", " \t\r\n{\"a\":1}\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := ParamsFromJSONStrict(in)
		if err != nil {
			if got != nil {
				t.Fatalf("%q: %v with an error: %v", in, got, err)
			}
			return
		}
		if got == nil {
			t.Fatalf("%q: no map and no error", in)
		}
		if strings.Trim(string(in), " \t\r\n") == "" {
			return
		}
		var want map[string]any
		dec := json.NewDecoder(bytes.NewReader(in))
		dec.UseNumber()
		if err := dec.Decode(&want); err != nil || dec.More() {
			t.Fatalf("%q was accepted, and encoding/json says %v", in, err)
		}
		if len(want)+len(got) > 0 && !reflect.DeepEqual(got, want) {
			t.Fatalf("%q means %#v, and was read as %#v", in, want, got)
		}
		// encoding/json keeps the last of two equal members, so count them.
		if n, m := members(json.NewDecoder(bytes.NewReader(in))), size(want); n != m {
			t.Fatalf("%q has %d members, and %d were read", in, n, m)
		}
	})
}

// members counts the members of all objects as they are written.
func members(dec *json.Decoder) int {
	var value func() int
	value = func() int {
		tok, err := dec.Token()
		if err != nil {
			return 0
		}
		open, ok := tok.(json.Delim)
		n := 0
		if !ok {
			return n
		}
		for dec.More() {
			if open == '{' {
				_, _ = dec.Token()
				n++
			}
			n += value()
		}
		_, _ = dec.Token()
		return n
	}
	return value()
}

func size(v any) int {
	n := 0
	switch v := v.(type) {
	case map[string]any:
		n = len(v)
		for _, item := range v {
			n += size(item)
		}
	case []any:
		for _, item := range v {
			n += size(item)
		}
	}
	return n
}
