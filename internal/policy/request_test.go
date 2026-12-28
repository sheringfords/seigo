package policy

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

const form = "application/x-www-form-urlencoded"

func TestReadRequestReadsFormsLikeJSON(t *testing.T) {
	got, err := ReadRequest(form+"; charset=UTF-8", "", []byte("metadata[order]=o-9&amount=5000&expand[]=a&expand[]=b&items[0][price]=p%26q"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"amount": "5000", "metadata": map[string]any{"order": "o-9"}, "expand": Repeated{"a", "b"},
		"items": map[string]any{"0": map[string]any{"price": "p&q"}},
	}
	if !reflect.DeepEqual(got.Params, want) {
		t.Fatalf("params %#v", got.Params)
	}
	again, err := ReadRequest(form, "", []byte("amount=5000&items%5B0%5D%5Bprice%5D=p%26q&expand[]=a&expand[]=b&metadata[order]=o-9"))
	if err != nil || again.Form != got.Form || got.Form == "" {
		t.Fatalf("one form in two spellings: %q %q %v", got.Form, again.Form, err)
	}
	pol := &config.PolicyConfig{DenyIf: config.StringList{"amount > 1000"}}
	if _, err := EvaluateDeny(pol, got.Params); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("a form amount passed the rule: %v", err)
	}
}

func TestReadRequestRefusesWhatATargetCouldReadDifferently(t *testing.T) {
	for _, c := range []struct{ name, contentType, query, body string }{
		{"value in both places", "application/json", "amount=5000", `{"amount":1}`},
		{"nested value in both places", "application/json", "a[b]=2", `{"a":{"b":1}}`},
		{"object in the body, value in the query", "application/json", "a=2", `{"a":{"b":1}}`},
		{"null in the body", "application/json", "a=2", `{"a":null}`},
		{"case variant across both", "application/json", "Amount=1", `{"amount":1}`},
		{"case variant in a form", form, "", "Amount=1&amount=1"},
		{"case variant in the query", "", "Amount=1&amount=1", ""},
		{"two shapes", form, "", "a=1&a[b]=2"},
		{"value and list", form, "", "a=1&a[]=2"},
		{"list of objects", form, "", "a[][b]=2"},
		{"unclosed bracket", form, "", "a[b=2"},
		{"text after a bracket", form, "", "a[b]c=2"},
		{"name begins with a bracket", form, "", "[a]=2"},
		{"name begins with a space", form, "", "+amount=2"},
		{"semicolon", form, "", "a=1;b=2"},
		{"bad escape", form, "", "a=%zz"},
		{"charset", form + "; charset=utf-7", "", "a=1"},
		{"JSON labelled as a form that hides a parameter", form, "", `{"note":"&amount=5000&"}`},
		{"form without its content type", "application/json", "", "amount=1"},
		{"too many names", form, "", strings.Repeat("a", 1) + "=1" + manyNames(maxFormNames)},
	} {
		if got, err := ReadRequest(c.contentType, c.query, []byte(c.body)); err == nil {
			t.Errorf("%s: read as %#v", c.name, got.Params)
		}
	}
	for _, c := range []struct{ contentType, query, body string }{
		{"application/json", "amount=5", `{"amount":5,"a":{"b":1}}`},
		{form, "a[b]=1", "a[b]=1&a[c]=2"},
		{form, "", `{"amount":5}`}, // the default label of command line clients
		{"", "", ""},
	} {
		if _, err := ReadRequest(c.contentType, c.query, []byte(c.body)); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func manyNames(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("&n" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strings.Repeat("y", i/26) + "=1")
	}
	return b.String()
}

// A name given twice has no single value, so no rule may decide on it.
func TestRepeatedParameterIsIndeterminate(t *testing.T) {
	req, err := ReadRequest("", "to=evil&to=good&n=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"to == evil", "to != good", "to in [evil]", "to > 1"} {
		if matched, indeterminate, err := EvalRuleDetailed(rule, req.Params); matched || !indeterminate || err != nil {
			t.Errorf("%s: matched=%v indeterminate=%v %v", rule, matched, indeterminate, err)
		}
	}
}

// TestRulesDoNotDecideOnAListOrObject: a target may read x[0]=eur or
// {"x":["eur"]} as eur. No operator decides on such a value, so it is refused,
// held, and never approved by itself.
func TestRulesDoNotDecideOnAListOrObject(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	calls := []struct{ name, contentType, query, body string }{
		{"form index", form, "", "currency[0]=eur"},
		{"form name", form, "", "currency[x]=eur"},
		{"form list", form, "", "currency[]=eur"},
		{"form repeated", form, "", "currency=usd&currency=eur"},
		{"query index", "application/json", "currency[0]=eur", `{"amount":1}`},
		{"JSON list", "application/json", "", `{"currency":["eur"]}`},
		{"JSON object", "application/json", "", `{"currency":{"0":"eur"}}`},
		{"JSON null", "application/json", "", `{"currency":null}`},
	}
	for _, c := range calls {
		req, err := ReadRequest(c.contentType, c.query, []byte(c.body))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, rule := range []string{"currency == eur", "currency != usd", "currency in [eur, gbp]", "currency != 5", "currency == 5", "currency > 5"} {
			if matched, indeterminate, err := EvalRuleDetailed(rule, req.Params); matched || !indeterminate || err != nil {
				t.Errorf("%s, %s: matched=%v indeterminate=%v %v", c.name, rule, matched, indeterminate, err)
			}
			if res, err := EvaluateDeny(&config.PolicyConfig{DenyIf: config.StringList{rule}}, req.Params); err == nil {
				t.Errorf("%s, deny_if %s: %+v", c.name, rule, res)
			}
			held, err := EvaluateAt(t.Context(), time.Now(), nil, "s", &config.PolicyConfig{RequireApprovalIf: config.StringList{rule}}, req.Params, false)
			if err != nil || held.Decision != DecisionRequireApproval {
				t.Errorf("%s, require_approval_if %s: %+v %v", c.name, rule, held, err)
			}
			auto, err := EvaluateAt(t.Context(), time.Now(), nil, "s", &config.PolicyConfig{AutoApproveIf: config.StringList{rule}}, req.Params, true)
			if err != nil || auto.Decision != DecisionRequireApproval {
				t.Errorf("%s, auto_approve_if %s: %+v %v", c.name, rule, auto, err)
			}
		}
	}
	for rule, want := range map[string]bool{"currency == eur": true, "currency != usd": true, "currency in [eur, gbp]": true, "currency == usd": false} {
		if matched, indeterminate, _ := EvalRuleDetailed(rule, map[string]any{"currency": "eur"}); matched != want || indeterminate {
			t.Errorf("a plain value, %s: %v %v", rule, matched, indeterminate)
		}
	}
}
