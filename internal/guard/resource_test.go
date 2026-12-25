package guard

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestDeriveResource(t *testing.T) {
	const byCustomer = "customer:{customer}/"
	for _, c := range []struct {
		template, action string
		params           string
		want             string // "": refused
	}{
		{byCustomer, "mcp:pay:refund", `{"customer":"42"}`, "customer:42/"},
		{byCustomer, "mcp:pay:refund", `{"customer":42}`, "customer:42/"},
		{"org:{org.id}/user:{user}", "a", `{"org":{"id":"o-1"},"user":"u@x"}`, "org:o-1/user:u@x"},
		{byCustomer, "http:pay:post:/refunds?customer=42", `{"customer":"42"}`, ""},
		{byCustomer, "http:pay:post:/refunds?x=42", `{"customer":"42"}`, "customer:42/"},
		{byCustomer, "a", `{}`, ""}, {byCustomer, "a", `null`, ""}, {byCustomer, "a", `{"customer":null}`, ""}, {byCustomer, "a", `{"customer":""}`, ""},
		{byCustomer, "a", `{"customer":["42"]}`, ""}, {byCustomer, "a", `{"customer":{"id":"42"}}`, ""}, {byCustomer, "a", `{"customer":true}`, ""},
		{byCustomer, "a", `{"customer":4.2}`, ""}, {byCustomer, "a", `{"customer":1e300}`, ""},
		// What would look like a name beneath another, or like the same name.
		{byCustomer, "a", `{"customer":"42/x"}`, ""}, {byCustomer, "a", `{"customer":"42:x"}`, ""}, {byCustomer, "a", `{"customer":" 42"}`, ""},
		{byCustomer, "a", `{"customer":"42%2Fx"}`, ""}, {byCustomer, "a", `{"customer":".."}`, ""}, {byCustomer, "a", `{"customer":"42\\n"}`, ""},
		{byCustomer, "a", `{"customer":"42","Customer":"99"}`, ""},
		{"org:{org.id}", "a", `{"org":{"id":"1","ID":"2"}}`, ""}, {"org:{org.id}", "a", `{"org.id":"2","org":{"id":"1"}}`, ""},
	} {
		var params map[string]any
		dec := json.NewDecoder(strings.NewReader(strings.ReplaceAll(c.params, `\\n`, `\n`)))
		dec.UseNumber()
		if err := dec.Decode(&params); err != nil {
			t.Fatal(err)
		}
		got, err := DeriveResource(c.template, c.action, params)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s of %s %s: %q %v", c.template, c.action, c.params, got, err)
		}
	}
	if got, err := DeriveResource(byCustomer, "a", map[string]any{"customer": float64(42)}); got != "customer:42/" || err != nil {
		t.Errorf("a float: %q %v", got, err)
	}
	for _, bad := range []string{"customer", "", "{a}{b}", "x{a}", "{a}x", "{a", "a:{}", "a:{b}/{c", "a b:{c}", "a:{b}}"} {
		if config.CheckLeaseResource(bad) == nil {
			t.Errorf("template %q was accepted", bad)
		}
	}
	for _, good := range []string{"{a}", "a:{b}", "a:{b}/", "a/{b}/c/{d.e}", "a:{b}:{c}"} {
		if err := config.CheckLeaseResource(good); err != nil {
			t.Error(err)
		}
	}
}
