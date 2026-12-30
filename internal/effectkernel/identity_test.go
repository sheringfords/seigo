package effectkernel

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestIdentityDigest(t *testing.T) {
	id := config.EffectIdentity{Fields: []string{"customer_id", "invoice.id"}}
	digest := func(tenant, op, params string) (string, error) {
		var p map[string]any
		dec := json.NewDecoder(strings.NewReader(params))
		dec.UseNumber()
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		return identityDigest(tenant, op, id, p)
	}
	base, err := digest("acme", "tool:pay:refund", `{"customer_id":"cus_1","invoice":{"id":42},"note":"first"}`)
	if err != nil {
		t.Fatal(err)
	}
	for name, params := range map[string]string{
		"another note":     `{"customer_id":"cus_1","invoice":{"id":42},"note":"again"}`,
		"a number as text": `{"customer_id":"cus_1","invoice":{"id":"42"}}`,
		"42.0 and a space": `{"invoice":{"id":42.0},"customer_id":" cus_1"}`,
	} {
		if got, err := digest("acme", "tool:pay:refund", params); err != nil || got != base {
			t.Errorf("%s: another effect (%v)", name, err)
		}
	}
	for name, c := range map[string][3]string{
		"another tenant":    {"globex", "tool:pay:refund", `{"customer_id":"cus_1","invoice":{"id":42}}`},
		"another operation": {"acme", "tool:pay:charge", `{"customer_id":"cus_1","invoice":{"id":42}}`},
		"another customer":  {"acme", "tool:pay:refund", `{"customer_id":"cus_2","invoice":{"id":42}}`},
		"values swapped":    {"acme", "tool:pay:refund", `{"customer_id":42,"invoice":{"id":"cus_1"}}`},
		"above 2^53":        {"acme", "tool:pay:refund", `{"customer_id":"cus_1","invoice":{"id":9007199254740993}}`},
		"at 2^53":           {"acme", "tool:pay:refund", `{"customer_id":"cus_1","invoice":{"id":9007199254740992}}`},
	} {
		if got, err := digest(c[0], c[1], c[2]); err != nil || got == base {
			t.Errorf("%s: the same effect (%v)", name, err)
		}
	}
	a, _ := digest("acme", "op", `{"customer_id":"c","invoice":{"id":9007199254740993}}`)
	b, _ := digest("acme", "op", `{"customer_id":"c","invoice":{"id":9007199254740992}}`)
	if a == b {
		t.Error("two invoice numbers above 2^53 are one effect")
	}
	for name, params := range map[string]string{
		"missing":    `{"customer_id":"cus_1"}`,
		"null":       `{"customer_id":null,"invoice":{"id":42}}`,
		"empty":      `{"customer_id":" ","invoice":{"id":42}}`,
		"a list":     `{"customer_id":["cus_1"],"invoice":{"id":42}}`,
		"both forms": `{"customer_id":"cus_1","invoice":{"id":42},"invoice.id":43}`,
	} {
		if _, err := digest("acme", "op", params); err == nil {
			t.Errorf("%s: a digest without a value", name)
		}
	}
}
