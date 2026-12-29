package config

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/model"
)

func TestSearchAttributesOfAFile(t *testing.T) {
	many := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "  a%d: int\n", i)
		}
		return b.String()
	}
	for _, c := range []struct{ name, text, bad string }{
		{"all types", "  customer_id: string\n  amount: int\n  paid: bool\n  due: timestamp\n", ""},
		{"16 names", many(16), ""},
		{"17 names", many(17), "the limit is 16"},
		{"the longest name", "  " + strings.Repeat("a", 63) + ": int\n", ""},
		{"a name too long", "  " + strings.Repeat("a", 64) + ": int\n", "must match"},
		{"a name of 129 bytes", "  " + strings.Repeat("a", 129) + ": int\n", "must match"},
		{"capital", "  Customer: string\n", "must match"},
		{"hyphen", "  customer-id: string\n", "must match"},
		{"dot", "  customer.min: string\n", "must match"},
		{"digit first", "  1a: string\n", "must match"},
		{"empty name", "  \"\": string\n", "must match"},
		{"line break", "  \"a\\n\": string\n", "must match"},
		{"secret", "  client_secret: string\n", "names a secret"},
		{"token", "  session_token: string\n", "names a secret"},
		{"API key", "  api_key: string\n", "names a secret"},
		{"password", "  password: string\n", "names a secret"},
		{"unknown type", "  amount: float\n", "must be string, int, bool or timestamp"},
		{"capital type", "  amount: Int\n", "must be string"},
		{"no type", "  amount:\n", "must be string"},
		{"a type of 129 bytes", "  amount: " + strings.Repeat("i", 129) + "\n", "must be string"},
	} {
		for version, file := range map[string]string{
			"v1": "version: 1\ntargets: { aa: { base_url: http://127.0.0.1:1 } }\n",
			"v2": "version: 2\ntargets: { aa: { designate: { http: { url: http://127.0.0.1:1 } } } }\n",
		} {
			cfg, err := loadText(t, file+"search_attributes:\n"+c.text)
			if c.bad != "" {
				if err == nil || !strings.Contains(err.Error(), c.bad) {
					t.Errorf("%s %s: %v", version, c.name, err)
				}
			} else if err != nil || len(cfg.SearchAttributes) != strings.Count(c.text, "\n") {
				t.Errorf("%s %s: %v %v", version, c.name, cfg, err)
			}
		}
	}
}

func TestSearchAttributeValues(t *testing.T) {
	c := &Config{SearchAttributes: map[string]string{"s": "string", "i": "int", "b": "bool", "t": "timestamp", "odd": "float", "auth_code": "string"}}
	long := strings.Repeat("ä", 64) // 128 bytes
	for _, x := range []struct {
		name, value string
		want        any // nil for a refusal
	}{
		{"s", "Zoë & co", "Zoë & co"}, {"s", long, long}, {"s", long + "a", nil}, {"s", "", nil}, {"s", "a\x00", nil}, {"s", "a\nb", nil}, {"s", "\xff", nil},
		{"i", "0", int64(0)}, {"i", "-9223372036854775808", int64(-1 << 63)}, {"i", "9223372036854775808", nil}, {"i", "+1", nil}, {"i", "01", nil}, {"i", "-0", nil},
		{"i", "1.0", nil}, {"i", " 1", nil}, {"i", "", nil}, {"i", strings.Repeat("0", 128) + "1", nil},
		{"b", "true", true}, {"b", "false", false}, {"b", "TRUE", nil}, {"b", "1", nil},
		{"t", "2026-01-31T12:00:00Z", "2026-01-31T12:00:00Z"}, {"t", "2026-01-31T14:00:00.123456+02:00", "2026-01-31T12:00:00.123456Z"},
		{"t", "1969-12-31T23:59:59.5Z", "1969-12-31T23:59:59.5Z"}, {"t", "2026-01-31T12:00:00.1234567Z", nil}, {"t", "2027-02-03", nil}, {"t", "1769860800", nil},
		{"missing", "a", nil}, {"S", "a", nil}, {"odd", "1", nil}, {"auth_code", "a", nil},
	} {
		a, err := c.SearchAttribute(x.name, x.value)
		if x.want == nil {
			if !errors.Is(err, ErrAttribute) || a != (model.Attribute{}) {
				t.Errorf("%s=%.40q: %+v %v", x.name, x.value, a, err)
			} else if len(x.value) > 2 && strings.Contains(err.Error(), x.value) {
				t.Errorf("the error repeats the value: %v", err)
			}
			continue
		}
		if err != nil || a.Value() != x.want || a.Type != c.SearchAttributes[x.name] {
			t.Errorf("%s=%.40q: %+v (%v) %v, want %v", x.name, x.value, a, a.Value(), err, x.want)
		}
	}
	if _, err := (*Config)(nil).SearchAttribute("s", "a"); !errors.Is(err, ErrAttribute) {
		t.Errorf("without a configuration: %v", err)
	}
}
