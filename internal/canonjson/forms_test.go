package canonjson

import (
	"errors"
	"math"
	"strings"
	"testing"
)

// The bytes of each form are fixed: signatures and digests that exist cover them.
// The three forms agree on plain input and differ exactly where this table says.
func TestFormsAreFixed(t *testing.T) {
	for _, c := range []struct{ name, in, jcs, legacy string }{
		{"order of members", `{"b":1,"a":{"d":[],"c":{}}}`, `{"a":{"c":{},"d":[]},"b":1}`, `{"a":{"c":{},"d":[]},"b":1}`},
		// UTF-16 puts an emoji before U+FF61, and UTF-8 after it.
		{"order beyond the BMP", "{\"\uff61\":1,\"\U0001f600\":2}", "{\"\U0001f600\":2,\"\uff61\":1}", "{\"\uff61\":1,\"\U0001f600\":2}"},
		{"numbers", `[1.0,1e2,-0,1E-7,0.10]`, `[1,100,0,1e-7,0.1]`, `[1.0,1e2,-0,1E-7,0.10]`},
		{"escapes", `"\u0001\b\f\n\r\t\"\\\/<>&\u2028é"`, "\"\\u0001\\b\\f\\n\\r\\t\\\"\\\\/<>&\u2028é\"", `"\u0001\b\f\n\r\t\"\\/<>&\u2028é"`},
	} {
		v, err := ParseStrict([]byte(c.in))
		if err != nil {
			t.Fatal(c.name, err)
		}
		if got, err := JCS([]byte(c.in)); err != nil || string(got) != c.jcs {
			t.Errorf("%s: JCS says %s %v, want %s", c.name, got, err, c.jcs)
		}
		if got, err := Legacy(v); err != nil || string(got) != c.legacy {
			t.Errorf("%s: Legacy says %s %v, want %s", c.name, got, err, c.legacy)
		}
	}
	// Go values, as the callers give them.
	got, err := Legacy(struct {
		B map[string]string `json:"b"`
		A float64           `json:"a"`
		C []string          `json:"c"`
	}{map[string]string{"k": "<v>"}, 1e21, nil})
	if want := `{"a":1e+21,"b":{"k":"<v>"},"c":null}`; err != nil || string(got) != want {
		t.Errorf("%s %v, want %s", got, err, want)
	}
	if _, err := Legacy(math.Inf(1)); err == nil {
		t.Error("infinity has a form")
	}
	if got, err := LegacyArguments(map[string]any{"b": "<", "a": 1}); err != nil || string(got) != `{"a":1,"b":"\u003c"}` {
		t.Errorf("%s %v", got, err)
	}
	if got, err := Profile(map[string]any{"b": []string{"<"}, "a": int64(1)}); err != nil || string(got) != `{"a":1,"b":["<"]}` {
		t.Errorf("%s %v", got, err)
	}
	if got, err := Profile(map[string]any{"\uff61": maxProfileInt, "\U0001f600": -maxProfileInt}); err != nil || string(got) != "{\"\U0001f600\":-9007199254740991,\"\uff61\":9007199254740991}" {
		t.Errorf("%s %v", got, err)
	}
}

// What a form has no spelling for is an error with the kind of that form.
func TestFormsRefuse(t *testing.T) {
	var deep any = "x"
	for range maxJCSDepth + 1 {
		deep = []any{deep}
	}
	for want, v := range map[string]any{"too_deep": deep, "bad_number": 1.5, "malformed_json": struct{}{}, "invalid_utf8": "\xff"} {
		var refused *ProfileError
		if _, err := Profile(v); !errors.As(err, &refused) || refused.Code != want {
			t.Errorf("%v, want %s", err, want)
		}
	}
	for _, n := range []int64{maxProfileInt + 1, -maxProfileInt - 1} {
		if got, err := Profile(n); err == nil {
			t.Errorf("%d is written as %s", n, got)
		}
	}
	in := strings.Repeat("[", maxJCSDepth+2) + strings.Repeat("]", maxJCSDepth+2)
	if _, err := JCS([]byte(in)); !errors.Is(err, ErrNonCanonicalJSON) {
		t.Errorf("%v", err)
	}
	// An event may be nested as deeply as encoding/json allows.
	if _, err := Legacy(deep); err != nil {
		t.Error(err)
	}
}
