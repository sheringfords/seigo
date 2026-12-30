package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// The canonical form is what Seigo hashes and signs: it has one spelling, it
// says the same as its input, and whatever two parsers could read differently
// has none.
func FuzzJCSCanonicalize(f *testing.F) {
	for _, s := range []string{
		`null`, ` {"b":1,"a":[true,false,null,"x"]} `, `{"a":1e2,"b":1.0,"c":-0,"d":1E-7,"e":123456789012}`,
		`{"\u20ac":1,"\r":2,"\u0080":3,"\ud83d\ude00":4,"a":5}`, `"\u0000\u001f\"\\\/\b\f\n\r\t\u2028"`,
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `"\ud800"`, "\"\xff\"", `9007199254740993`, `9007199254740993.0`, `{"n":9007199254740993e0}`, `90071992547409930e-1`, `1e400`, `[1,]`, `{} {}`, `01`,
		`[[[[[[[[[[1]]]]]]]]]]`, `5e-324`, `1.7976931348623157e308`, `0.1`, `1e21`, `1e-7`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := JCS(in)
		if err != nil {
			if !errors.Is(err, ErrNonCanonicalJSON) || out != nil {
				t.Fatalf("%q: %q %v", in, out, err)
			}
			return
		}
		again, err := JCS(out)
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("%q: the canonical form %q becomes %q %v", in, out, again, err)
		}
		var before, after any
		if err := json.Unmarshal(in, &before); err != nil {
			t.Fatalf("%q was canonicalized, and encoding/json refuses it: %v", in, err)
		}
		if err := json.Unmarshal(out, &after); err != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("%q means %#v, and its canonical form %q means %#v (%v)", in, before, out, after, err)
		}
	})
}

// FuzzParseProfile: what the profile of witnesses accepts is JSON that means the same
// to encoding/json, and has one canonical form, which is that of RFC 8785.
func FuzzParseProfile(f *testing.F) {
	for _, s := range []string{
		`null`, ` {"b":1,"a":[true,false,null,"x"]} `, `{"a":9007199254740991}`, `{"a":9007199254740992}`, `-0`, `1.0`, `1e2`, `01`, `[1,]`, `{} {}`,
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `"\ud800"`, `"\ud83d\ude00"`, "\"\xff\"", "\"\x01\"", `"\u0000\/\b"`, `{"é":1,"z":2,"😀":3}`, `[[[[[[[[1]]]]]]]]`,
		`{"a":1,"A":2}`, `{"ſ":1,"s":[{"K":1,"k":2}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		const most = 1 << 12
		v, err := ParseProfile(in, most)
		if err != nil {
			if refused := (*ProfileError)(nil); !errors.As(err, &refused) || refused.Code == "" || v != nil {
				t.Fatalf("%q: %v %v", in, v, err)
			}
			return
		}
		if len(in) > most {
			t.Fatalf("%d bytes were accepted", len(in))
		}
		out, err := Profile(v)
		if err != nil {
			t.Fatalf("%q was read and has no form: %v", in, err)
		}
		if want := formByHand(t, in); string(out) != want {
			t.Fatalf("%q: the form is %q, and by RFC 8785 %q", in, out, want)
		}
		// JCS refuses names that differ only in case, and the profile does not. What both
		// take has one form.
		if strict, err := JCS(in); err == nil && !bytes.Equal(strict, out) {
			t.Fatalf("%q: the form is %q, and JCS says %q", in, out, strict)
		}
		if again, err := ParseProfile(out, 2*most+most); err != nil || !reflect.DeepEqual(again, v) {
			t.Fatalf("%q is read back as %#v (%v), not %#v", out, again, err, v)
		}
	})
}

// formByHand is the form of RFC 8785 for a document of the profile, made from what
// encoding/json reads and without the writer of this package.
func formByHand(t *testing.T, in []byte) string {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("%q: %v", in, err)
	}
	var form func(v any) string
	form = func(v any) string {
		var parts []string
		switch v := v.(type) {
		case json.Number: // an integer, and the profile takes its shortest spelling only
			return v.String()
		case string:
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}
			// encoding/json escapes these two, and RFC 8785 does not. A backslash before
			// the escape is itself escaped, so it cannot be split.
			return strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029").Replace(strings.TrimSuffix(b.String(), "\n"))
		case []any:
			for _, e := range v {
				parts = append(parts, form(e))
			}
			return "[" + strings.Join(parts, ",") + "]"
		case map[string]any:
			names := slices.SortedFunc(maps.Keys(v), func(a, b string) int {
				return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
			})
			for _, name := range names {
				parts = append(parts, form(name)+":"+form(v[name]))
			}
			return "{" + strings.Join(parts, ",") + "}"
		}
		return fmt.Sprint(map[any]string{nil: "null", true: "true", false: "false"}[v])
	}
	return form(v)
}

// FuzzMCPEnvelope: a message that passes has one meaning. A decoder that ignores case,
// as that of Go does, and one that does not find the same members in it.
func FuzzMCPEnvelope(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`, `{"id":1,"result":{"isError":true}}`,
		`{"id":1,"error":{"code":1}}`, `{"Method":"tools/call"}`, `{"method":"a","method":"b"}`, `{"method":"a","result":null}`, `{"id":1,"result":1,"error":null}`,
		`{"method":"tools/call","params":{"Name":"pay"}}`, `{"method":"tools/call","params":{"argumentſ":{}}}`, `{"method":"a","params":[1]}`,
		`{"result":{"isError":false,"iserror":true}}`, `[]`, `null`, `{"\u006dethod":"a"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		if err := CheckExactEnvelopeMembers(in); err != nil {
			if !errors.Is(err, ErrAmbiguousEnvelope) {
				t.Fatalf("%q: %v", in, err)
			}
			return
		}
		var exact map[string]json.RawMessage
		var loose struct{ ID, Method, Params, Result, Error json.RawMessage }
		if err := errors.Join(json.Unmarshal(in, &exact), json.Unmarshal(in, &loose)); err != nil {
			t.Fatalf("%q passed and cannot be read: %v", in, err)
		}
		for name, got := range map[string]json.RawMessage{"id": loose.ID, "method": loose.Method, "params": loose.Params, "result": loose.Result, "error": loose.Error} {
			if !bytes.Equal(exact[name], got) {
				t.Fatalf("%q: %s is %q or %q", in, name, exact[name], got)
			}
		}
		_, isRequest := exact["method"]
		_, hasResult := exact["result"]
		_, hasError := exact["error"]
		if isRequest && (hasResult || hasError) || hasResult && hasError {
			t.Fatalf("%q is two kinds of message", in)
		}
		var params map[string]json.RawMessage
		if json.Unmarshal(exact["params"], &params) != nil {
			return
		}
		var call struct{ Name, Arguments json.RawMessage }
		if err := json.Unmarshal(exact["params"], &call); err != nil || !bytes.Equal(params["name"], call.Name) || !bytes.Equal(params["arguments"], call.Arguments) {
			t.Fatalf("%q: the call is %q or %q (%v)", in, params, call, err)
		}
	})
}
