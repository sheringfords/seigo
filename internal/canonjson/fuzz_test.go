package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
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
