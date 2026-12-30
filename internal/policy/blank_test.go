package policy

import (
	"reflect"
	"testing"
)

// A policy judges what the target reads. Only space, tab, CR and LF mean nothing around
// a JSON value, so a body with another blank character around it is not JSON.
func TestOnlyJSONBlanksAreCut(t *testing.T) {
	want := map[string]any{"a": "1"}
	for _, blank := range []string{"", " ", "\t", "\r", "\n", " \t\r\n"} {
		if got, err := ParamsFromJSONStrict([]byte(blank + `{"a":"1"}` + blank)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%q around an object: %v, %v", blank, got, err)
		}
		if got, err := ParamsFromJSONStrict([]byte(blank)); err != nil || len(got) != 0 {
			t.Errorf("%q alone: %v, %v", blank, got, err)
		}
	}
	for _, blank := range []string{"\v", "\v\v", "\f", "\x00", "\u0085", "\u00a0", "\u2028", "\u3000", "\ufeff"} {
		for _, body := range []string{blank + `{"a":1}`, `{"a":1}` + blank, blank, " " + blank + " "} {
			if got, err := ParamsFromJSONStrict([]byte(body)); err == nil || got != nil {
				t.Errorf("%q was read as %v", body, got)
			}
			if got, err := ReadRequest("application/json", "", []byte(body)); err == nil {
				t.Errorf("%q was read as the request %v", body, got.Params)
			}
		}
	}
	// A form has such a character in its value, and the rules see it.
	got, err := ReadRequest(formMediaType, "", []byte("a=1\v"))
	if err != nil || !reflect.DeepEqual(got.Params, map[string]any{"a": "1\v"}) {
		t.Errorf("a form: %v, %v", got.Params, err)
	}
}
