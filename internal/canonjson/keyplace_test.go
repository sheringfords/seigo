package canonjson_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/canonjson"
)

func TestCallKeys(t *testing.T) {
	argument := &canonjson.KeyPlace{Member: "arguments", Name: "request_id"}
	for name, c := range map[string]struct {
		params string
		place  *canonjson.KeyPlace
		want   []string
		bad    bool
	}{
		"none":                       {params: `{"name":"pay","arguments":{"request_id":"r1"}}`},
		"no params":                  {},
		"in _meta":                   {params: `{"_meta":{"io.seigo/intent-key":"k1"}}`, want: []string{"k1"}},
		"where the server has it":    {params: `{"arguments":{"request_id":"r1"}}`, place: argument, want: []string{"r1"}},
		"both":                       {params: `{"_meta":{"io.seigo/intent-key":"k1"},"arguments":{"request_id":"r1"}}`, place: argument, want: []string{"k1", "r1"}},
		"null objects":               {params: `{"_meta":null,"arguments":null}`, place: argument},
		"a number":                   {params: `{"_meta":{"io.seigo/intent-key":7}}`, bad: true},
		"null":                       {params: `{"_meta":{"io.seigo/intent-key":null}}`, bad: true},
		"blank":                      {params: `{"_meta":{"io.seigo/intent-key":" "}}`, bad: true},
		"too long":                   {params: `{"_meta":{"io.seigo/intent-key":"` + strings.Repeat("k", 1025) + `"}}`, bad: true},
		"a declared one is a number": {params: `{"arguments":{"request_id":7}}`, place: argument, bad: true},
		"_meta is a list":            {params: `{"_meta":[]}`, bad: true},
		"params are a list":          {params: `[1]`, bad: true},
	} {
		got, err := canonjson.CallKeys(json.RawMessage(c.params), c.place)
		if !slices.Equal(got, c.want) || errors.Is(err, canonjson.ErrIntentKey) != c.bad || err != nil && !c.bad {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestCarryKey(t *testing.T) {
	argument, meta := &canonjson.KeyPlace{Member: "arguments", Name: "request_id"}, &canonjson.KeyPlace{Member: "_meta", Name: "vendor/key"}
	for name, c := range map[string]struct {
		body  string
		place *canonjson.KeyPlace
		want  string // "" if it is refused
	}{
		"nothing to do":            {`{"params": {"name":"pay"} ,"id":1}`, nil, `{"params": {"name":"pay"} ,"id":1}`},
		"as an argument":           {`{"id":1,"params":{"name":"pay","arguments":{"n":12345678901234567890}}}`, argument, `{"id":1,"params":{"arguments":{"n":12345678901234567890,"request_id":"K"},"name":"pay"}}`},
		"no arguments yet":         {`{"params":{"name":"pay"}}`, argument, `{"params":{"arguments":{"request_id":"K"},"name":"pay"}}`},
		"instead of the caller's":  {`{"params":{"arguments":{"request_id":"mine"}}}`, argument, `{"params":{"arguments":{"request_id":"K"}}}`},
		"in _meta":                 {`{"params":{"_meta":{"progressToken":7,"io.seigo/intent-key":"mine"}}}`, meta, `{"params":{"_meta":{"progressToken":7,"vendor/key":"K"}}}`},
		"Seigo's own is taken out": {`{"params":{"name":"pay","_meta":{"io.seigo/intent-key":"mine"}}}`, nil, `{"params":{"name":"pay"}}`},
		"the rest of _meta stays":  {`{"params":{"_meta":{"a":1,"io.seigo/intent-key":"mine"}}}`, nil, `{"params":{"_meta":{"a":1}}}`},
		"arguments are a list":     {`{"params":{"arguments":[]}}`, argument, ""},
		"not an object":            {`[]`, argument, ""},
	} {
		got, err := canonjson.CarryKey([]byte(c.body), c.place, "K")
		if c.want == "" {
			if err == nil {
				t.Errorf("%s: %s", name, got)
			}
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %v\n got %s\nwant %s", name, err, got, c.want)
		}
	}
}
