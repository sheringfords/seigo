package shadow

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestPlaceholdersNeverReachAnAPI(t *testing.T) {
	const id = "shadow_0123456789abcdef_1"
	api := []config.ShadowAPI{{SimulateBody: `{"id":"re_simulated","ok":true}`}, {SimulateBody: `{"id":"x1"}`}, {SimulateBody: "not JSON"}}
	for name, in := range map[string]Intent{
		"path":                {Path: "/v1/refunds/" + id + "/cancel"},
		"path, escaped":       {Path: "/v1/refunds/%73hadow_0123456789abcdef_1"},
		"path, twice":         {Path: "/v1/refunds/%2573hadow_0123456789abcdef_1"},
		"query":               {Path: "/v1/refunds", Query: "refund=" + id},
		"query, escaped":      {Path: "/v1/refunds", Query: "refund=shadow%5F0123456789abcdef%5F1"},
		"body":                {Body: `{"refund":"` + id + `"}`},
		"body, inside a text": {Body: `{"note":"see ` + id + `."}`},
		"body, nested":        {Body: `{"a":[{"b":"` + id + `"}]}`},
		"body, a key":         {Body: `{"` + id + `":1}`},
		"body, JSON escape":   {Body: `{"refund":"shadow_0123456789abcdef_1"}`},
		"body, second value":  {Body: `{"a":1} {"refund":"shadow_0123456789abcdef_1"}`},
		"body, form":          {Body: "amount=1&refund=shadow%5F0123456789abcdef_1"},
		"capitals":            {Body: `{"refund":"SHADOW_0123456789ABCDEF_1"}`},
		"configured, path":    {Path: "/v1/refunds/re_simulated"},
		"configured, body":    {Body: `{"refund":"re_simulated"}`},
		"configured, form":    {Body: "refund=re_simulated&amount=1"},
	} {
		if err := checkPlaceholders(api, in); !errors.Is(err, errPlaceholder) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, in := range map[string]Intent{
		"plain":           {Path: "/v1/refunds/re_1", Query: "expand=charge", Body: `{"amount":1,"note":"100% + 5","id":"x1"}`},
		"a shadow table":  {Path: "/v1/shadow_prices/7", Body: `{"shadow":true,"name":"shadow_1"}`},
		"an escaped sign": {Query: "q=100%25", Body: "note=a%2Bb"},
		"longer value":    {Body: `{"refund":"re_simulated_2"}`},
		"no body":         {},
	} {
		if err := checkPlaceholders(api, in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, dialect := range []string{"sqlite", "postgres"} {
		if _, err := splitSQL(dialect, "UPDATE t SET refund = '"+id+"'"); !errors.Is(err, ErrForbiddenSQL) {
			t.Errorf("%s: %v", dialect, err)
		}
	}
	// The simulated answer carries an ID that the check knows.
	for _, body := range []string{"", `{"refund":{"id":"{{shadow_id}}"}}`} {
		r := simulate(config.ShadowAPI{SimulateBody: body}, "0123456789abcdef", Intent{Seq: 1})
		if err := checkPlaceholders(nil, Intent{Body: r.Body}); !errors.Is(err, errPlaceholder) {
			t.Errorf("%q: %v", r.Body, err)
		}
	}
	if id, err := randomHex(8); err != nil || len(id) != 16 {
		t.Error("the pattern expects 16 hexadecimal digits in a session ID")
	}
}
