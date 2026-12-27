package shadow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/rules"
)

func TestSQLRuleMatch(t *testing.T) {
	del := SQLRule{Table: "invoices", Operations: []string{"DELETE"}}
	for _, c := range []struct {
		name, dialect string
		rule          SQLRule
		sql           string
		hit           bool
	}{
		{"plain", "sqlite", del, "DELETE FROM invoices", true},
		{"case, comment and quotes", "sqlite", del, "delete /* x */ from `INVOICES`", true},
		{"schema", "sqlite", del, `DELETE FROM main."invoices"`, true},
		{"string as a name", "sqlite", del, "DELETE FROM 'invoices'", true},
		{"string as a value", "sqlite", del, "DELETE FROM logs WHERE kind = 'invoices'", false},
		{"string in PostgreSQL", "postgres", del, "DELETE FROM logs WHERE x IN ('invoices')", false},
		{"other table", "sqlite", del, "DELETE FROM invoice_lines", false},
		{"other operation", "sqlite", del, "UPDATE invoices SET a = 1", false},
		{"foreign key clause", "sqlite", del, "CREATE TABLE x (i INT REFERENCES invoices(id) ON DELETE CASCADE)", false},
		{"commented out", "sqlite", del, "UPDATE t SET a = 1 -- DELETE FROM invoices", false},
		{"renamed first", "sqlite", del, "ALTER TABLE invoices RENAME TO a; ALTER TABLE a RENAME TO b; DELETE FROM b", true},
		{"through a view", "postgres", del, "CREATE VIEW v AS SELECT * FROM invoices; DELETE FROM v", true},
		{"renamed column", "sqlite", del, "ALTER TABLE invoices RENAME COLUMN a TO logs; DELETE FROM logs", false},
		{"upsert", "sqlite", SQLRule{Table: "invoices", Operations: []string{"UPDATE"}}, "INSERT INTO invoices VALUES (1) ON CONFLICT DO UPDATE SET a = 1", true},
		{"other schema", "postgres", SQLRule{Table: "public.invoices", Operations: []string{"DELETE"}}, "DELETE FROM archive.invoices", false},
		{"schema left out", "postgres", SQLRule{Table: "public.invoices", Operations: []string{"DELETE"}}, "DELETE FROM invoices", true},
		{"any operation", "sqlite", SQLRule{Table: "invoices"}, "DROP TABLE invoices", true},
		{"pattern", "sqlite", SQLRule{Pattern: "set amount = ?"}, "UPDATE t SET Amount=7 WHERE id = 1", true},
		{"pattern, other column", "sqlite", SQLRule{Pattern: "set amount = ?"}, "UPDATE t SET amounts = 7", false},
		{"pattern keeps strings exact", "sqlite", SQLRule{Pattern: "status = 'VOID'"}, "UPDATE t SET status = 'void'", false},
		{"table and pattern in different statements", "sqlite", SQLRule{Table: "a", Pattern: "x = 1"}, "UPDATE a SET y = 1; UPDATE b SET x = 1", false},
	} {
		hits, err := c.rule.match(c.dialect, []Change{{Name: "x.sql", SQL: c.sql}}, nil)
		if err != nil || (len(hits) > 0) != c.hit {
			t.Errorf("%s: %q, %v; want hit %v", c.name, hits, err, c.hit)
		}
	}
	// Rows can vanish without a DELETE that names the table.
	diff := &DatabaseDiff{Tables: map[string]TableDiff{"public.invoices": {RowsBefore: 3, RowsAfter: 1}}}
	if hits, _ := del.match("postgres", []Change{{SQL: "DELETE FROM customers"}}, diff); len(hits) != 1 {
		t.Errorf("cascade: %q", hits)
	}
}

func TestAPIRuleMatch(t *testing.T) {
	r := APIRule{Target: "pay", Method: "POST", Path: "/v1/refunds", Where: []string{"amount > 100", "currency == EUR"}}
	for body, hit := range map[string]bool{
		`{"amount":200,"currency":"EUR"}`: true, `{"amount":50,"currency":"EUR"}`: false, `{"amount":200,"currency":"USD"}`: false,
		`{"currency":"EUR"}`: true, `{"amount":"many","currency":"EUR"}`: true, `not json`: true, // undecidable: forbidden
	} {
		if got := r.Match(rules.Call{Target: "pay", Method: "POST", Path: "/v1/refunds", Body: body}); got != hit {
			t.Errorf("%s: %v", body, got)
		}
	}
	for path, hit := range map[string]bool{"/v1/refunds/": true, "/v1/%72efunds": true, "/v1/refunds/7": false, "/v1": false} {
		r := APIRule{Target: "pay", Method: "POST", Path: "/v1/refunds"}
		if got := r.Match(rules.Call{Target: "pay", Method: "POST", Path: path}); got != hit {
			t.Errorf("%s: %v", path, got)
		}
	}
	below := APIRule{Target: "pay", Method: "POST", Path: "/v1/*"}
	if !below.Match(rules.Call{Target: "pay", Method: "POST", Path: "/v1/x/y"}) || below.Match(rules.Call{Target: "pay", Method: "POST", Path: "/v10"}) ||
		below.Match(rules.Call{Target: "mail", Method: "POST", Path: "/v1/x"}) || below.Match(rules.Call{Target: "pay", Method: "PUT", Path: "/v1/x"}) {
		t.Error("wildcard rule")
	}
	// Spellings that servers treat alike.
	for path, hit := range map[string]bool{"/V1/Refunds": true, "/v1;a=b/refunds;v=1": true, "/v1/refunds%3bx": true, "/v1/%52EFUNDS/": true, "/v1/refundsx": false, "/v1;/refunds/7": false} {
		r := APIRule{Target: "pay", Method: "POST", Path: "/v1/refunds"}
		if got := r.Match(rules.Call{Target: "pay", Method: "POST", Path: path}); got != hit {
			t.Errorf("%s: %v", path, got)
		}
	}
	// The query counts like the body, and neither can hide the other.
	where := APIRule{Target: "pay", Method: "POST", Path: "/v1/refunds", Where: []string{"amount > 100", "card.type == gift"}}
	for _, c := range []struct {
		query, body string
		hit         bool
	}{
		{"amount=200&card.type=gift", "", true},
		{"amount=200&card[type]=gift", "", true},
		{"Amount=200", `{"card":{"type":"gift"}}`, true},
		{"amount=50&card.type=gift", "", false},
		{"amount=50&amount=200&card.type=gift", "", true},
		{"amount=50&amount[]=200&card.type=gift", "", true},
		{"amount=50", `{"amount":200,"card":{"type":"gift"}}`, true},
		{"amount=200", `{"amount":50,"card":{"type":"gift"}}`, true},
		{"amount=50", `{"amount":"many","card":{"type":"gift"}}`, true}, // undecidable in the body
		{"amount=50", `{"Amount":200,"card":{"type":"gift"}}`, true},    // some servers read this one
		{"amount=50", `{"amount":60,"card":{"type":"gift"}}`, false},
		{"amount=200&card.type=debit", "", false},
		{"amount=%zz", "", true},
		{"", "", true}, // nothing is known
	} {
		if got := where.Match(rules.Call{Target: "pay", Method: "POST", Path: "/v1/refunds", Query: c.query, Body: c.body}); got != c.hit {
			t.Errorf("?%s %s: %v", c.query, c.body, got)
		}
	}
}

func TestReportedAddr(t *testing.T) {
	file := filepath.Join(t.TempDir(), "addr")
	for text, want := range map[string]string{"127.0.0.1:4000\n": "127.0.0.1:4000", "[::1]:4000\nx": "[::1]:4000", "127.0.0.1:4000": "", // not finished
		"192.0.2.1:80\n": "", "127.0.0.1:0\n": "", "example.com:80\n": "", "\n": ""} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := reportedAddr(file); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
	for out, want := range map[string]string{"p1\nf3\nn127.0.0.1:4000\n": "127.0.0.1:4000", "p1\nn*:4000\np2\nn*:4000\n": "127.0.0.1:4000",
		"n127.0.0.1:4000\nn127.0.0.1:4001\n": "", "n192.0.2.1:80\n": "", "": ""} {
		if got := lsofPort(out); got != want {
			t.Errorf("%q: %q", out, got)
		}
	}
}

func TestReplayDifferences(t *testing.T) {
	cfg := &config.ShadowReplay{IgnoreJSONPaths: []string{"$.at", "$.items[*].etag", "$..trace"}, SensitiveFields: []string{"Email"}}
	const base = `{"at":1,"total":10,"big":12345678901234567890,"items":[{"id":1,"etag":"a"}],"email":"[REDACTED]","deep":{"trace":"x"}}`
	want := Exchange{Kind: kindHTTP, Expect: Expect{Status: 200, ContentType: mediaJSON, Body: json.RawMessage(base), Required: []string{"$.items[*].id"}}}
	good := strings.NewReplacer(`"at":1`, `"at":"later"`, `"a"}`, `"b"}`, `[REDACTED]`, `other@example.invalid`, `"x"`, `[1]`, `"total":10`, `"total":10.0`)
	for name, c := range map[string]struct {
		status  int
		ct, raw string
		diff    string // "" means no difference
	}{
		"same":            {200, "application/json; charset=utf-8", good.Replace(base), ""},
		"status":          {500, mediaJSON, base, "status 500 instead of 200"},
		"content type":    {200, "text/html", base, "another content type"},
		"not JSON":        {200, mediaJSON, "<html>", "not valid JSON"},
		"empty":           {200, mediaJSON, "", "no JSON body"},
		"value":           {200, mediaJSON, strings.Replace(base, "10,", "11,", 1), "$.total differs"},
		"large integer":   {200, mediaJSON, strings.Replace(base, "567890", "567891", 1), "$.big differs"},
		"type":            {200, mediaJSON, strings.Replace(base, "10,", `"10",`, 1), "$.total differs"},
		"null":            {200, mediaJSON, strings.Replace(base, "10,", `null,`, 1), "$.total differs"},
		"object":          {200, mediaJSON, strings.Replace(base, "10,", `{},`, 1), "$.total differs"},
		"missing":         {200, mediaJSON, strings.Replace(base, `"total":10,`, "", 1), "missing field $.total"},
		"ignored missing": {200, mediaJSON, strings.Replace(base, `"at":1,`, "", 1), "missing field $.at"},
		"secret missing":  {200, mediaJSON, strings.Replace(base, `"email":"[REDACTED]",`, "", 1), "missing field $.email"},
		"new":             {200, mediaJSON, strings.Replace(base, `"at"`, `"new":1,"at"`, 1), "new field $.new"},
		"fewer items":     {200, mediaJSON, strings.Replace(base, `{"id":1,"etag":"a"}`, "", 1), "0 items instead of 1"},
		"required":        {200, mediaJSON, strings.Replace(base, `"id":1,`, "", 1), "missing required field $.items[*].id"},
	} {
		got := differences(want, c.status, c.ct, []byte(c.raw), cfg)
		if c.diff == "" && len(got) != 0 || c.diff != "" && !strings.Contains(strings.Join(got, "\n"), c.diff) {
			t.Errorf("%s: %q, want %q", name, got, c.diff)
		}
	}
	cfg.AllowNewFields = true
	if got := differences(want, 200, mediaJSON, []byte(strings.Replace(base, `"at"`, `"new":1,"at"`, 1)), cfg); len(got) != 0 {
		t.Errorf("allowed new field: %q", got)
	}
}

func TestReplayMCPAnswers(t *testing.T) {
	secret := sensitive(&config.ShadowReplay{SensitiveFields: []string{"email"}})
	plain := `{"jsonrpc":"2.0","id":9,"result":{"content":[{"type":"text","text":"{\"email\":\"a@example.invalid\",\"n\":1}"}]}}`
	a, err := describe(kindMCP, 200, mediaJSON, []byte(plain), secret)
	if err != nil {
		t.Fatal(err)
	}
	b, err := describe(kindMCP, 200, "text/event-stream", []byte("event: message\ndata: "+strings.Replace(plain, `"id":9`, `"id":"z"`, 1)+"\n\n"), secret)
	if err != nil {
		t.Fatal(err)
	}
	if string(a.Body) != string(b.Body) || a.ContentType != b.ContentType || strings.Contains(string(a.Body), "@") || !strings.Contains(string(a.Body), `"n":1`) {
		t.Errorf("%s\n%s", a.Body, b.Body)
	}
	for body, failed := range map[string]bool{plain: false, `{"id":1,"error":{"code":-1}}`: true, `{"id":1,"result":{"isError":true}}`: true} {
		if rpcFailed(json.RawMessage(body)) != failed {
			t.Errorf("%s: want %v", body, failed)
		}
	}
}

// What production answered does not outrank what a steward says is right.
func TestCorpusPrefersRules(t *testing.T) {
	x := Exchange{Kind: kindHTTP, Method: "GET", Path: "/a", Expect: Expect{Status: 200}}
	other := x
	other.Path = "/b"
	items := []TrafficItem{{ID: must(x.requestID()), Exchange: x}, {ID: must(other.requestID()), Exchange: other}}
	for _, c := range []struct {
		expect Expect
		total  int
	}{{Expect{Status: 404}, 2}, {Expect{Status: 200, Body: json.RawMessage(`{}`)}, 2}, {Expect{Status: 200, Required: []string{"$.a"}}, 3}} {
		f := x
		f.Expect = c.expect
		if got, err := corpus(items, []Rule{{Rule: rules.Rule{ID: "r"}, Fixture: &f}}); err != nil || len(got) != c.total || got[0].RuleID != "r" {
			t.Errorf("%+v: %+v", c.expect, got)
		}
	}
}

func TestParseJSONPath(t *testing.T) {
	for p, want := range map[string][]string{"$.a.b": {"a", "b"}, "$.a[*].b[0]": {"a", "*", "b", "0"}, "$..id": {"..", "id"}, "$.*": {"*"}} {
		if got, err := config.ParseJSONPath(p); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %q %v", p, got, err)
		}
	}
	for _, p := range []string{"", "$", "a", "$.", "$a", "$.a[", "$.a[-1]", "$...a", "$.a b"} {
		if got, err := config.ParseJSONPath(p); err == nil {
			t.Errorf("%q: %q", p, got)
		}
	}
}
