package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestShadowRuleCommands(t *testing.T) {
	var got string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.RequestURI() + " " + string(body)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer s.Close()
	t.Setenv("SEIGO_SERVER", s.URL)
	spec := filepath.Join(t.TempDir(), "rule.json")
	if err := os.WriteFile(spec, []byte(`{"tool":"pay"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const rules = "/v1/shadow/rules/"
	for _, c := range []struct {
		want string
		args []string
	}{
		{`POST /v1/shadow/disengagements/d1/rule {"kind":"mcp_tool","mcp_tool":{"tool":"pay"},"mode":"observe"}`, []string{"rule", "--kind", "mcp_tool", "--mode", "observe", "--spec", spec, "d1"}},
		{`POST /v1/shadow/disengagements/d1/rule {"kind":"api"}`, []string{"rule", "--kind", "api", "d1"}},
		{"POST " + rules + `r1/mode {"mode":"enforce"}`, []string{"rule-mode", "--mode", "enforce", "r1"}},
		{"GET " + rules + "r1/catches ", []string{"catches", "r1"}},
		{"POST " + rules + `r1/false-rejects {"catch_id":"run_1"}`, []string{"false-reject", "--catch", "run_1", "r1"}},
		{"GET " + rules + "summary?app=a+b ", []string{"rule-summary", "--app", "a b"}},
	} {
		var out, errs bytes.Buffer
		if code := runShadowCmd(c.args, &out, &errs); code != 0 || got != c.want {
			t.Errorf("%q: exit %d, sent %q, want %q; %s", c.args, code, got, c.want, errs.String())
		}
	}
	got = ""
	for _, args := range [][]string{{"rule-mode", "r1"}, {"rule-mode", "--mode", "observe"}, {"false-reject", "r1"}, {"catches"}, {"rule-summary"}} {
		if code := runShadowCmd(args, io.Discard, io.Discard); code != 2 || got != "" {
			t.Errorf("%q: exit %d, sent %q", args, code, got)
		}
	}
}
