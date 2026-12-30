package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

// captured runs f and returns what it wrote to standard output and to standard
// error.
func captured(t *testing.T, f func() int) (code int, stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	read := func(to **os.File) func() string {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		*to = w
		got := make(chan string)
		go func() { raw, _ := io.ReadAll(r); got <- string(raw) }()
		return func() string { _ = w.Close(); return <-got }
	}
	out, errs := read(&os.Stdout), read(&os.Stderr)
	code = f()
	return code, out(), errs()
}

// v1Commands are the commands of version 1.2. Scripts call them without a
// tier, so none may disappear.
var v1Commands = strings.Fields(`init run status list reconcile proof verify receipt connect mcp proxy wrap watch
	serve tx doctor quarantine approve shadow witness verifier policy evidence codemode inference memory example-target manifest`)

// v1Words are the words that a command could have in front in version 1.4.
var v1Words = func() map[string]string {
	words := map[string]string{}
	for _, name := range strings.Fields("serve init run status list reconcile watch tx quarantine proof witness key anchor probe receipt manifest memory") {
		words[name] = adminWord
	}
	for _, name := range strings.Fields("proxy wrap mcp shadow verifier evidence codemode inference example-target") {
		words[name] = extraWord
	}
	return words
}()

func TestEveryOldCommandStillWorks(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, name := range v1Commands {
		c, ok := findCommand(name)
		if !ok {
			t.Errorf("seigo %s is gone", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			// A flag that no command has: each must get as far as its own parser.
			_, _, plain := captured(t, func() int { return runCLI([]string{name, "--no-such-flag"}) })
			if strings.Contains(plain, "unknown command") {
				t.Fatalf("seigo %s: %s", name, plain)
			}
			words := 0
			for _, word := range []string{adminWord, extraWord} {
				if !c.under(word) {
					continue
				}
				words++
				_, _, tiered := captured(t, func() int { return runCLI([]string{word, name, "--no-such-flag"}) })
				if tiered != plain {
					t.Errorf("seigo %s %s says\n%s\nand seigo %s\n%s", word, name, tiered, name, plain)
				}
			}
			if old := v1Words[name]; old != "" && !c.under(old) || c.tier != core && words == 0 {
				t.Errorf("seigo %s %s is gone", old, name)
			}
		})
	}
}

func TestHelpTiers(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands() {
		if seen[c.name] || c.summary == "" || len(c.usage) == 0 || c.run == nil {
			t.Errorf("%s is listed twice or incomplete", c.name)
		}
		seen[c.name] = true
	}
	help := func(args ...string) string {
		t.Helper()
		code, out, _ := captured(t, func() int { return runCLI(args) })
		if code != 0 {
			t.Errorf("%v: exit %d", args, code)
		}
		return out
	}
	top := help("--help")
	// Six lines, and every command of the first page is on one of them.
	_, lines, _ := strings.Cut(top, "[args...]\n\n")
	lines, _, _ = strings.Cut(lines, "\n\n")
	var verbs []string
	for _, line := range strings.Split(lines, "\n") {
		verbs = append(verbs, strings.Fields(line)[0])
	}
	if got := strings.Join(verbs, " "); got != "init up connect approve verify shadow" {
		t.Errorf("the first help page has the verbs %s", got)
	}
	for _, c := range commands() {
		if named := regexp.MustCompile(`\b` + c.name + `\b`).MatchString(lines); c.tier == core && !named {
			t.Errorf("the first help page does not name %s", c.name)
		}
	}
	if !strings.Contains(lines, startAlias) || strings.Contains(top, "\n  serve ") || strings.Count(top, "\n") > 25 {
		t.Errorf("the first help page is not short:\n%s", top)
	}
	if out := help("help", "admin"); !strings.Contains(out, "\n  serve ") || strings.Contains(out, "\n  shadow ") || out != help("admin", "--help") {
		t.Errorf("admin help:\n%s", out)
	}
	if out := help("help", "x"); out != help("help", "admin") {
		t.Errorf("x help:\n%s", out)
	}
	if _, old, ok := strings.Cut(help("help", "admin"), "older setups"); !ok || !strings.Contains(old, "\n  proxy ") || !strings.Contains(old, "\n  wrap ") {
		t.Errorf("proxy and wrap are not marked as old:\n%s", old)
	}
	if out := help("help", startAlias); out != help("help", "up") {
		t.Errorf("start help:\n%s", out)
	}
	all := help("help", "--all")
	for name := range seen {
		if !strings.Contains(all, "seigo "+name) {
			t.Errorf("help --all does not show %s", name)
		}
	}
	if out := help("help", "serve"); !strings.Contains(out, "seigo admin serve") {
		t.Errorf("%s", out)
	}
	if strings.Contains(all+top, demoAppCommand) {
		t.Error("help shows the demo's inner command")
	}
	for _, args := range [][]string{{}, {"nonsense"}, {"admin"}, {"x"}, {"admin", "shadow"}, {"x", "serve"}, {"admin", "up"}, {"help", "nonsense"}} {
		if code, _, _ := captured(t, func() int { return runCLI(args) }); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if _, _, hint := captured(t, func() int { return runCLI([]string{"admin", "shadow"}) }); !strings.Contains(hint, "it is seigo shadow") {
		t.Errorf("hint: %s", hint)
	}
}

const v2ForCLI = `version: 2
agents:
  coder: { targets: [pay] }
operators:
  ops: {}
targets:
  pay:
    designate: { stripe: { max_amount: 5000, key: "env:CLI_TEST_KEY" } }
`

func TestConfigExplain(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CLI_TEST_KEY", "sk_live_XHUSHX")
	t.Setenv("SEIGO_AGENT_TOKEN_CODER", "agent-token-XHUSHX")
	if err := os.WriteFile("seigo.yaml", []byte(v2ForCLI), 0o600); err != nil {
		t.Fatal(err)
	}
	do := func(want int, args ...string) string {
		t.Helper()
		var out, errs bytes.Buffer
		if code := runConfigCmd(args, &out, &errs); code != want {
			t.Fatalf("%v: exit %d, want %d: %s%s", args, code, want, &out, &errs)
		}
		if s := out.String() + errs.String(); strings.Contains(s, "XHUSHX") {
			t.Errorf("%v prints a secret:\n%s", args, s)
		}
		return out.String()
	}
	text := do(0, "explain")
	for _, want := range []string{"an agent reaches only what is granted", "coder", "-> pay", "env:CLI_TEST_KEY", "set", "env:SEIGO_OPERATOR_TOKEN_OPS", "missing", "POST /v1/refunds", "amount > 5000"} {
		if !strings.Contains(text, want) {
			t.Errorf("explain does not say %q:\n%s", want, text)
		}
	}
	var got struct {
		OK      bool
		Version int
		Default bool `json:"default_deny"`
		Secrets []struct{ Source, Status string }
	}
	if err := json.Unmarshal([]byte(do(0, "explain", "--json")), &got); err != nil || !got.OK || got.Version != 2 || !got.Default || len(got.Secrets) < 3 {
		t.Errorf("%+v %v", got, err)
	}
	if err := os.WriteFile("compiled.yaml", []byte(do(0, "explain", "--yaml")), 0o600); err != nil {
		t.Fatal(err)
	}
	do(0, "check", "compiled.yaml")
	if out := do(0, "check"); !strings.Contains(out, "a write to pay without a key") || !strings.Contains(out, "effect_identity") {
		t.Errorf("check does not say who has to send keys:\n%s", out)
	}
	if !strings.Contains(text, "each write brings a key of its own") {
		t.Errorf("explain does not say how a write names its intent:\n%s", text)
	}
	if err := os.WriteFile("declared.yaml", []byte(v2ForCLI+"    effect_identity: [charge, amount]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := do(0, "check", "declared.yaml"); strings.Contains(out, "note:") {
		t.Errorf("a target with an identity needs no keys:\n%s", out)
	}
	if out := do(0, "explain", "declared.yaml"); !strings.Contains(out, "or else charge, amount") {
		t.Errorf("explain does not name the identity:\n%s", out)
	}
	if err := os.WriteFile("bad.yaml", []byte(strings.Replace(v2ForCLI, "env:CLI_TEST_KEY", "sk_live_XHUSHX", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	do(1, "check", "bad.yaml")
	if out := do(1, "explain", "--json", "bad.yaml"); !strings.Contains(out, `"ok":false`) {
		t.Errorf("%s", out)
	}
	do(1, "check", "nothing.yaml")
	for _, args := range [][]string{{}, {"nonsense"}, {"explain", "a", "b"}, {"explain", "--json", "--yaml"}, {"check", "--json"}} {
		do(2, args...)
	}
}

// No output of explain and check shows what stands in the query of a URL.
func TestConfigExplainHidesURLCredentials(t *testing.T) {
	t.Chdir(t.TempDir())
	write := func(scheme string) {
		t.Helper()
		if err := os.WriteFile("seigo.yaml", []byte("version: 1\ntargets: { aa: { base_url: \""+scheme+"://example.test/?code=FAKE_REVIEW_SECRET\" } }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for scheme, want := range map[string]int{"https": 0, "ftp": 1} {
		write(scheme)
		for _, args := range [][]string{{"explain"}, {"explain", "--json"}, {"explain", "--yaml"}, {"check"}} {
			var out, errs bytes.Buffer
			if code := runConfigCmd(args, &out, &errs); code != want {
				t.Errorf("%s %v: exit %d, want %d: %s", scheme, args, code, want, &errs)
			}
			if s := out.String() + errs.String(); strings.Contains(s, "FAKE_REVIEW_SECRET") || args[0] == "explain" && !strings.Contains(s, "example.test/?code=[redacted]") {
				t.Errorf("%s %v:\n%s", scheme, args, s)
			}
		}
	}
}
