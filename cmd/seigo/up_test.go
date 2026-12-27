package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
)

// The demo starts its billing app as a program of its own, which here is the
// test binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == demoAppCommand {
		os.Exit(cmdDemoApp(nil))
	}
	os.Exit(m.Run())
}

func demoDirs(t *testing.T) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(os.TempDir(), "seigo-demo-*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestDemo(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	start := time.Now()
	if code := runDemo(t.Context(), &out, exe, false, 0, nil); code != 0 {
		t.Fatalf("exit %d\n%s", code, &out)
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("it took %s", took)
	}
	for _, want := range []string{"denied by policy", "An operator approved it: sent once", "destructive database change", "$.owes_cents differs", "steward's promotion ran the change on production, once",
		"Execution Witness v1", "A copy with one value changed is refused", "level L0", "All steps passed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the demo does not say %q", want)
		}
	}
	if left := demoDirs(t); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if os.Getenv(demoKeyEnv) != "" {
		t.Error("the payment key is still in the environment")
	}
	if t.Failed() {
		t.Log(out.String())
	}
}

// With --keep two changes wait, and Studio decides about them.
func TestDemoKeep(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var link string
	code := runDemo(ctx, io.Discard, exe, true, 0, func(d *demo, url, access string) {
		link = url
		ask := func(method, path, session, body string) (int, string) {
			req, _ := http.NewRequest(method, url+path, strings.NewReader(body))
			req.Header.Set("Origin", url)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Seigo-Studio-Session", session)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return 0, ""
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(raw)
		}
		status, raw := ask("POST", "/api/login", "", `{"code":"`+access+`"}`)
		_, rest, _ := strings.Cut(raw, `"session":"`)
		session, _, _ := strings.Cut(rest, `"`)
		if status != 200 || session == "" {
			t.Errorf("login: %d %s", status, raw)
		}
		var l change.List
		err := askAs(d.tokens["release-manager"], d.base, "/v1/changes", readTimeout, http.MethodGet, nil, &l)
		if err != nil || l.Waiting != 2 {
			t.Errorf("%+v %v", l, err)
		}
		for _, c := range l.Changes[:l.Waiting] {
			action, body := "approve", "{}"
			if c.Kind == "session" {
				_, raw := ask("GET", "/api/changes/"+c.ID, session, "")
				i := strings.LastIndex(raw[:strings.Index(raw, `"cleaned_up"`)], `"signature":"`)
				seen, _, _ := strings.Cut(raw[i+len(`"signature":"`):], `"`)
				action, body = "promote", `{"seen":"`+seen+`"}`
			}
			if status, raw := ask("POST", "/api/changes/"+c.ID+"/"+action, session, body); status != 200 {
				t.Errorf("%s: %d %s", action, status, raw)
			}
		}
		if err := d.sent(3); err != nil {
			t.Error(err)
		}
		if n := 0; d.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('invoices') WHERE name = 'note'`).Scan(&n) != nil || n != 1 {
			t.Error("the promotion did not reach production")
		}
		stop()
	})
	if code != 0 {
		t.Errorf("exit %d", code)
	}
	if left := demoDirs(t); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if _, err := http.Get(link); err == nil {
		t.Error("Studio still listens")
	}
}

// Ctrl-C in the middle leaves nothing either.
func TestDemoInterrupted(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if code := runDemo(ctx, io.Discard, "/nonexistent", false, 0, nil); code != 130 {
		t.Errorf("exit %d", code)
	}
	if left := demoDirs(t); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestUpFlags(t *testing.T) {
	path, tokens, rest, err := upFlags([]string{"--listen", "127.0.0.1:1", "--env-file=x", "--init-tokens", "--state", "s"})
	if err != nil || path != "x" || !tokens || !slices.Equal(rest, []string{"--listen", "127.0.0.1:1", "--state", "s"}) {
		t.Fatal(path, tokens, rest, err)
	}
	for _, args := range [][]string{{"--env-file"}, {"--env-file="}, {"--init-tokens=no"}, {"--keep"}, {"--port", "1"}, {"-h"}} {
		if _, _, _, err := upFlags(args); err == nil {
			t.Errorf("%v is accepted", args)
		}
	}
	for _, args := range [][]string{{"--demo", "--port", "70000"}, {"--demo", "x"}, {"--demo", "--listen", "x"}} {
		if code, _, _ := captured(t, func() int { return cmdUp(args) }); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// seigo up starts nothing without a valid file and every token, and never
// prints one.
func TestUpNeedsTokens(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Chdir(t.TempDir())
	for _, name := range []string{"SEIGO_AGENT_TOKEN_CODER", "SEIGO_OPERATOR_TOKEN_OPS", "CLI_TEST_KEY"} {
		t.Setenv(name, "")
	}
	if code, _, msg := captured(t, func() int { return cmdUp(nil) }); code != 1 || !strings.Contains(msg, "--demo") {
		t.Errorf("without a file: %d %s", code, msg)
	}
	if err := os.WriteFile("seigo.yaml", []byte(v2ForCLI), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, msg := captured(t, func() int { return cmdUp(nil) })
	if code != 1 || !strings.Contains(msg, "SEIGO_AGENT_TOKEN_CODER") || !strings.Contains(msg, "SEIGO_OPERATOR_TOKEN_OPS") || !strings.Contains(msg, "--init-tokens") {
		t.Errorf("without tokens: %d %s", code, msg)
	}
	if code, _, _ = captured(t, func() int { return cmdUp([]string{"--init-tokens", "--listen", "x"}) }); code != 2 {
		t.Errorf("--init-tokens with a serve flag: %d", code)
	}
	code, _, msg = captured(t, func() int { return cmdUp([]string{"--init-tokens"}) })
	raw, err := os.ReadFile(filepath.Join(home, ".config", "seigo", "env"))
	if code != 0 || err != nil || strings.Count(string(raw), "=") != 2 {
		t.Fatalf("%d %s %v", code, msg, err)
	}
	code, _, missing := captured(t, func() int { return cmdUp(nil) })
	if msg += missing; code != 1 || !strings.Contains(missing, "CLI_TEST_KEY (target pay") || strings.Contains(missing, "SEIGO_AGENT_TOKEN_CODER") {
		t.Errorf("without a credential: %d %s", code, missing)
	}
	// With everything set it gets as far as an invalid serve flag.
	t.Setenv("CLI_TEST_KEY", "sk_live_XHUSHX")
	code, _, rest := captured(t, func() int { return cmdUp([]string{"--tls-key", "x"}) })
	if msg += rest; code != 2 || !strings.Contains(rest, "is valid") || !strings.Contains(rest, "--tls-cert") || strings.Contains(rest, "XHUSHX") {
		t.Errorf("complete: %d %s", code, rest)
	}
	for _, name := range []string{"SEIGO_AGENT_TOKEN_CODER", "SEIGO_OPERATOR_TOKEN_OPS"} {
		if tok := os.Getenv(name); len(tok) != 48 || strings.Contains(msg, tok) {
			t.Errorf("%s: %q in\n%s", name, tok, msg)
		}
		if !config.DeniedChildEnv(name) {
			t.Errorf("child processes get %s", name)
		}
	}
}

// The server knows the principals of a version 2 file by their variables.
func TestServeTokens(t *testing.T) {
	cfg := &config.Config{Version: 1, AgentTokenEnv: map[string]string{"coder": "T_CODER"}, OperatorTokenEnv: map[string]string{"ops": "T_OPS"}, AgentTargets: config.Grants{"coder": {}}}
	t.Setenv("T_CODER", "tok-c")
	t.Setenv("T_OPS", "")
	t.Setenv("SEIGO_AGENT_TOKEN", "")
	t.Setenv("SEIGO_OPERATOR_TOKEN", "")
	if _, err := serveTokens(cfg, "", "", "", ""); err == nil || !strings.Contains(err.Error(), "T_OPS") {
		t.Errorf("a missing token: %v", err)
	}
	t.Setenv("T_OPS", "tok-o")
	auth, err := serveTokens(cfg, "tok-flag", "extra:tok-x", "", "")
	if err != nil || auth.AgentTokens["tok-c"] != "coder" || auth.OperatorTokens["tok-o"] != "ops" || auth.AgentTokens["tok-flag"] != "agent" || auth.AgentTokens["tok-x"] != "extra" {
		t.Errorf("%+v %v", auth, err)
	}
	if _, err = serveTokens(cfg, "tok-c", "", "", ""); err == nil {
		t.Error("one token has two names")
	}
	old := &config.Config{Version: 1, AgentTokens: map[string]string{"alice": "tok"}}
	if _, err = serveTokens(old, "tok", "", "", ""); err == nil || !strings.Contains(err.Error(), "agent alice and agent agent have the same token") {
		t.Errorf("one token has two names in version 1: %v", err)
	}
	// The file says whose token SEIGO_AGENT_TOKEN is.
	t.Setenv("SEIGO_AGENT_TOKEN", "tok-s")
	named := &config.Config{Version: 1, AgentTokenEnv: map[string]string{"coder": "SEIGO_AGENT_TOKEN"}}
	if auth, err = serveTokens(named, "", "", "", ""); err != nil || len(auth.AgentTokens) != 1 || auth.AgentTokens["tok-s"] != "coder" {
		t.Errorf("%+v %v", auth, err)
	}
}
