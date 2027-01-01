package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
)

const skillFile = "../../SKILL.md"

// autoExits has the exit code of seigo reconcile --auto for each code, and for no code.
// TestPrimaryCommandsSpeakJSON gets each of them from the real program.
var autoExits = map[string]int{"": 0, codeTooEarly: 1, codeNotUncertain: 1, codeNoProbe: 1, codeInconclusive: 3}

var skillBlock = regexp.MustCompile("(?s)```(yaml|bash)\n(.*?)```")

func skillText(t *testing.T) (text string, yaml, bash []string) {
	t.Helper()
	raw, err := os.ReadFile(skillFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range skillBlock.FindAllStringSubmatch(string(raw), -1) {
		if m[1] == "yaml" {
			yaml = append(yaml, m[2])
		} else {
			bash = append(bash, m[2])
		}
	}
	return string(raw), yaml, bash
}

// Every command, flag, code and directive that SKILL.md names is one of the real program.
func TestSkillNamesWhatExists(t *testing.T) {
	text, _, bash := skillText(t)
	bin := buildSeigo(t)
	flagsOf := map[string]string{}
	help := func(words []string) string {
		path := strings.Join(words, " ")
		if _, ok := flagsOf[path]; !ok {
			cmd := exec.Command(bin, append(slices.Clone(words), "--help")...)
			cmd.Dir, cmd.Env = t.TempDir(), cleanEnv("HOME="+t.TempDir())
			out, _ := cmd.CombinedOutput()
			flagsOf[path] = string(out)
		}
		return flagsOf[path]
	}
	var named []string
	for _, block := range bash {
		for _, line := range strings.Split(block, "\n") {
			for _, part := range regexp.MustCompile(` (\|\||&&|\|) `).Split(line, -1) {
				if strings.HasPrefix(part, "seigo ") {
					named = append(named, part)
				}
			}
		}
	}
	prose := skillBlock.ReplaceAllString(text, "")
	var loose []string
	for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(prose, -1) {
		switch {
		case strings.HasPrefix(m[1], "seigo "):
			named = append(named, m[1])
		case strings.HasPrefix(m[1], "--"):
			loose = append(loose, m[1])
		}
	}
	for _, command := range named {
		words := strings.Fields(command)[1:]
		c, ok := findCommand(words[0])
		if !ok {
			t.Errorf("there is no command %q", command)
			continue
		}
		path := words[:1]
		// A second word is a part of the command if its usage has it there.
		if len(words) > 1 && regexp.MustCompile(`seigo `+words[0]+` (<[a-z|]*)?\b`+regexp.QuoteMeta(words[1])+`\b`).MatchString(strings.Join(c.usage, "\n")) {
			path = words[:2]
		}
		for _, word := range words {
			name, isFlag := strings.CutPrefix(word, "--")
			name, _, _ = strings.Cut(name, "=")
			if isFlag && !regexp.MustCompile(`(?m)(^  |--|\[-)-?`+regexp.QuoteMeta(name)+`\b`).MatchString(help(path)) {
				t.Errorf("%q: seigo %s has no flag --%s", command, strings.Join(path, " "), name)
			}
		}
	}
	for _, flag := range loose {
		known := false
		for _, out := range flagsOf {
			known = known || regexp.MustCompile(`(?m)^  -`+strings.TrimPrefix(flag, "--")+`\b`).MatchString(out)
		}
		if !known {
			t.Errorf("no command on the page has the flag %s", flag)
		}
	}
	if len(named) < 12 || len(loose) < 2 {
		t.Errorf("found only %d commands and %d flags", len(named), len(loose))
	}

	directives := 0
	for _, row := range regexp.MustCompile("(?m)^\\| (`[a-z_`, ]+`) \\| ").FindAllStringSubmatch(text, -1) {
		for _, name := range regexp.MustCompile(`[a-z_]+`).FindAllString(row[1], -1) {
			if name == "directive" {
				continue
			}
			directives++
			if !slices.Contains([]feedback.Directive{feedback.UseResult, feedback.WaitForHuman, feedback.RetrySame, feedback.OutcomeUnknown, feedback.FixCall,
				feedback.ChooseOtherApproach, feedback.StopSession, feedback.TargetFailed}, feedback.Directive(name)) {
				t.Errorf("there is no directive %s", name)
			}
		}
	}
	if directives != 8 {
		t.Errorf("found %d directives", directives)
	}
	_, table, _ := strings.Cut(text, "\n| Exit code | `code` | Do this |\n| :--- | :--- | :--- |\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var exits, want []string
	for _, row := range strings.Split(table, "\n") {
		if cells := strings.Split(row, "|"); len(cells) == 5 {
			exits = append(exits, strings.TrimSpace(cells[1])+" "+strings.Trim(cells[2], " `"))
		} else {
			t.Errorf("no row of the table of exit codes: %q", row)
		}
	}
	for code, exit := range autoExits {
		want = append(want, fmt.Sprintf("%d %s", exit, code))
	}
	slices.Sort(exits)
	slices.Sort(want)
	if !slices.Equal(exits, want) {
		t.Errorf("the page has the exit codes\n%q\nand seigo reconcile --auto\n%q", exits, want)
	}
	// What the page lets an agent run neither makes nor names an operator token, and
	// decides nothing that a person decides.
	for _, bad := range []string{"OPERATOR_TOKEN", "--init-tokens", "seigo up\n", "seigo approve", "sudo", "seigo/env", "insecure", "allow-unverified", "--disposition", "--approve"} {
		if strings.Contains(strings.Join(bash, ""), bad) {
			t.Errorf("the page makes the agent use %q", bad)
		}
	}
	if !strings.HasPrefix(text, "---\nname: seigo\ndescription: ") {
		t.Error("no front matter, so a harness does not find the skill")
	}
	if readme, err := os.ReadFile("../../README.md"); err != nil || !strings.Contains(string(readme), "raw.githubusercontent.com/sheringfords/seigo/main/SKILL.md") {
		t.Errorf("the README has no prompt for an agent: %v", err)
	}
}

// orders is the API of the page's seigo.yaml. It makes each order, and breaks the
// connection before its first answer.
type orders struct {
	mu   sync.Mutex
	made []string
}

func (o *orders) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if r.Method == http.MethodPost && r.URL.Path == "/v1/orders" {
		o.made = append(o.made, r.Header.Get("Idempotency-Key"))
		if len(o.made) == 1 {
			panic(http.ErrAbortHandler)
		}
		fmt.Fprint(w, `{"status":"created"}`)
		return
	}
	key, ok := strings.CutPrefix(r.URL.Path, "/v1/orders/by-key/")
	if !ok || !slices.Contains(o.made, key) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	fmt.Fprint(w, `{"status":"created"}`)
}

func (o *orders) count() int { o.mu.Lock(); defer o.mu.Unlock(); return len(o.made) }

// An agent that runs the blocks of SKILL.md in their order gets where the page says: a
// lost answer and a broken command are settled by their probes, without a person, and
// each write happened once. A person does only what the page leaves to them.
func TestSkillWorks(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "grep"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	_, yaml, bash := skillText(t)
	if len(yaml) != 1 || len(bash) != 9 {
		t.Fatalf("the page has %d files and %d blocks of commands", len(yaml), len(bash))
	}
	api := &orders{}
	target := httptest.NewServer(api)
	defer target.Close()
	server := freeAddr(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	bin, dir, home := buildSeigo(t), t.TempDir(), t.TempDir()
	env := cleanEnv("HOME="+home, "TMPDIR="+t.TempDir(), "PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"))
	runID, ran := "", 0
	// block runs the block i of the page, and returns the last JSON value that it printed.
	block := func(i, wantExit int) (string, map[string]any) {
		t.Helper()
		ran |= 1 << i
		script := strings.NewReplacer("http://127.0.0.1:7700", "http://"+server, "<run-id>", runID).Replace(bash[i])
		cmd := exec.CommandContext(ctx, "sh", "-eu", "-c", script)
		cmd.Dir, cmd.Env = dir, env
		var errs strings.Builder
		cmd.Stderr = &errs
		out, _ := cmd.Output()
		if code := cmd.ProcessState.ExitCode(); code != wantExit {
			t.Fatalf("exit %d, want %d:\n%s\n%s%s", code, wantExit, script, out, &errs)
		}
		var last map[string]any
		if at := strings.LastIndex("\n"+string(out), "\n{"); at >= 0 {
			_ = json.NewDecoder(strings.NewReader(string(out)[at:])).Decode(&last)
		}
		return string(out), last
	}
	get := func(v map[string]any, path string) string {
		var at any = v
		for _, name := range strings.Split(path, ".") {
			m, _ := at.(map[string]any)
			at = m[name]
		}
		return fmt.Sprint(at)
	}

	// 1 and 2. The program is there already, so nothing is downloaded.
	if _, demo := block(0, 0); get(demo, "ok") != "true" {
		t.Fatalf("the demo says %v", demo)
	}
	block(1, 0)
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(strings.ReplaceAll(yaml[0], "http://127.0.0.1:7702", target.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, explained := block(2, 0); !strings.Contains(out, "OK ") || get(explained, "default_deny") != "true" {
		t.Errorf("%s", out)
	}

	// 3. The person starts the server and hands over the agent's token.
	log, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	up := exec.CommandContext(ctx, bin, "up", "--init-tokens")
	up.Dir, up.Env = dir, env
	if out, err := up.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	up = exec.CommandContext(ctx, bin, "up", "--listen", server)
	up.Dir, up.Env, up.Stdout, up.Stderr = dir, env, log, log
	up.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := up.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = up.Process.Kill(); _ = up.Wait() }()
	for said := ""; !strings.Contains(said, "listening on"); time.Sleep(50 * time.Millisecond) {
		raw, _ := os.ReadFile(log.Name())
		if said = string(raw); ctx.Err() != nil || syscall.Kill(up.Process.Pid, 0) != nil {
			t.Fatalf("seigo up does not run:\n%s", said)
		}
	}
	tokens := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "seigo", "env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Fields(string(raw)) {
		name, value, _ := strings.Cut(line, "=")
		tokens[name] = value
	}
	env = append(env, "SEIGO_TOKEN="+tokens["SEIGO_AGENT_TOKEN_CODER"])
	if out, _ := block(3, 0); !strings.Contains(out, "/mcp/tickets") {
		t.Errorf("the harness is not connected:\n%s", out)
	}

	// 4. The write waits for the person. They approve it, and its answer is lost.
	_, held := block(4, 0)
	runID = get(held, "run_id")
	if get(held, "directive") != string(feedback.WaitForHuman) || !strings.HasPrefix(runID, "run_") || api.count() != 0 {
		t.Fatalf("%v, and %d orders", held, api.count())
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+server+"/v1/runs/"+runID+"/approve", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+tokens["SEIGO_OPERATOR_TOKEN_OPS"])
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	out, waited := block(6, 0)
	if !strings.Contains(out, "UNCERTAIN") || api.count() != 1 {
		t.Fatalf("after the approval (%s):\n%v, and %d orders", said, waited, api.count())
	}
	// 6, for the server: the same call again settles it, and sends nothing.
	again, _ := block(4, 0)
	if again2, _ := block(6, 0); !strings.Contains(again2, "RECONCILED") || api.count() != 1 {
		t.Fatalf("the same call again:\n%s\n%s\nand %d orders", again, again2, api.count())
	}

	// 5 and 6, for a local command that does its work and then breaks.
	if err := os.WriteFile(filepath.Join(dir, "publish-note"), []byte("#!/bin/sh\necho \"$1\" >> published.txt\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, broken := block(5, 3)
	runID = get(broken, "run.id")
	if get(broken, "code") != codeUncertain || get(broken, "next_action.command") != "seigo reconcile --auto "+runID+" --json" {
		t.Fatalf("%v", broken)
	}
	if _, settled := block(8, 0); get(settled, "run.reconciliation.disposition") != "succeeded" {
		t.Fatalf("%v", settled)
	}
	if _, again := block(5, 0); get(again, "ok") != "true" || get(again, "run.id") != runID {
		t.Errorf("the same command again: %v", again)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "published.txt")); string(raw) != "note-7\n" {
		t.Errorf("published %q", raw)
	}
	if _, verdict := block(7, 0); get(verdict, "ok") != "true" || get(verdict, "keys") != "trusted" || get(verdict, "facts.run_id") != runID {
		t.Errorf("%v", verdict)
	}
	if ran != 1<<len(bash)-1 {
		t.Errorf("not every block of the page was run: %b", ran)
	}
}

// The harnesses that the documents and the usage name are the ones that
// seigo connect takes.
func TestConnectTakesTheHarnessesThatTheDocumentsName(t *testing.T) {
	text, _, _ := skillText(t)
	line := regexp.MustCompile("`connect` prints the configuration for ([^.]+)\\.").FindStringSubmatch(text)
	if line == nil {
		t.Fatal("SKILL.md does not list the harnesses of connect")
	}
	var named []string
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(line[1], -1) {
		named = append(named, m[1])
	}
	if !slices.Equal(named, protocol.SupportedHarnesses) {
		t.Errorf("SKILL.md names %v, connect takes %v", named, protocol.SupportedHarnesses)
	}
	want := "--harness " + strings.Join(protocol.SupportedHarnesses, "|")
	connect, _ := findCommand("connect")
	if !strings.Contains(strings.Join(connect.usage, "\n"), want) {
		t.Errorf("the usage of connect does not have %q", want)
	}
	cli, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cli), want) {
		t.Errorf("docs/cli.md does not have %q", want)
	}
	for _, harness := range named {
		if code := cmdConnect([]string{"--harness", harness, "--target", "tickets", "--server", "http://127.0.0.1:7700"}); code != 0 {
			t.Errorf("seigo connect --harness %s = %d, want 0", harness, code)
		}
	}
}
