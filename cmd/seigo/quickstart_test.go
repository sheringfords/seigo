package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

func buildSeigo(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "seigo")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return bin
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func freeAddrPair(t *testing.T) (string, string) {
	t.Helper()
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	return l1.Addr().String(), l2.Addr().String()
}

// The blocks of the README about the gateway, as one shell session with the real
// program. Only the ports are others, so that the test can run beside a real server,
// and the program is built here instead of downloaded. Between the blocks a harness
// does what .mcp.json says.
func TestREADMEQuickstart(t *testing.T) {
	for _, tool := range []string{"sh", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(raw), "\n## seigo serve (Go gateway)\n")
	section, _, _ = strings.Cut(section, "\n## ")
	var blocks []string
	for _, b := range regexp.MustCompile("(?s)```bash\n(.*?)```").FindAllStringSubmatch(section, -1) {
		blocks = append(blocks, b[1])
	}
	if !ok || len(blocks) != 3 {
		t.Fatalf("the README has %d blocks about the gateway", len(blocks))
	}
	if blocks[0] != "go install github.com/sheringfords/seigo/cmd/seigo@latest\n" {
		t.Errorf("the README installs the gateway with\n%s", blocks[0])
	}
	server, target := freeAddrPair(t)
	setup := strings.Split(strings.TrimSpace(blocks[1]), "\n")
	const start, wire = "seigo up", "seigo init --harness claude --write && "
	if len(setup) != 2 || !strings.HasPrefix(setup[0], "seigo up --demo ") || !strings.HasPrefix(setup[1], wire+start+" ") {
		t.Fatalf("the README has other commands to start the gateway:\n%s", blocks[1])
	}
	// The shell stays up for the whole test: seigo up runs in it, as in a terminal.
	first := setup[0] + "\n" + strings.TrimSuffix(wire, "&& ") + "--server http://" + server + "\n" +
		"sed -i.bak s/" + config.StarterTargetAddr + "/" + target + "/ seigo.yaml\n" +
		"seigo example-target --listen " + target + " &\n" + start + " --listen " + server + "\n"

	bin, dir, home := buildSeigo(t), t.TempDir(), t.TempDir()
	env := cleanEnv("HOME="+home, "TMPDIR="+t.TempDir(), "PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	log, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, "sh", "-eu", "-c", first)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
	}()
	said := func() string { raw, _ := os.ReadFile(log.Name()); return string(raw) }
	for !strings.Contains(said(), "listening on") {
		if ctx.Err() != nil || syscall.Kill(cmd.Process.Pid, 0) != nil {
			t.Fatalf("seigo up does not run:\n%s", said())
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The tokens are in the file that seigo up names, and nowhere in its output.
	tokens := map[string]string{}
	raw, err = os.ReadFile(filepath.Join(home, ".config", "seigo", "env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Fields(string(raw)) {
		name, value, _ := strings.Cut(line, "=")
		tokens[name] = value
		if len(value) < 32 || strings.Contains(said(), value) {
			t.Errorf("%s has %d characters, or was printed", name, len(value))
		}
	}
	// The line that seigo up prints gives the agent its own token.
	_, export, _ := strings.Cut(said(), "\n  export ")
	export, _, _ = strings.Cut(export, "\n")
	give := exec.CommandContext(ctx, "sh", "-eu", "-c", export+`; printf %s "$SEIGO_TOKEN"`)
	give.Env = env
	if got, err := give.Output(); err != nil || string(got) != tokens["SEIGO_AGENT_TOKEN"] || len(got) == 0 {
		t.Fatalf("%v: %q does not give the agent its token", err, export)
	}

	// The harness starts what .mcp.json names.
	var mcp struct {
		Servers map[string]struct {
			Command string
			Args    []string
			Env     map[string]string
		} `json:"mcpServers"`
	}
	raw, err = os.ReadFile(filepath.Join(dir, ".mcp.json"))
	if err != nil || json.Unmarshal(raw, &mcp) != nil || mcp.Servers["seigo-default"].Env["SEIGO_TOKEN"] != "${SEIGO_TOKEN}" {
		t.Fatalf("%v\n%s", err, raw)
	}
	transfer := func(amount string) (id, code string) {
		t.Helper()
		s := mcp.Servers["seigo-default"]
		bridge := exec.CommandContext(ctx, filepath.Join(filepath.Dir(bin), s.Command), s.Args...)
		bridge.Dir, bridge.Env = dir, append(slices.Clone(env), "SEIGO_TOKEN="+tokens["SEIGO_AGENT_TOKEN"])
		bridge.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"transfer","arguments":{"amount":` + amount + `}}}` + "\n")
		out, err := bridge.Output()
		answers := readAnswers(t, string(out))
		if err != nil || len(answers) != 1 || answers[0].Result == nil {
			t.Fatalf("transfer %s: %v\n%s", amount, err, out)
		}
		id, _ = answers[0].Result.Data.Seigo["run_id"].(string)
		code, _ = answers[0].Result.Data.Seigo["code"].(string)
		return id, code
	}
	calls := func() int { return strings.Count(said(), "example target: call ") }
	// The second one has no key of its own, so Seigo says that it is a repeat.
	for _, want := range []string{"", "duplicate_call"} {
		if _, code := transfer("50"); code != want || calls() != 1 {
			t.Fatalf("a small transfer: %q, want %q, %d calls", code, want, calls())
		}
	}
	id, code := transfer("500")
	if code != "approval_required" || id == "" || calls() != 1 {
		t.Fatalf("a large transfer: %q, run %q, %d calls", code, id, calls())
	}

	second := strings.NewReplacer("http://127.0.0.1:7700", "http://"+server, "<operator token>", tokens["SEIGO_OPERATOR_TOKEN"], "<id>", id).Replace(blocks[2])
	decide := exec.CommandContext(ctx, "sh", "-eu", "-c", second)
	decide.Dir, decide.Env = dir, env
	out, err := decide.CombinedOutput()
	for _, want := range []string{id, "Approved Run " + id, "EVENT SIGNATURES VERIFIED"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("no %q", want)
		}
	}
	if err != nil || t.Failed() {
		t.Fatalf("%v\n%s\n%s", err, second, out)
	}
	if _, code := transfer("500"); code != "" || calls() != 2 {
		t.Errorf("after the approval: %q, %d calls", code, calls())
	}
	// One user runs everything here, which is what the only warning is about.
	if n := strings.Count(said(), "warning:"); n != 1 || !strings.Contains(said(), "warning: it is not verified that agents run as another OS user") {
		t.Errorf("%d warnings:\n%s", n, said())
	}
}

// The starter is valid, has a target that is on this machine, and its
// commented lines are valid too.
func TestStarterConfig(t *testing.T) {
	text := config.StarterYAML()
	for name, y := range map[string]string{"as written": text,
		"with a secret": regexp.MustCompile(`(?m)^    # (secret_refs:|  - )`).ReplaceAllString(text, "    $1")} {
		path := filepath.Join(t.TempDir(), "seigo.yaml")
		if err := os.WriteFile(path, []byte(y), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, y)
		}
		target := cfg.Targets["default"]
		if !cfg.AgentMayReach("agent", "default") || cfg.AgentMayReach("somebody", "default") || cfg.AgentTargets == nil {
			t.Errorf("%s: grants %v", name, cfg.AgentTargets)
		}
		if target.BaseURL != "http://"+config.StarterTargetAddr || (len(target.SecretRefs) == 1) != (name == "with a secret") {
			t.Errorf("%s: %+v", name, target)
		}
	}
}

// A harness that is wired to a target which seigo.yaml does not have fails on
// its first call, so init says so.
func TestInitWarnsAboutAMissingTarget(t *testing.T) {
	bin := buildSeigo(t)
	for _, c := range []struct {
		args []string
		want bool
	}{
		{[]string{"--harness", "codex"}, false},
		{[]string{"--harness", "codex", "--target", "billing"}, true},
		{[]string{"--harness", "codex", "--target", "billing", "--server", "https://seigo.internal:7700"}, false},
	} {
		cmd := exec.Command(bin, append([]string{"init", "--state", "s"}, c.args...)...)
		cmd.Dir, cmd.Env = t.TempDir(), cleanEnv()
		out, err := cmd.CombinedOutput()
		if err != nil || strings.Contains(string(out), "warning: seigo.yaml has no target") != c.want || !strings.Contains(string(out), "seigo doctor --verify-first-op") {
			t.Errorf("%v: %v\n%s", c.args, err, out)
		}
	}
}

// Neither template holds a token, not even a placeholder. The launchd script
// runs here with a stand-in for seigo: without both tokens it starts nothing.
func TestServiceTemplates(t *testing.T) {
	const wd, state = "/srv/a & b", `/srv/a & b/.se"igo`
	for _, kind := range []string{"systemd", "launchd"} {
		text, next := renderServiceTemplate(kind, "/opt/seigo", wd, state)
		if strings.Contains(text, "REPLACE") || regexp.MustCompile(`TOKEN(=|</key>\s*<string>)\w`).MatchString(text) || !strings.Contains(text, "7700") || len(next) != 2 {
			t.Errorf("%s: %q\n%s", kind, next, text)
		}
	}
	unit, _ := renderServiceTemplate("systemd", "/opt/seigo", wd, state)
	for _, want := range []string{"\nWorkingDirectory=/srv/a & b\n", `--state "/srv/a & b/.se\"igo"`, "\nEnvironmentFile=/etc/seigo/seigo.env\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("no %q in\n%s", want, unit)
		}
	}
	plist, next := renderServiceTemplate("launchd", "/opt/seigo", wd, state)
	if runtime.GOOS == "darwin" {
		file := filepath.Join(t.TempDir(), "x.plist")
		if err := os.WriteFile(file, []byte(plist), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := exec.Command("plutil", "-convert", "json", "-o", "-", file).CombinedOutput()
		var p struct {
			ProgramArguments []string
			WorkingDirectory string
		}
		if err != nil || json.Unmarshal(raw, &p) != nil || p.WorkingDirectory != wd || len(p.ProgramArguments) != 5 || p.ProgramArguments[2] != launchdScript || p.ProgramArguments[4] != state {
			t.Fatalf("%v\n%s", err, raw)
		}
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "seigo")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"started $SEIGO_AGENT_TOKEN $SEIGO_OPERATOR_TOKEN $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := func() string {
		cmd := exec.Command("/bin/sh", "-c", launchdScript, bin, state)
		cmd.Env = cleanEnv("HOME=" + dir)
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	env := filepath.Join(dir, ".config", "seigo", "server.env")
	if out := run(); strings.Contains(out, "started") {
		t.Errorf("started without a token file: %s", out)
	}
	// The command that init prints makes the file, for this user only.
	_, step, _ := strings.Cut(next[0], ": ")
	cmd := exec.Command("/bin/sh", "-c", step)
	cmd.Env = cleanEnv("HOME=" + dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, step, out)
	}
	if info, err := os.Stat(env); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}
	if out := run(); !regexp.MustCompile(`^started [0-9a-f]{48} [0-9a-f]{48} serve --listen 127\.0\.0\.1:7700 --state /srv/a & b/\.se"igo\n$`).MatchString(out) {
		t.Errorf("%q", out)
	}
	if err := os.WriteFile(env, []byte("SEIGO_AGENT_TOKEN=a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run(); strings.Contains(out, "started") {
		t.Errorf("started without an operator token: %s", out)
	}
	// Templates of earlier versions had these.
	t.Setenv("SEIGO_WORKDIR", t.TempDir())
	t.Setenv("SEIGO_OPERATOR_TOKEN", "REPLACE_WITH_OPERATOR_TOKEN")
	if got := cmdServe([]string{"--state", t.TempDir()}); got != 2 {
		t.Errorf("a placeholder as operator token: exit %d", got)
	}
}
