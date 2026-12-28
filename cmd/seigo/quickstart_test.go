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

// The commands of the README's Quickstart, from "Do it yourself" to the
// receipt, as one shell session with the real program. Only the two ports are
// others, so that the test can run beside a real server.
func TestREADMEQuickstart(t *testing.T) {
	for _, tool := range []string{"sh", "curl", "openssl", "sed"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var script strings.Builder
	server, target := freeAddrPair(t)
	for _, title := range []string{"### 3. Start a local control plane", "### 4. Connect an agent harness", "### 5. Verify a signed receipt"} {
		_, section, ok := strings.Cut(string(raw), title)
		if !ok {
			t.Fatalf("the README has no %q", title)
		}
		_, block, _ := strings.Cut(section, "```bash\n")
		block, _, _ = strings.Cut(block, "```")
		script.WriteString(block + "\n")
	}
	text := script.String()
	const start = "seigo example-target &"
	if !strings.Contains(text, start) {
		t.Fatalf("the target is not started:\n%s", text)
	}
	text = strings.ReplaceAll(text, "127.0.0.1:7700", server)
	text = strings.Replace(text, start, "sed -i.bak s/"+config.StarterTargetAddr+"/"+target+"/ seigo.yaml\nseigo example-target --listen "+target+" &", 1)
	bin := buildSeigo(t)
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-eu", "-c", text+"\nkill $(jobs -p)\nwait")
	cmd.Dir, cmd.Env = dir, cleanEnv("PATH="+filepath.Dir(bin)+":"+os.Getenv("PATH"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	raw, _ = cmd.CombinedOutput()
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	out := string(raw)
	for _, want := range []string{"seigo doctor --verify-first-op", `call 1: POST /pay "{\"amount\": 50}"`, `call 2: POST /pay "{\"amount\": 500}"`,
		`"approval_required":true`, "Created ", ".mcp.json", `"Valid": true`} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in the output", want)
		}
	}
	// One user runs everything here, which is what the only warning is about.
	warnings := strings.Count(out, "warning:")
	if !strings.Contains(out, "warning: it is not verified that agents run as another OS user") {
		t.Error("the server does not say that the agent shares its OS user")
	}
	if strings.Contains(out, "call 3:") || warnings != 1 || t.Failed() {
		t.Errorf("script:\n%s\noutput:\n%s", text, out)
	}
	if mcp, err := os.ReadFile(filepath.Join(dir, "seigo-demo", ".mcp.json")); err != nil || !strings.Contains(string(mcp), `"default"`) {
		t.Errorf("%s %v", mcp, err)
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
