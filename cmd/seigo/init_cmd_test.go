package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/adapters/livetest"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

func TestRenderHarnessSnippetsAndServiceTemplates(t *testing.T) {
	for _, h := range []string{"claude", "codex", "cursor", "openclaw"} {
		out := renderHarnessSnippet(h, "https://seigo.internal:7700", "billing")
		if !strings.Contains(out, "SEIGO_TOKEN") || !strings.Contains(out, "https://seigo.internal:7700") || !strings.Contains(out, "billing") {
			t.Fatalf("unexpected snippet for %s:\n%s", h, out)
		}
	}
	for _, svc := range []string{"systemd", "launchd"} {
		out := renderServiceTemplate(svc, "/var/lib/seigo")
		if !strings.Contains(out, "/var/lib/seigo") || !strings.Contains(out, "seigo") {
			t.Fatalf("unexpected service template for %s:\n%s", svc, out)
		}
	}
	if code := cmdInit([]string{"--harness", "unknown-harness"}); code != 2 {
		t.Fatalf("expected exit 2 for unknown harness, got %d", code)
	}
}

// Every recipe is well formed for the program that reads it, carries the
// server and target, and holds no token.
func TestRecipes(t *testing.T) {
	const server, endpoint = "https://seigo.internal:7700", "https://seigo.internal:7700/mcp/billing"
	for _, h := range recipeHarnesses {
		r, err := newRecipe(h, server+"/", "billing")
		if err != nil || r.text == "" || len(r.next) == 0 || !strings.Contains(r.text, server) || !strings.Contains(r.text+strings.Join(r.next, ""), "billing") {
			t.Fatalf("%s: %v\n%+v", h, err, r)
		}
	}
	get := func(h string) recipe { r, _ := newRecipe(h, server, "billing"); return r }
	type mcp struct {
		Servers map[string]struct {
			Command string
			Args    []string
			Env     map[string]string
		} `json:"mcpServers"`
	}
	_, t3, _ := strings.Cut(get("t3code").text, "\n")
	for name, body := range map[string]string{"claude": get("claude").files[0].content, "t3code": t3} {
		var m mcp
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		s := m.Servers["seigo-billing"]
		if s.Command != "seigo" || strings.Join(s.Args, " ") != "connect --stdio --server "+server+" --target billing" || s.Env["SEIGO_TOKEN"] != "${SEIGO_TOKEN}" {
			t.Errorf("%s: %+v", name, s)
		}
	}
	ex := get("executor").files
	if !json.Valid([]byte(ex[0].content)) || !strings.Contains(ex[1].content, `const url = "`+endpoint+`"`) || !strings.Contains(ex[1].content, `hosts: ["seigo.internal:7700"]`) {
		t.Errorf("executor: %+v", ex)
	}
	// What goes into a script or a source file cannot leave its quotes.
	for _, bad := range [][2]string{{"http://10.0.0.1:7700", "x1"}, {"https://a/'$(id)'", "x1"}, {"https://a/\";x", "x1"}, {"https://a/b;c", "x1"}, {"ftp://a", "x1"}, {server, "a b"}, {server, `a"b`}, {server, "../x"}} {
		if _, err := newRecipe("rex", bad[0], bad[1]); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// The Rex script with a stand-in for rex that runs the command: the token
// reaches seigo and is not on rex's command line.
func TestRexRecipeRuns(t *testing.T) {
	dir := t.TempDir()
	r, err := newRecipe("rex", "http://127.0.0.1:7700", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.write(dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"rex":   "#!/bin/sh\necho \"$@\" > rex.args\nwhile [ \"$1\" != -- ]; do shift; done; shift\nexec \"$@\"\n",
		"seigo": "#!/bin/sh\necho \"$SEIGO_TOKEN $*\" > seigo.args\n", "env": "SEIGO_TOKEN=op-secret\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "seigo-rex.sh")
	cmd.Dir, cmd.Env = dir, append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "SEIGO_ENV_FILE="+filepath.Join(dir, "env"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	seigo, _ := os.ReadFile(filepath.Join(dir, "seigo.args"))
	rex, _ := os.ReadFile(filepath.Join(dir, "rex.args"))
	if strings.TrimSpace(string(seigo)) != "op-secret watch --osc7501 --server http://127.0.0.1:7700" || strings.Contains(string(rex), "op-secret") || !strings.HasPrefix(string(rex), "new seigo --cwd ") {
		t.Fatalf("seigo: %s\nrex: %s", seigo, rex)
	}
	// Written once, never over something that is there.
	if err := r.write(dir, io.Discard); err == nil {
		t.Error("an existing file was replaced")
	}
	codex, _ := newRecipe("codex", "", "")
	if err := codex.write(dir, io.Discard); err == nil {
		t.Error("--write claimed to have written the user's own settings")
	}
}

// The real binary against its own server, and against a running one with a
// real MCP target: what it prints and how it exits.
func TestDoctorFirstOp(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "seigo")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	run := func(want int, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, append([]string{"doctor", "--verify-first-op"}, args...)...)
		cmd.Dir, cmd.Env = t.TempDir(), append(os.Environ(), "SEIGO_TOKEN="+livetest.AgentToken)
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != want {
			t.Fatalf("%v: exit %d, want %d\n%s", args, cmd.ProcessState.ExitCode(), want, out)
		}
		return string(out)
	}
	if out := run(0); strings.Count(out, "\nOK ") != 9 || strings.Contains(out, "FAIL") {
		t.Fatal(out)
	}
	run(2, "--server", "http://127.0.0.1:1")
	run(2, "--target", "x1")

	srv, world, _ := livetest.Start(t, map[string]config.TargetConfig{"crm": {}, "held": {RequireApproval: true}})
	key := filepath.Join(t.TempDir(), "other.pub")
	other, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte(other.PublicPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	out := run(0, "--server", srv.URL, "--target", "crm", "--tool", "note", "--arguments", `{"text":"hi"}`)
	if got := world.Effects(); len(got) != 1 || !strings.Contains(out, "OK    evidence") {
		t.Fatalf("%v\n%s", got, out)
	}
	if out := run(1, "--server", srv.URL, "--target", "crm", "--tool", "note", "--authority-key", key); !strings.Contains(out, "FAIL  evidence") {
		t.Fatal(out)
	}
	// The key brings an approved operation to its end.
	out = run(1, "--server", srv.URL, "--target", "held", "--tool", "note", "--key", "k-1")
	run1 := regexp.MustCompile(`Approve run (\S+) as`).FindStringSubmatch(out)
	if run1 == nil || len(world.Effects()) != 2 {
		t.Fatal(out)
	}
	livetest.Approve(t, srv, run1[1])
	run(0, "--server", srv.URL, "--target", "held", "--tool", "note", "--key", "k-1")
	if got := world.Effects(); len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if out := run(1, "--server", "http://127.0.0.1:1", "--target", "crm", "--tool", "note"); !strings.Contains(out, "Is seigo serve running") {
		t.Fatal(out)
	}
	if out := run(1, "--server", srv.URL, "--target", "nobody", "--tool", "note"); !strings.Contains(out, "FAIL  operation: refused") {
		t.Fatal(out)
	}
}

// A program that does not start is reported as that, with what to do.
func TestDoctorFirstOpReportsABrokenServer(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "seigo")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho no such store >&2\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	f := &firstOp{out: &out, bin: bin}
	if code := f.own(t.Context()); code != 1 || !strings.Contains(out.String(), "FAIL  server: it ended at once: no such store\n      Run seigo doctor") || !strings.Contains(out.String(), "Overall: FAILED") {
		t.Fatalf("%d\n%s", code, out.String())
	}
}
