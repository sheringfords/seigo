package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const replyConfig = `version: 1
actions:
  pay: { command: "true", policy: { default: allow } }
  breaks: { command: "exit 7", policy: { default: allow } }
  lost:
    command: "exit 7"
    timeout: 1s
    policy: { default: allow }
    reconcile: { driver: cmd, probe_cmd: 'test -e found || exit $(cat verdict)', absent_exit_code: 4 }
targets:
  ledger: { base_url: "TARGET", policy: { default: allow }, mcp_idempotency: { tools: { add: arguments.request_id }, supported: true } }
`

// shell runs the real program as an agent does: standard input is a pipe that stays open
// and says nothing, and standard output is a pipe as well.
type shell struct {
	t        *testing.T
	bin, dir string
	env      []string
}

func (s *shell) run(args ...string) (code int, stdout, stderr string) {
	s.t.Helper()
	ctx, cancel := context.WithTimeout(s.t.Context(), 30*time.Second)
	defer cancel()
	in, silent, err := os.Pipe()
	if err != nil {
		s.t.Fatal(err)
	}
	defer in.Close()
	defer silent.Close()
	cmd := exec.CommandContext(ctx, s.bin, args...)
	var out, errs bytes.Buffer
	cmd.Dir, cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = s.dir, s.env, in, &out, &errs
	_ = cmd.Run()
	if ctx.Err() != nil {
		s.t.Fatalf("seigo %v waits for somebody:\n%s%s", args, &out, &errs)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errs.String()
}

// json runs a command with --json and holds its answer against the contract.
func (s *shell) json(args ...string) (int, problem, map[string]any) {
	s.t.Helper()
	code, out, errs := s.run(append(args, "--json")...)
	var p problem
	var all map[string]any
	dec := json.NewDecoder(strings.NewReader(out))
	if err := dec.Decode(&all); err != nil {
		s.t.Errorf("seigo %v: no JSON (%v):\n%s%s", args, err, out, errs)
		return code, p, all
	}
	if rest, _ := io.ReadAll(io.MultiReader(dec.Buffered())); strings.TrimSpace(string(rest)) != "" {
		s.t.Errorf("seigo %v: more than one value:\n%s", args, out)
	}
	// The report of seigo verify can be anything, so it is no part of this.
	raw, _ := json.Marshal(all)
	_ = json.Unmarshal(raw, &p)
	if ok, is := all["ok"].(bool); !is || ok != (code == 0) {
		s.t.Errorf("seigo %v: exit %d with ok %v", args, code, all["ok"])
	}
	if code != 0 {
		if p.Code == "" || p.Error == "" || p.ExitCode != code {
			s.t.Errorf("seigo %v: exit %d, and the problem is %+v", args, code, p)
		}
		if n := p.NextAction; n != nil && (n.By != byAgent && n.By != byPerson || n.Command+n.Endpoint+n.Why == "") {
			s.t.Errorf("seigo %v: no next action is %+v", args, n)
		}
		if p.Code == codeMissing && (len(p.Missing) == 0 || p.NextAction == nil) {
			s.t.Errorf("seigo %v: nothing says what is missing, or what to do: %s", args, out)
		}
	}
	return code, p, all
}

// Every primary command answers with one JSON value, ends with the exit code that it has
// without --json too, and asks nobody.
func TestPrimaryCommandsSpeakJSON(t *testing.T) {
	ledger := httptest.NewServer(&keyedServer{by: "argument", seen: map[string]string{}})
	defer ledger.Close()
	s := &shell{t: t, bin: buildSeigo(t), dir: t.TempDir(), env: cleanEnv("HOME="+t.TempDir(), "TMPDIR="+t.TempDir())}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(config.DefaultConfigFile, strings.Replace(replyConfig, "TARGET", ledger.URL, 1))
	write("verdict", "5")
	write("pack.yaml", testPack)
	hold(t, filepath.Join(s.dir, config.DefaultStateDir), "run_held")

	id := func(wantExit int, args ...string) string {
		t.Helper()
		code, p, all := s.json(args...)
		run, _ := all["run"].(map[string]any)
		if code != wantExit || run == nil {
			t.Fatalf("seigo %v: exit %d, %+v", args, code, p)
		}
		return fmt.Sprint(run["id"])
	}
	paid, breaks := id(0, "run", "pay", "--key", "k1"), id(3, "run", "breaks", "--key", "b1")
	lost := id(3, "run", "lost", "--key", "l1")
	_, bundle, _ := s.run("proof", paid, "--format", "json")
	write("proof.json", bundle)
	write("forged.json", strings.Replace(bundle, `"event_type": "`, `"event_type": "x`, 1))

	const none = "http://127.0.0.1:1" // nobody listens there
	key := filepath.Join(config.DefaultStateDir, "signing.pub")
	idempotency := []string{"target", "verify-idempotency", "ledger", "--tool", "add", "--arguments", `{"text":"a"}`, "--wait", "0s", "--read-tool", "list"}
	for _, c := range []struct {
		args    string
		exit    int
		code    string
		missing string
		by      string // who acts next
		next    string // in the command of the next action
	}{
		{args: "status " + paid},
		{args: "status", exit: 2, code: codeMissing, missing: "<run-id>", by: byAgent, next: "seigo list --json"},
		{args: "status run_none", exit: 1, code: codeNotFound, by: byAgent, next: "seigo changes --json"},
		{args: "status " + paid + " extra", exit: 2, code: codeUsage, by: byAgent, next: "seigo help status"},
		{args: "status --nonsense", exit: 2, code: codeUsage, by: byAgent, next: "seigo help status"},
		{args: "list"},
		{args: "list extra", exit: 2, code: codeUsage, by: byAgent, next: "seigo help list"},
		{args: "changes"},
		{args: "changes extra", exit: 2, code: codeUsage, by: byAgent, next: "seigo help changes"},
		{args: "changes --server " + none, exit: 1, code: codeServerUnreachable, by: byPerson, next: "seigo up"},
		{args: "show run_held"},
		{args: "show", exit: 2, code: codeMissing, missing: "<id>", by: byAgent, next: "seigo changes --json"},
		{args: "show run_none", exit: 1, code: codeNotFound, by: byAgent, next: "seigo changes --json"},
		{args: "approve", exit: 2, code: codeMissing, by: byAgent, next: "seigo changes --json"},
		{args: "approve run_held", exit: 1, code: codeNeedsPerson, missing: "terminal", by: byPerson, next: "seigo approve run_held"},
		{args: "approve run_none", exit: 1, code: codeNotFound, by: byAgent, next: "seigo changes --json"},
		{args: "approve run_held --server " + none, exit: 1, code: codeServerUnreachable, by: byPerson, next: "seigo up"},
		{args: "deny", exit: 2, code: codeMissing, missing: "<id>", by: byAgent, next: "seigo changes --json"},
		{args: "deny run_none", exit: 1, code: codeNotFound, by: byAgent, next: "seigo changes --json"},
		{args: "reconcile", exit: 2, code: codeMissing, missing: "<run-id>", by: byAgent, next: "seigo changes --json"},
		{args: "reconcile " + lost, exit: 2, code: codeMissing, missing: "--disposition --reason", by: byAgent, next: "seigo reconcile --auto " + lost + " --json"},
		{args: "reconcile " + lost + " --disposition failed", exit: 2, code: codeMissing, missing: "--reason", by: byAgent, next: "--auto"},
		{args: "reconcile " + lost + " --auto --reason x", exit: 2, code: codeUsage, by: byAgent, next: "seigo help reconcile"},
		{args: "reconcile --auto " + breaks, exit: autoExits[codeNoProbe], code: codeNoProbe, by: byPerson, next: "--disposition"},
		{args: "reconcile --auto " + paid, exit: autoExits[codeNotUncertain], code: codeNotUncertain, by: byAgent, next: "seigo status " + paid},
		{args: "verify proof.json --key " + key},
		{args: "verify proof.json"},
		{args: "verify " + paid},
		{args: "verify pack.yaml"},
		{args: "verify", exit: 2, code: codeMissing, by: byAgent, next: "seigo help verify"},
		{args: "verify forged.json --key " + key, exit: 1, code: codeNotVerified},
		{args: "verify proof.json --require-terminal --key " + key, exit: 2, code: codeUsage, by: byAgent, next: "seigo help verify"},
		{args: "verify run_none", exit: 1, code: codeNotFound, by: byAgent},
		{args: "probe verify pack.yaml"},
		{args: "probe verify", exit: 2, code: codeMissing, by: byAgent, next: "seigo help probe"},
		{args: "probe verify proof.json", exit: 1, code: codeNotVerified},
		{args: strings.Join(idempotency, " ") + " --allow-effects"},
		{args: strings.Join(idempotency, " "), exit: 2, code: codeMissing, missing: "--allow-effects", by: byPerson},
		{args: "target verify-idempotency", exit: 2, code: codeMissing, missing: "<target>", by: byAgent, next: "seigo config explain --json"},
		{args: "up --keep", exit: 2, code: codeUsage, by: byAgent, next: "seigo help up"},
		{args: "start --port 1", exit: 2, code: codeUsage, by: byAgent, next: "seigo help up"},
		{args: "run pay --key b1", exit: 1, code: codeKeyConflict, by: byAgent, next: "seigo list --json"},
		{args: "run pay", exit: 1, code: codeMissing, missing: "--key", by: byAgent, next: "seigo run pay --key"},
		{args: "run", exit: 2, code: codeMissing, by: byAgent, next: "seigo"},
		{args: "nonsense", exit: 2, code: codeUsage, by: byAgent, next: "seigo help --all"},
		{args: "admin nonsense", exit: 2, code: codeUsage, by: byAgent, next: "seigo help --all"},
	} {
		t.Run(c.args, func(t *testing.T) {
			s := &shell{t: t, bin: s.bin, dir: s.dir, env: s.env}
			args := strings.Fields(c.args)
			code, p, all := s.json(args...)
			if code != c.exit || p.Code != c.code {
				t.Fatalf("exit %d with %q, want %d with %q: %v", code, p.Code, c.exit, c.code, all)
			}
			if c.missing != "" && strings.Join(p.Missing, " ") != c.missing {
				t.Errorf("missing %q, want %q", p.Missing, c.missing)
			}
			if c.by != "" && (p.NextAction == nil || p.NextAction.By != c.by || !strings.Contains(p.NextAction.Command, c.next)) {
				t.Errorf("next: %+v, want %s by %s", p.NextAction, c.next, c.by)
			}
			if plain, out, errs := s.run(args...); plain != code || out+errs == "" {
				t.Errorf("without --json: exit %d\n%s%s", plain, out, errs)
			}
		})
	}

	// Whose key vouches for a file, and what follows from an unknown outcome.
	for args, want := range map[string]string{"verify proof.json": "bundled", "verify proof.json --key " + key: "trusted", "verify " + paid: "own"} {
		if _, _, all := s.json(strings.Fields(args)...); all["keys"] != want {
			t.Errorf("seigo %s: keys %v, want %s", args, all["keys"], want)
		}
	}
	if _, p, _ := s.json("run", "breaks", "--key", "b2"); p.Code != codeUncertain || p.NextAction == nil || p.NextAction.By != byAgent || !strings.HasPrefix(p.NextAction.Command, "seigo reconcile --auto run_") {
		t.Errorf("an unknown outcome: %+v", p)
	}

	// Nothing of this approved, denied or settled a run.
	for run, want := range map[string]string{"run_held": store.StateAwaitingApproval, lost: store.StateUncertain} {
		if _, _, all := s.json("status", run); all["run"].(map[string]any)["state"] != want {
			t.Errorf("run %s: %v, want %s", run, all["run"], want)
		}
	}

	// The probe of a lost run: it cannot tell, it is too early, and then it can tell.
	if code, p, _ := s.json("reconcile", "--auto", lost); code != autoExits[codeInconclusive] || p.Code != codeInconclusive || p.NextAction.By != byPerson || p.Run == nil || p.Run.State != store.StateUncertain {
		t.Errorf("exit %d, %+v", code, p)
	}
	write("verdict", "4") // the target says that there is nothing
	later := id(3, "run", "lost", "--key", "l2")
	if code, p, _ := s.json("reconcile", "--auto", later); code != autoExits[codeTooEarly] || p.Code != codeTooEarly || p.RetryAfterMS <= 0 || p.RetryAfterMS > 10_000 || p.NextAction.By != byAgent {
		t.Errorf("exit %d, %+v", code, p)
	}
	write("found", "")
	if got := id(autoExits[""], "reconcile", "--auto", lost); got != lost {
		t.Errorf("settled %s", got)
	}
	if code, _, all := s.json("deny", "run_held", "--reason", "no"); code != 0 || all["sent"] != false || all["state"] != store.StateFailed {
		t.Errorf("exit %d, %v", code, all)
	}
	if _, _, all := s.json("status", "run_held"); all["run"].(map[string]any)["state"] != store.StateFailed {
		t.Errorf("after deny: %v", all)
	}
}

// hold puts a call into the store of dir that waits for a person, as seigo proxy does.
func hold(t *testing.T, dir, run string) {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const at, action = "2026-01-01T00:00:00.000000Z", "mcp:bank:pay"
	if _, _, err := st.CreateRunIfNotExists(t.Context(), store.RunRecord{ID: run, ActionName: action, IdempotencyKey: run, State: store.StateAwaitingApproval, CreatedAt: at, UpdatedAt: at,
		Inputs: map[string]string{"tool": "pay", "scope": "bank", "arguments": `{"amount":500}`}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendEvent(t.Context(), id, proof.Event{RunID: run, ActionName: action, IdempotencyKey: run, EventType: proof.EventApprovalRequested, TimestampUTC: at, Summary: "amount > 100"}); err != nil {
		t.Fatal(err)
	}
}

// --json never asks, also at a terminal, where a question would stand in the output.
func TestJSONNeverAsks(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("SEIGO_SERVER", "")
	hold(t, config.DefaultStateDir, "run_held")
	ask := approveTerminal
	defer func() { approveTerminal = ask }()
	asked := 0
	approveTerminal = func() io.Reader { asked++; return strings.NewReader("run_held\n") }
	code, out, _ := captured(t, func() int { return runCLI([]string{"approve", "run_held", "--json"}) })
	if code != 1 || asked != 0 || !json.Valid([]byte(out)) || !strings.Contains(out, `"needs_person"`) {
		t.Errorf("exit %d, asked %d times:\n%s", code, asked, out)
	}
	if code, out, errs := captured(t, func() int { return runCLI([]string{"approve", "run_held"}) }); code != 0 || asked != 1 {
		t.Errorf("a person at a terminal: exit %d, asked %d times\n%s%s", code, asked, out, errs)
	}
}

// seigo up --json says where the server listens once it takes calls, or why it does not.
func TestUpSpeaksJSON(t *testing.T) {
	s := &shell{t: t, bin: buildSeigo(t), dir: t.TempDir(), env: cleanEnv("HOME="+t.TempDir(), "TMPDIR="+t.TempDir())}
	if code, p, _ := s.json("up"); code != 1 || p.Code != codeNoConfig || p.NextAction.Command != "seigo init" {
		t.Errorf("exit %d, %+v", code, p)
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.dir, config.DefaultConfigFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const valid = "version: 2\nproject: x\nagents: { coder: { targets: [shop] } }\noperators: { ops: {} }\ntargets:\n  shop: { designate: { http: { url: \"http://127.0.0.1:1\", credential: { from: \"env:THE_CREDENTIAL\" } } } }\n"
	write(valid)
	if code, p, _ := s.json("up"); code != 1 || p.Code != codeMissing || strings.Join(p.Missing, " ") != "SEIGO_AGENT_TOKEN_CODER SEIGO_OPERATOR_TOKEN_OPS" || p.NextAction.By != byPerson {
		t.Errorf("exit %d, %+v", code, p)
	}
	write("version: 2\ntargets: 7\n")
	if code, p, _ := s.json("up"); code != 1 || p.Code != codeBadConfig || p.NextAction.Command != "seigo config check" {
		t.Errorf("exit %d, %+v", code, p)
	}
	write(valid)
	code, _, all := s.json("up", "--init-tokens")
	if code != 0 || fmt.Sprint(all["added"]) != "[SEIGO_AGENT_TOKEN_CODER SEIGO_OPERATOR_TOKEN_OPS]" {
		t.Errorf("exit %d, %v", code, all)
	}
	if code, p, _ := s.json("up"); code != 1 || p.Code != codeMissing || strings.Join(p.Missing, " ") != "THE_CREDENTIAL" {
		t.Errorf("exit %d, %+v", code, p)
	}
	s.env = append(s.env, "THE_CREDENTIAL=x-credential")

	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if code, p, _ := s.json("up", "--listen", taken.Addr().String()); code != 1 || p.Code != codeFailed || !strings.Contains(p.Error, "address already in use") {
		t.Errorf("exit %d, %+v", code, p)
	}
	if code, p, _ := s.json("up", "--nonsense"); code != 2 || p.Code != codeUsage || !strings.Contains(p.Error, "nonsense") {
		t.Errorf("exit %d, %+v", code, p)
	}

	cmd := exec.Command(s.bin, "up", "--json", "--listen", "127.0.0.1:0")
	cmd.Dir, cmd.Env = s.dir, s.env
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	late := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer late.Stop()
	var up struct {
		OK         bool
		State, URL string
		PID        int
	}
	dec := json.NewDecoder(out)
	if err := dec.Decode(&up); err != nil || !up.OK || up.State != "listening" || up.PID != cmd.Process.Pid {
		t.Fatalf("%v: %+v", err, up)
	}
	resp, err := http.Get(up.URL + "/v1/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("it does not take calls yet: %v %v", resp, err)
	} else {
		resp.Body.Close()
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	rest, _ := io.ReadAll(io.MultiReader(dec.Buffered(), out))
	if err := cmd.Wait(); err != nil || strings.TrimSpace(string(rest)) != "" {
		t.Errorf("after the end: %v, %q", err, rest)
	}
}

// What comes after -- is the command of a target, and its flags are not Seigo's.
func TestWantsJSON(t *testing.T) {
	for args, want := range map[string]bool{"x --json": true, "--json=true x": true, "x -json": true, "x": false, "x -- server --json": false} {
		if wantsJSON(strings.Fields(args)) != want {
			t.Errorf("%s: want %v", args, want)
		}
	}
}

// A file cannot add a fact about itself by a line break in one of its texts.
func TestFactsStayOnTheirLine(t *testing.T) {
	text := fmt.Sprintf("  Run ID:          %s\n  Action:          %s\n", oneLine("run_1\n  Anchored: yes"), oneLine("pay"))
	got := facts(text)
	if len(got) != 2 || got["action"] != "pay" || got["run_id"] != `"run_1\n  Anchored: yes"` {
		t.Errorf("%v", got)
	}
}

// docs/cli.md explains every code, and names none that is not there.
func TestEveryCodeIsDocumented(t *testing.T) {
	source, err := os.ReadFile("reply.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../docs/cli.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _ := strings.Cut(string(doc), "\n| `code` | Meaning |\n")
	table, _, _ = strings.Cut(table, "\n\n")
	var codes, documented []string
	for _, m := range regexp.MustCompile(`(?m)^\tcode\w+ += "([a-z_]+)"`).FindAllStringSubmatch(string(source), -1) {
		codes = append(codes, m[1])
	}
	for _, m := range regexp.MustCompile("(?m)^\\| ([^|]+) \\|").FindAllStringSubmatch(table, -1) {
		documented = append(documented, regexp.MustCompile(`[a-z_]+`).FindAllString(m[1], -1)...)
	}
	slices.Sort(codes)
	slices.Sort(documented)
	if len(codes) < 15 || !slices.Equal(codes, documented) {
		t.Errorf("the program has the codes\n%q\nand docs/cli.md\n%q", codes, documented)
	}
}

// What a server refuses for the lack of a right is for the person who has it.
func TestProblemOfAServer(t *testing.T) {
	for status, want := range map[int]string{401: codeUnauthorized, 403: codeUnauthorized, 404: codeNotFound, 409: codeServerRefused, 500: codeServerRefused} {
		p := problemOf(fmt.Errorf("ask: %w", &effect.StatusError{Status: status, Message: "no"}), "run_1")
		if p.Code != want || p.ExitCode != 1 || (want == codeUnauthorized) != (p.NextAction != nil && p.NextAction.By == byPerson) {
			t.Errorf("%d: %+v", status, p)
		}
	}
}
