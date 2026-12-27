package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

// witnessWorld is a project with actions that end in every way.
func witnessWorld(t *testing.T) (dir string, cli func(args ...string) (int, string, string)) {
	t.Helper()
	dir = t.TempDir()
	cfg := `version: 1
actions:
  checked: {policy: {default: allow}, command: "true", verify_cmd: "true", effect: compensatable, compensate_action: plain}
  plain: {policy: {default: allow}, command: "echo TOP-SECRET-OUTPUT", verify_cmd: "", effect: idempotent, dedupe_retention: 24h}
  broken: {policy: {default: allow}, command: "exit 3"}
  lied: {policy: {default: allow}, command: "true", verify_cmd: "exit 1"}
  gated: {policy: {default: allow}, command: "true", verify_cmd: "true", effect: pivot}
  denied: {command: "true", policy: {default: allow, deny_if: ["amount > 1"]}}
`
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEIGO_WORKDIR", dir)
	return dir, func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runWitnessCmd(args, &out, &errOut)
		return code, out.String(), errOut.String()
	}
}

func onlyRun(t *testing.T, action string) store.RunRecord {
	t.Helper()
	eng, done, err := openEngineWithOptions(true, "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	runs, err := eng.Store.ListRuns(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		if r.ActionName == action {
			return r
		}
	}
	t.Fatalf("no run of %s", action)
	return store.RunRecord{}
}

// Real runs, exported and verified by both verifiers.
func TestWitnessOfRealRuns(t *testing.T) {
	dir, cli := witnessWorld(t)
	code, pin, errOut := cli("key")
	if code != 0 {
		t.Fatal(errOut)
	}
	pin = strings.TrimSpace(pin)
	node, nodeErr := exec.LookPath("node")
	for _, c := range []struct{ action, input, finality, assurance, class, decision string }{
		{"checked", "", "confirmed", "independently_verified", "non_idempotent", "allow"},
		{"plain", "note=RAW-ARGUMENT", "confirmed", "reported", "idempotent", "allow"},
		{"broken", "", "uncertain", "reported", "non_idempotent", "allow"},
		{"lied", "", "uncertain", "reported", "non_idempotent", "allow"},
		{"denied", "amount=5", "failed", "", "non_idempotent", "deny"},
	} {
		args := []string{c.action, "--key", "key-" + c.action}
		if c.input != "" {
			args = append(args, "--input", c.input)
		}
		cmdRun(args)
		run := onlyRun(t, c.action)
		for _, format := range []string{"standalone", "in-toto"} {
			file := filepath.Join(dir, c.action+"-"+format+".json")
			if code, _, errOut := cli("export", "--run", run.ID, "--format", format, "--out", file); code != 0 {
				t.Fatalf("%s: export: %s", c.action, errOut)
			}
			code, out, errOut := cli("verify", file, "--key", pin)
			var r struct {
				OK, Trusted      bool
				Finality, Format string
			}
			if err := json.Unmarshal([]byte(out), &r); err != nil || code != 0 || !r.OK || !r.Trusted || r.Finality != c.finality || r.Format != format {
				t.Errorf("%s: %d %s %s", c.action, code, out, errOut)
			}
			if code, _, _ := cli("verify", file); code != 3 {
				t.Errorf("%s: without a pin: exit %d", c.action, code)
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if format == "standalone" {
				for _, want := range []string{`"effect_class": "` + c.class + `"`, `"decision": "` + c.decision + `"`} {
					if !strings.Contains(string(raw), want) {
						t.Errorf("%s: no %s in\n%s", c.action, want, raw)
					}
				}
				if c.assurance != "" && !strings.Contains(string(raw), `"assurance": "`+c.assurance+`"`) || strings.Contains(string(raw), "RAW-ARGUMENT") || strings.Contains(string(raw), "TOP-SECRET") {
					t.Errorf("%s:\n%s", c.action, raw)
				}
			}
			if nodeErr == nil {
				got, err := exec.Command(node, "../../tools/execution-witness-verify.mjs", file, "--key", pin).Output()
				if err != nil || string(got) != out {
					t.Errorf("%s: Node says %s (%v), Go says %s", c.action, got, err, out)
				}
			}
		}
	}
	if nodeErr != nil {
		t.Log("node is not installed: its verifier did not run here")
	}
}

func TestWitnessExportRefusals(t *testing.T) {
	dir, cli := witnessWorld(t)
	refused := func(why string, args ...string) {
		t.Helper()
		if code, out, errOut := cli(append([]string{"export"}, args...)...); code != 1 || out != "" || !strings.Contains(errOut, why) {
			t.Errorf("%v: %d %s %s, want %q", args, code, out, errOut, why)
		}
	}
	cmdRun([]string{"gated", "--key", "g"})
	refused("no outcome", "--run", onlyRun(t, "gated").ID)
	refused("", "--run", "run_missing")
	refused("no such app or session", "--session", "0123456789abcdef")

	// The row says more than the signed events do.
	forge := func(action, state, disposition string) string {
		t.Helper()
		db, err := sql.Open("sqlite", filepath.Join(dir, ".seigo", store.DBFilename))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		run := onlyRun(t, action)
		if _, err := db.Exec("UPDATE runs SET state = ?, reconciliation_disposition = ? WHERE id = ?", state, disposition, run.ID); err != nil {
			t.Fatal(err)
		}
		return run.ID
	}
	cmdRun([]string{"lied", "--key", "l"})
	refused("do not show", "--run", forge("lied", store.StateVerified, ""))
	refused("do not show", "--run", forge("lied", store.StateReconciled, store.DispositionSucceeded))
	cmdRun([]string{"plain", "--key", "p"})
	refused("do not show", "--run", forge("plain", store.StateFailed, ""))

	cmdRun([]string{"checked", "--key", "c"})
	db, err := sql.Open("sqlite", filepath.Join(dir, ".seigo", store.DBFilename))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE runs SET input_hash = ? WHERE action_name = 'checked'", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	refused("not those that were admitted", "--run", onlyRun(t, "checked").ID)

	// A person decided about the uncertain run, and the witness says so.
	id := forge("lied", store.StateUncertain, "")
	if code := cmdReconcile([]string{id, "--disposition", "failed", "--reason", "too early"}); code != 1 {
		t.Fatalf("a request that may still arrive was called absent: %d", code)
	}
	if _, err := db.Exec("UPDATE runs SET updated_at = '2020-01-01T00:00:00Z' WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	if code := cmdReconcile([]string{id, "--disposition", "failed", "--reason", "looked"}); code != 0 {
		t.Fatalf("reconcile: %d", code)
	}
	code, out, errOut := cli("export", "--run", id)
	if code != 0 || !strings.Contains(out, `"finality": "reconciled_absent"`) || strings.Contains(out, "looked") {
		t.Errorf("%d %s %s", code, out, errOut)
	}

	for _, args := range [][]string{{}, {"export"}, {"export", "--run", id, "--format", "pdf"}, {"verify"}, {"verify", "a", "b"}, {"verify", "a", "--key", "x"},
		{"verify", filepath.Join(dir, "missing")}, {"sign"}} {
		if code, _, _ := cli(args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	// A pin must be the key that its ID names.
	_, pin, _ := cli("key")
	pin = strings.TrimSpace(pin)
	flip := map[bool]string{true: "1", false: "0"}[pin[7] == '0']
	if code, _, _ := cli("verify", "x", "--key", pin[:7]+flip+pin[8:]); code != 2 {
		t.Errorf("took a key under another ID: %d", code)
	}
}
