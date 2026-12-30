package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// seigo tx repair and resolve on real actions: a held inverse stops the
// repair with exit code 1, and the operator's answer lets it finish without
// sending that inverse again.
func TestTxRepairAndResolveCommands(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	t.Setenv("SEIGO_WORKDIR", dir)
	t.Setenv("SEIGO_DSN", "")
	yaml := "version: 1\nactions:\n"
	for _, id := range []string{"aa", "bb", "cc"} {
		yaml += "  do-" + id + ":\n    policy: { default: allow }\n    command: \"true\"\n    verify_cmd: \"true\"\n" +
			"  undo-" + id + ":\n    policy: { default: allow }\n    command: \"echo " + id + " >> undo.log\"\n    verify_cmd: \"test ! -e block-" + id + "\"\n"
	}
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "block-bb"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	do := func(want int, args ...string) {
		t.Helper()
		f := cmdTx
		if args[0] == "run" {
			f, args = cmdRun, args[1:]
		}
		if got := f(append(args, "--state", state)); got != want {
			t.Fatalf("%v: exit %d, want %d", args, got, want)
		}
	}
	do(0, "begin", "t1")
	for _, st := range [][2]string{{"aa", ""}, {"bb", "aa"}, {"cc", ""}} {
		do(0, "run", "do-"+st[0], "--key", "k-"+st[0])
		do(0, "step", "t1", "--step", st[0], "--action", "do-"+st[0], "--depends-on", st[1], "--compensate", "undo-"+st[0])
		be, err := store.Open(state)
		if err != nil {
			t.Fatal(err)
		}
		run, err := be.GetRunByIdempotencyKey(context.Background(), "k-"+st[0])
		if err != nil {
			t.Fatal(err)
		}
		_ = be.Close()
		do(0, "commit-step", "t1", "--step", st[0], "--run", run.ID)
	}
	check := func(wantLog string, want map[string]string) {
		t.Helper()
		raw, _ := os.ReadFile(filepath.Join(dir, "undo.log"))
		if got := strings.Join(strings.Fields(string(raw)), " "); got != wantLog {
			t.Fatalf("sent %q, want %q", got, wantLog)
		}
		be, err := store.Open(state)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = be.Close() }()
		id, _, err := proof.LoadOrCreateIdentity(state)
		if err != nil {
			t.Fatal(err)
		}
		s, err := tx.NewCoordinatorWithBackend(id, be).Get(t.Context(), "t1")
		if err != nil {
			t.Fatal(err)
		}
		for step, st := range want {
			if s.Steps[step].State != st {
				t.Fatalf("%s is %s, want %s", step, s.Steps[step].State, st)
			}
		}
	}

	do(2, "repair", "t1", "--step", "aa") // a reason is required
	do(0, "repair", "t1", "--step", "aa", "--plan")
	check("", map[string]string{"aa": tx.StepCommitted, "bb": tx.StepCommitted})
	do(1, "repair", "t1", "--step", "aa", "--reason", "bad")
	check("bb", map[string]string{"aa": tx.StepCommitted, "bb": tx.StepCompensationUncertain, "cc": tx.StepCommitted})
	do(2, "resolve", "t1", "--step", "bb", "--outcome", "applied")
	do(1, "resolve", "t1", "--step", "bb", "--outcome", "perhaps", "--reason", "x")
	do(1, "resolve", "t1", "--step", "bb", "--outcome", "applied", "--reason", "x", "--attempt", "comp:t1:bb:9")
	do(0, "resolve", "t1", "--step", "bb", "--outcome", "applied", "--reason", "checked the target")
	do(0, "repair", "t1", "--step", "aa", "--reason", "bad")
	check("bb aa", map[string]string{"aa": tx.StepCompensated, "bb": tx.StepCompensated, "cc": tx.StepCommitted})
	do(0, "commit", "t1")
}
