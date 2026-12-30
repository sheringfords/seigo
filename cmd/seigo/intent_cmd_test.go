package main

import (
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

const actionsForCLI = `version: 1
actions:
  pay:
    command: "true"
    policy: { default: allow }
  pay.declared:
    command: "true"
    policy: { default: allow }
    effect_identity: [order]
`

// The exit code says whether the action was done now.
func TestRunNeedsAnIntent(t *testing.T) {
	inDirWithConfig(t, actionsForCLI)
	for _, c := range []struct {
		what string
		args []string
		want int
	}{
		{"no key and nothing declared", []string{"pay", "--input", "order=o1"}, 1},
		{"a key", []string{"pay", "--input", "order=o1", "--key", "k1"}, 0},
		{"the same key", []string{"pay", "--input", "order=o1", "--key", "k1"}, 0},
		{"a declared identity", []string{"pay.declared", "--input", "order=o1"}, 0},
		{"the same again", []string{"pay.declared", "--input", "order=o1"}, 5},
	} {
		if code := cmdRun(c.args); code != c.want {
			t.Errorf("%s: exit %d, want %d", c.what, code, c.want)
		}
	}
}

// --generation keeps a decision from an attempt that nobody looked at.
func TestReconcileGeneration(t *testing.T) {
	inDirWithConfig(t, actionsForCLI)
	if code := cmdRun([]string{"pay", "--key", "k1"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	st, err := store.Open(".seigo")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	then := time.Now().Add(-time.Hour)
	at := then.UTC().Format(time.RFC3339Nano)
	if err := st.CreateRun(t.Context(), store.RunRecord{ID: "lost", ActionName: "pay", IdempotencyKey: "lost", InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.ClaimWithEvents(t.Context(), nil, store.ClaimRequest{RunID: "lost", From: store.StatePending, Owner: "one", Lasts: time.Second, Clock: then, UpdatedAt: at}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := st.TransitionRunState(t.Context(), "lost", store.StateDispatched, store.StateUncertain, "no answer", at); err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, c := range []struct {
		generation string
		want       int
		state      string
	}{{"2", 1, store.StateUncertain}, {"1", 0, store.StateReconciled}} {
		code := cmdReconcile([]string{"lost", "--disposition", "failed", "--reason", "looked", "--generation", c.generation})
		run, err := st.GetRunByID(t.Context(), "lost")
		if err != nil || code != c.want || run.State != c.state {
			t.Errorf("generation %s: exit %d, %s, %v", c.generation, code, run.State, err)
		}
	}
}
