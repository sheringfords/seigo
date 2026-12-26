package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// One set of commands decides about calls and shadow sessions of a server.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestChangeCommandsOnAServer(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	t.Chdir(t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	code := runDemo(ctx, io.Discard, exe, true, 0, func(d *demo, _, _ string) {
		defer stop()
		t.Setenv("SEIGO_SERVER", d.base)
		t.Setenv("SEIGO_TOKEN", d.tokens["release-manager"])
		do := func(want int, args ...string) string {
			t.Helper()
			code, out, msg := captured(t, func() int { return runCLI(args) })
			if code != want {
				t.Errorf("seigo %v: exit %d, want %d\n%s%s", args, code, want, out, msg)
			}
			return out + msg
		}
		var l change.List
		if err := json.Unmarshal([]byte(do(0, "changes", "--json")), &l); err != nil || l.Waiting != 2 {
			t.Errorf("%+v %v", l, err)
			return
		}
		if text := do(0, "changes"); !strings.HasPrefix(text, "2 changes wait for you.") || !strings.Contains(text, "* "+l.Changes[0].ID) {
			t.Errorf("%s", text)
		}
		held, session := l.Changes[0].ID, l.Changes[1].ID
		if text := do(0, "show", held); !strings.Contains(text, "nothing was sent") || !strings.Contains(text, "seigo approve "+held) || !strings.Contains(text, "amount=60000") {
			t.Errorf("%s", text)
		}
		if text := do(0, "show", session); !strings.Contains(text, "ADD COLUMN note") || !strings.Contains(text, "2 of 2 recorded requests") || !strings.Contains(text, "seigo approve "+session) {
			t.Errorf("%s", text)
		}
		do(1, "show", "run_none")
		do(2, "show")
		// The agent's own token decides nothing.
		t.Setenv("SEIGO_TOKEN", d.tokens["coder"])
		for _, args := range [][]string{{"changes"}, {"show", held}, {"approve", held}, {"deny", held}, {"approve", session}} {
			do(1, args...)
		}
		t.Setenv("SEIGO_TOKEN", d.tokens["release-manager"])
		if text := do(0, "verify", session); !strings.Contains(text, "ready to promote") {
			t.Errorf("%s", text)
		}
		// A promotion names what the steward looked at.
		terminal := approveTerminal
		defer func() { approveTerminal = terminal }()
		approveTerminal = func() io.Reader { return nil }
		if text := do(1, "approve", session); !strings.Contains(text, "--witness") {
			t.Errorf("%s", text)
		}
		if text := do(1, "shadow", "promote", session); !strings.Contains(text, "witness_required") {
			t.Errorf("%s", text)
		}
		do(1, "approve", session, "--witness", "c2ln")
		do(1, "shadow", "promote", "--witness", "c2ln", session)
		do(2, "approve", held, "--witness", "c2ln")
		do(2, "shadow", "verify", "--witness", "c2ln", session)
		var shown change.Detail
		if err := json.Unmarshal([]byte(do(0, "show", session, "--json")), &shown); err != nil || shown.Session.State != shadow.StateVerified {
			t.Errorf("%+v %v", shown.Session, err)
			return
		}
		seen := shown.Session.Witness.Signature
		approveTerminal = func() io.Reader { return strings.NewReader("no\n") }
		if text := do(1, "approve", session); !strings.Contains(text, "ADD COLUMN note") || !strings.Contains(text, seen) {
			t.Errorf("%s", text)
		}
		// It is verified again while the steward reads: what they typed is about
		// the witness that they saw.
		approveTerminal = func() io.Reader {
			return readerFunc(func(p []byte) (int, error) {
				var s shadow.Session
				if err := askAs(d.tokens["release-manager"], d.base, "/v1/shadow/sessions/"+session+"/verify", decideTimeout, http.MethodPost, nil, &s); err != nil || s.Witness.Signature == seen {
					t.Errorf("not verified again: %v", err)
				}
				return copy(p, session+"\n"), nil
			})
		}
		if text := do(1, "approve", session); !strings.Contains(text, "session_changed") {
			t.Errorf("%s", text)
		}
		approveTerminal = func() io.Reader { return strings.NewReader(session + "\n") }
		if text := do(0, "approve", session); !strings.Contains(text, "PROMOTED") {
			t.Errorf("%s", text)
		}
		do(1, "deny", session) // too late
		do(2, "deny", session, "--reason", "x")
		if text := do(0, "deny", held, "--reason", "too much"); !strings.Contains(text, "as release-manager") {
			t.Errorf("%s", text)
		}
		do(1, "approve", held)
		if text := do(0, "show", held); !strings.Contains(text, "too much") || !strings.Contains(text, "failed") {
			t.Errorf("%s", text)
		}
		if err := d.sent(2); err != nil {
			t.Error(err)
		}
		if text := do(0, "changes"); !strings.HasPrefix(text, "Nothing waits for you.") {
			t.Errorf("%s", text)
		}
		id, err := d.session(ctx)
		if err != nil {
			t.Error(err)
		}
		if text := do(0, "deny", id); !strings.Contains(text, "Production is unchanged") {
			t.Errorf("%s", text)
		}
	})
	if code != 0 {
		t.Errorf("exit %d", code)
	}
}

// The same commands work on the state directory of seigo proxy.
func TestChangeCommandsLocally(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("SEIGO_SERVER", "")
	dir := filepath.Join(t.TempDir(), "state")
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	const at = "2026-01-01T00:00:00.000000Z"
	for run, action := range map[string]string{"run_a": "mcp:bank:pay", "run_b": "deploy"} {
		if _, _, err := st.CreateRunIfNotExists(t.Context(), store.RunRecord{ID: run, ActionName: action, IdempotencyKey: run, State: store.StateAwaitingApproval, CreatedAt: at, UpdatedAt: at,
			Inputs: map[string]string{"tool": "pay\x1b[2J", "scope": "bank", "arguments": `{"amount":500}`}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.AppendEvent(t.Context(), id, proof.Event{RunID: run, ActionName: action, IdempotencyKey: run, EventType: proof.EventApprovalRequested, TimestampUTC: at, Summary: "amount > 100"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	do := func(want int, args ...string) string {
		t.Helper()
		code, out, msg := captured(t, func() int { return runCLI(args) })
		if code != want {
			t.Errorf("seigo %v: exit %d, want %d\n%s%s", args, code, want, out, msg)
		}
		if strings.Contains(out, "\x1b") {
			t.Errorf("seigo %v lets an agent draw on the terminal: %q", args, out)
		}
		return out + msg
	}
	if text := do(0, "changes", "--state", dir); !strings.Contains(text, "2 changes wait") || !strings.Contains(text, "run_a") {
		t.Errorf("%s", text)
	}
	if text := do(0, "--state", dir, "show", "run_a"); !strings.Contains(text, "amount > 100") || !strings.Contains(text, `"amount":500`) {
		t.Errorf("%s", text)
	}
	do(1, "deny", "run_b", "--state", dir) // an action, which the proxy does not hold
	if text := do(0, "deny", "run_a", "--state", dir, "--reason", "no", "--actor", "me"); !strings.Contains(text, "Nothing was sent") {
		t.Errorf("%s", text)
	}
	do(1, "deny", "run_a", "--state", dir)
	if text := do(0, "show", "run_a", "--state", dir); !strings.Contains(text, "Denied by me: no") {
		t.Errorf("%s", text)
	}
	if text := do(0, "verify", "run_a", "--state", dir); !strings.Contains(text, "EVENT SIGNATURES VERIFIED") {
		t.Errorf("%s", text)
	}
	do(1, "verify", "run_none", "--state", dir)
	do(2, "verify", "run_a", "--state", dir, "--key", filepath.Join(dir, "signing.pub"))
}

// seigo verify tells the kinds of evidence apart and takes either form of a key.
func TestVerifyAnyEvidence(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	runDemo(ctx, io.Discard, exe, true, 0, func(d *demo, _, _ string) {
		defer stop()
		pub := filepath.Join(d.dir, "state", "signing.pub")
		pin := pinOf(d.id.PublicKey)
		runs, err := d.be.ListRuns(ctx, 10)
		if err != nil {
			t.Error(err)
			return
		}
		var bundle *proof.Bundle
		for _, r := range runs {
			if r.State == store.StateReported {
				if bundle, err = engine.New(d.cfg, d.be, d.id, d.dir).BuildProof(ctx, r.ID); err != nil {
					t.Error(err)
				}
			}
		}
		proofFile, receipt := filepath.Join(d.dir, "p.json"), filepath.Join(d.dir, "r.json")
		raw, _ := json.Marshal(bundle)
		cs, _ := change.Local(ctx, d.be, 50)
		var session []byte
		for _, c := range cs.Changes {
			if c.Kind == change.KindSession && c.State == "PROMOTED" {
				found, _ := change.Find(ctx, d.be, c.ID)
				session, _ = json.Marshal(found.Session)
			}
		}
		_ = os.WriteFile(proofFile, raw, 0o600)
		_ = os.WriteFile(receipt, session, 0o600)
		witness := filepath.Join(d.dir, "refund.witness.json")
		original, _ := os.ReadFile(witness)
		forged := filepath.Join(d.dir, "forged.json")
		_ = os.WriteFile(forged, bytes.Replace(original, []byte("confirmed"), []byte("uncertain"), 1), 0o600)
		for _, c := range []struct {
			want int
			args []string
		}{
			{0, []string{proofFile}}, {0, []string{proofFile, "--key", pub}}, {0, []string{proofFile, "--key", pin}},
			{0, []string{witness, "--key", pub}}, {0, []string{witness, "--key", pin}}, {3, []string{witness}}, {1, []string{forged, "--key", pub}},
			{0, []string{receipt, "--key", pub}}, {2, []string{receipt}}, {2, []string{receipt, "--key", pin}},
			{2, []string{witness, "--merkle", proofFile}}, {2, []string{proofFile, "--key", "nonsense=x"}}, {1, []string{"./missing.json"}},
		} {
			if code, out, msg := captured(t, func() int { return cmdVerify(c.args) }); code != c.want {
				t.Errorf("verify %v: exit %d, want %d\n%s%s", c.args, code, c.want, out, msg)
			}
		}
	})
}

func TestConnectTakesTheOnlyTarget(t *testing.T) {
	t.Chdir(t.TempDir())
	if code, _, msg := captured(t, func() int { return cmdConnect(nil) }); code != 2 || !strings.Contains(msg, "--target is required") {
		t.Errorf("%d %s", code, msg)
	}
	if err := os.WriteFile("seigo.yaml", []byte(v2ForCLI), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, msg := captured(t, func() int { return cmdConnect(nil) }); code != 0 || !strings.Contains(out, "/mcp/pay") || !strings.Contains(out, "127.0.0.1:7700") {
		t.Errorf("%d %s%s", code, out, msg)
	}
}
