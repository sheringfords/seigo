package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// write puts text into a file of the site and returns its path.
func (s *site) write(name, text string, mode os.FileMode) string {
	s.t.Helper()
	path := filepath.Join(s.dir, name)
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *site) history() proof.KeyHistory {
	s.t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.dir, ".seigo", proof.HistoryFilename))
	if err != nil {
		s.t.Fatal(err)
	}
	h, err := proof.ParseKeyHistory(raw)
	if err != nil {
		s.t.Fatal(err)
	}
	return h
}

// The runbook of a planned change and that of a stolen key, with anchors.
func TestKeyRotationAndAnchors(t *testing.T) {
	s := newSite(t)
	log := filepath.Join(t.TempDir(), "anchor.log")
	s.flags = []string{"--anchor-file", log, "--anchor-interval", "1s"}
	s.start()
	first, _ := s.pay("k-1", 1)
	held, _ := s.pay("k-held", 500)
	s.stop() // which anchors the last events

	const history = ".seigo/keys.json"
	s.seigo(0, "key", "rotate")
	s.start()
	if status, _, out := s.http("POST", "/v1/runs/"+held+"/approve", "o-token", "", "{}"); status != 200 {
		t.Fatalf("approve: %d %s", status, out)
	}
	// The server knows its own old key.
	if status, _, out := s.http("GET", "/v1/runs/"+held+"/proof?merkle=2&verify=true", "o-token", "", ""); status != 200 {
		t.Errorf("a run over the change: %d %s", status, out)
	}
	proofs := map[string]string{first: s.save(first, "proof"), held: s.save(held, "proof")}
	s.stop()
	s.seigo(0, "anchor", "check", log, "--key-history", history)
	// seigo verify knows the log and a receipt by what is in them.
	if out := s.seigo(0, "verify", log, "--key-history", history); !strings.Contains(out, "ANCHOR LOG VERIFIED") {
		t.Error(out)
	}
	s.seigo(2, "verify", log)
	s.seigo(1, "verify", log, "--key", otherKey(t))
	inclusion := map[string]string{}
	verify := func(want int, run string) {
		t.Helper()
		s.seigo(want, "verify", proofs[run], "--key-history", history, "--anchor", log, "--anchor-proof", inclusion[run])
	}
	for run, file := range proofs {
		inclusion[run] = s.write(run+".anchor.json", s.seigo(0, "anchor", "prove", run), 0o600)
		s.seigo(0, "verify", file, "--key-history", history)
		verify(0, run)
	}
	witness := s.write("held.witness.json", s.seigo(0, "witness", "export", "--run", held), 0o600)
	s.seigo(0, "verify", witness, "--key-history", history, "--anchor", log, "--anchor-proof", inclusion[held], "--bundle", proofs[held])
	s.seigo(1, "verify", witness, "--key-history", history, "--anchor", log, "--anchor-proof", inclusion[first], "--bundle", proofs[first])
	s.seigo(2, "verify", witness, "--key-history", history, "--anchor", log, "--anchor-proof", inclusion[held])
	s.seigo(2, "verify", proofs[first], "--anchor", log, "--anchor-proof", inclusion[first])
	s.seigo(2, "verify", proofs[first], "--key-history", history, "--anchor", log)
	s.seigo(1, "verify", proofs[first], "--key-history", history, "--anchor", log, "--anchor-proof", inclusion[held])

	// The first key turns out to be stolen, from after its epochs on.
	keys := s.history().Keys
	if len(keys) != 2 {
		t.Fatalf("%+v", keys)
	}
	now := time.Now().UTC().Add(time.Second).Format(time.RFC3339)
	s.seigo(1, "key", "compromised", keys[0].KeyID, "--at", "2020-01-01T00:00:00Z", "--anchor", log)
	s.seigo(0, "key", "compromised", keys[0].KeyID, "--at", now, "--anchor", log)
	s.seigo(1, "verify", proofs[first], "--key-history", history)
	verify(0, first)
	verify(0, held)
	s.seigo(0, "key", "compromised", keys[0].KeyID, "--at", "2020-01-01T00:00:00Z")
	verify(1, first)

	// The key in use is marked: nothing signs before the change.
	s.seigo(0, "key", "compromised", keys[1].KeyID, "--at", now)
	s.seigo(1, "witness", "key")
	s.seigo(0, "key", "rotate")
	s.seigo(0, "witness", "key")
	if got := s.history().Keys; len(got) != 3 || got[1].CompromisedAt == "" || got[2].RetiredAt != "" {
		t.Errorf("%+v", got)
	}
	s.start()
	s.pay("k-3", 1)
	s.stop()
	if out := s.seigo(0, "anchor", "check", log, "--key-history", history); !strings.Contains(out, "Epochs:") {
		t.Error(out)
	}
}

// otherKey returns the public key file of a server that signed nothing here.
func otherKey(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, _, err := proof.LoadOrCreateIdentity(dir); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, proof.PublicKeyFilename)
}

// One command checks each kind of evidence, and a file cannot choose a weaker check
// by what it says it is.
func TestVerifyTellsEvidenceApart(t *testing.T) {
	s := newSite(t)
	s.start()
	done, _ := s.pay("k-1", 1)
	held, _ := s.pay("k-2", 500)
	receipts, bundle := map[string]string{done: s.save(done, "receipt"), held: s.save(held, "receipt")}, s.save(done, "proof")
	s.stop()
	const own = ".seigo/signing.pub"
	for _, c := range []struct {
		want int
		says string
		args []string
	}{
		{0, `"Valid": true`, []string{receipts[done], "--key", own}},
		{0, `"Valid": true`, []string{receipts[done], "--key", own, "--require-terminal"}},
		{0, `"Terminal": false`, []string{receipts[held], "--key", own}},
		{1, "", []string{receipts[held], "--key", own, "--require-terminal"}},
		{1, "", []string{receipts[done], "--key", otherKey(t)}},
		{2, "", []string{receipts[done], "--require-terminal"}},
		{2, "", []string{bundle, "--key", own, "--require-terminal"}},
		// An ID has no receipt, so the flag is refused and not ignored.
		{0, held, []string{held}},
		{2, "", []string{held, "--require-terminal"}},
		{2, "", []string{done, "--require-terminal"}},
		{2, "", []string{"0123456789abcdef", "--require-terminal"}},
		{0, "ok ", []string{s.write("pack.yaml", testPack, 0o600)}},
		{2, "", []string{s.write("pack.yaml", testPack, 0o600), "--key", own}},
		{1, "", []string{s.write("bad.yaml", strings.Replace(testPack, "absent_when: [{pointer: /data, empty: true}]", "absent_when: []", 1), 0o600)}},
	} {
		if out := s.seigo(c.want, append([]string{"verify"}, c.args...)...); !strings.Contains(out, c.says) {
			t.Errorf("%v: no %q in\n%s", c.args, c.says, out)
		}
	}
	// One changed value, and the receipt is refused.
	raw, err := os.ReadFile(receipts[done])
	if err != nil {
		t.Fatal(err)
	}
	s.seigo(1, "verify", s.write("forged.json", strings.Replace(string(raw), done, held, 1), 0o600), "--key", own)
}

func TestEncryptedKeyOfAServer(t *testing.T) {
	s := newSite(t)
	s.start()
	s.stop()
	before := s.seigo(0, "witness", "key")
	pass := s.write("pass", "correct horse battery\n", 0o600)
	s.seigo(0, "key", "encrypt", "--passphrase-file", pass)
	s.seigo(1, "witness", "key")
	s.env = []string{"SEIGO_KEY_PASSPHRASE_FILE=" + s.write("wrong", "incorrect horse battery\n", 0o600)}
	s.seigo(1, "witness", "key")
	s.env = []string{"SEIGO_KEY_PASSPHRASE_FILE=" + s.write("open", "correct horse battery\n", 0o644)}
	s.seigo(1, "witness", "key")
	s.env = []string{"SEIGO_KEY_PASSPHRASE_FILE=" + pass}
	if after := s.seigo(0, "witness", "key"); after != before {
		t.Errorf("another key: %s %s", before, after)
	}
	s.start()
	run, _ := s.pay("k", 1)
	s.seigo(0, "verify", s.save(run, "proof"), "--key", ".seigo/signing.pub")
	s.stop()
	s.seigo(0, "key", "rotate")
	if after := s.seigo(0, "witness", "key"); after == before {
		t.Error("the same key after rotate")
	}
}

// TestSignerProgram is no test of its own: TestSignerCommand starts it as the
// operator's signer.
func TestSignerProgram(t *testing.T) {
	seed := os.Getenv("TEST_SIGNER_SEED")
	if seed == "" {
		t.Skip("this is the signer of TestSignerCommand")
	}
	for _, name := range []string{"SEIGO_OPERATOR_TOKEN", "SEIGO_SIGNER_COMMAND"} {
		if os.Getenv(name) != "" {
			fmt.Fprintln(os.Stderr, "the signer got", name)
			os.Exit(3)
		}
	}
	key := ed25519.NewKeyFromSeed([]byte(seed))
	var q struct {
		Schema, Op string
		Message    []byte
	}
	if err := json.NewDecoder(os.Stdin).Decode(&q); err != nil || q.Schema != "seigo.signer.v1" {
		os.Exit(3)
	}
	answer := map[string]any{"algorithm": "ed25519", "public_key": key.Public()}
	if q.Op == "sign" {
		answer = map[string]any{"signature": ed25519.Sign(key, q.Message)}
	}
	_ = json.NewEncoder(os.Stdout).Encode(answer)
	os.Exit(0)
}

// A server whose key is in a program of the operator, from start to evidence.
func TestSignerCommand(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := newSite(t)
	seed := func(c string) string { return "TEST_SIGNER_SEED=" + strings.Repeat(c, ed25519.SeedSize) }
	signer := s.write("signer", "#!/bin/sh\nexec '"+self+"' '-test.run=^TestSignerProgram$'\n", 0o700)
	s.env = []string{"SEIGO_SIGNER_COMMAND=" + signer, seed("a")}
	s.start()
	run, state := s.pay("k", 1)
	if state != "REPORTED_SUCCESS" {
		t.Fatalf("%s %s", run, state)
	}
	bundle := s.save(run, "proof")
	s.save(run, "receipt")
	s.stop()
	if _, err := os.Stat(filepath.Join(s.dir, ".seigo", proof.PrivateKeyFilename)); err == nil {
		t.Error("the server made a key of its own")
	}
	pin := strings.TrimSpace(s.seigo(0, "witness", "key"))
	s.seigo(0, "verify", bundle, "--key", pin)
	witness := s.write("w.json", s.seigo(0, "witness", "export", "--run", run), 0o600)
	s.seigo(0, "witness", "verify", witness, "--key", pin)

	s.seigo(0, "key", "history")
	s.env[1] = seed("b")
	s.seigo(0, "key", "rotate")
	s.seigo(0, "verify", bundle, "--key-history", ".seigo/keys.json")
	s.env[1] = seed("a")
	s.seigo(1, "witness", "key") // retired

	s.env = []string{"SEIGO_SIGNER_COMMAND=signer"}
	s.seigo(1, "witness", "key") // a relative path
	s.env = []string{"SEIGO_SIGNER_COMMAND=" + s.write("broken", "#!/bin/sh\nexit 1\n", 0o700)}
	s.seigo(1, "witness", "key")
}
