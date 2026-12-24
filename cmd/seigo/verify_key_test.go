package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

// seigo verify --key checks a bundle against the server's public key instead
// of the key inside the bundle.
func TestVerifyWithATrustedKey(t *testing.T) {
	dir, otherDir := t.TempDir(), t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := proof.LoadOrCreateIdentity(otherDir); err != nil {
		t.Fatal(err)
	}
	ev, err := id.SignEvent(proof.Event{Seq: 1, RunID: "run_c", ActionName: "a", IdempotencyKey: "k", EventType: proof.EventAuthorized, TimestampUTC: "2026-12-19T00:00:00.000000Z"})
	if err != nil {
		t.Fatal(err)
	}
	text, err := proof.FormatJSON(proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: "run_c", ActionName: "a", IdempotencyKey: "k"},
		KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM, Events: []proof.Event{ev}, RootHash: ev.EventHash})
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "proof.json")
	if err := os.WriteFile(bundle, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	own, other := filepath.Join(dir, proof.PublicKeyFilename), filepath.Join(otherDir, proof.PublicKeyFilename)
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{bundle}, 0},
		{[]string{bundle, "--key", own}, 0},
		{[]string{"--key", own, bundle}, 0},
		{[]string{"--key", other, bundle}, 1},
		{[]string{"--key", own}, 2},
		{[]string{bundle, bundle}, 2},
		{[]string{bundle, "--key", other}, 1}, // it only fits its own key
		{[]string{bundle, "--key", other, "--key", own}, 0},
		{[]string{bundle, "--key", bundle}, 2},
	} {
		if got := cmdVerify(c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
}
