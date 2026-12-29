package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

func TestMerkleAttestationFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: "run_c", ActionName: "a", IdempotencyKey: "k"}, KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM}
	prev := ""
	for i := 1; i <= 5; i++ {
		ev, err := id.SignEvent(proof.Event{Seq: i, RunID: "run_c", ActionName: "a", IdempotencyKey: "k", EventType: proof.EventAuthorized, TimestampUTC: "2026-12-19T00:00:00.000000Z", PreviousEventHash: prev})
		if err != nil {
			t.Fatal(err)
		}
		b.Events, prev = append(b.Events, ev), ev.EventHash
	}
	b.RootHash = prev
	path := filepath.Join(dir, "merkle.json")
	if err := writeMerkleAttestation(id, b, 2, path); err != nil {
		t.Fatal(err)
	}
	keys := proof.TrustEd25519(id.PublicKey)
	chain, err := verifyMerkleAttestationFile(b, path, "", keys, nil)
	if err != nil || chain.Epochs != 3 {
		t.Fatalf("verify: %+v %v", chain, err)
	}
	if _, err := verifyMerkleAttestationFile(b, path, chain.Head, keys, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMerkleAttestationFile(b, path, "00", keys, nil); !errors.Is(err, proof.ErrMerkle) {
		t.Fatalf("wrong head accepted: %v", err)
	}
	// The key inside the bundle is not a reason to trust it.
	if _, err := verifyMerkleAttestationFile(b, path, "", nil, nil); err == nil {
		t.Fatal("verified without a trusted key")
	}
	file := filepath.Join(dir, "proof.json")
	text, err := proof.FormatJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[int][]string{
		0: {file, "--merkle", path, "--key", filepath.Join(dir, proof.PublicKeyFilename)},
		2: {file, "--merkle", path},
	} {
		if got := cmdVerify(args); got != want {
			t.Errorf("verify %v: exit %d, want %d", args[1:], got, want)
		}
	}
}

func TestVerifyMerkleHeadNeedsAttestation(t *testing.T) {
	if got := cmdVerify([]string{filepath.Join(t.TempDir(), "proof.json"), "--merkle-head", "00"}); got != 2 {
		t.Fatalf("exit %d, want 2 (usage error)", got)
	}
}
