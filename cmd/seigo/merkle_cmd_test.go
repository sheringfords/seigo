package main

import (
	"errors"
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
	chain, err := verifyMerkleAttestationFile(b, path, "")
	if err != nil || chain.Epochs != 3 {
		t.Fatalf("verify: %+v %v", chain, err)
	}
	if _, err := verifyMerkleAttestationFile(b, path, chain.Head); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyMerkleAttestationFile(b, path, "00"); !errors.Is(err, proof.ErrMerkle) {
		t.Fatalf("wrong head accepted: %v", err)
	}
}

func TestVerifyMerkleHeadNeedsAttestation(t *testing.T) {
	if got := cmdVerify([]string{filepath.Join(t.TempDir(), "proof.json"), "--merkle-head", "00"}); got != 2 {
		t.Fatalf("exit %d, want 2 (usage error)", got)
	}
}
