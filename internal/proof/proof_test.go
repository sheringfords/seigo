package proof_test

import (
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

func buildSignedBundle(t *testing.T) proof.Bundle {
	t.Helper()
	id, created, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil || !created {
		t.Fatalf("LoadOrCreateIdentity: err=%v created=%v", err, created)
	}

	ev1, err := id.SignEvent(proof.Event{
		Seq:               1,
		RunID:             "run_abc123",
		ActionName:        "migrate.database",
		IdempotencyKey:    "mig-1",
		EventType:         proof.EventAuthorized,
		TimestampUTC:      "2026-12-19T00:00:00.000000Z",
		Actor:             "alice",
		Summary:           "Authorized migrate.database",
		PreviousEventHash: "",
	})
	if err != nil {
		t.Fatalf("SignEvent 1: %v", err)
	}

	ev2, err := id.SignEvent(proof.Event{
		Seq:               2,
		RunID:             "run_abc123",
		ActionName:        "migrate.database",
		IdempotencyKey:    "mig-1",
		EventType:         proof.EventDispatched,
		TimestampUTC:      "2026-12-19T00:00:01.000000Z",
		Actor:             "alice",
		Summary:           "Dispatched migration",
		PreviousEventHash: ev1.EventHash,
	})
	if err != nil {
		t.Fatalf("SignEvent 2: %v", err)
	}

	return proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		GeneratedAt:   "2026-12-19T00:00:02.000000Z",
		Run: proof.RunSummary{
			RunID:          "run_abc123",
			ActionName:     "migrate.database",
			IdempotencyKey: "mig-1",
			State:          "VERIFIED",
		},
		KeyID:        id.KeyID,
		PublicKeyPEM: id.PublicPEM,
		RootHash:     ev2.EventHash,
		Claims: proof.ClaimBoundary{
			Authorized:          "Authorized",
			Dispatched:          "Dispatched",
			ExternalWorldNotice: "Signatures prove Seigo log integrity, not external-world truth.",
		},
		Events: []proof.Event{ev1, ev2},
	}
}

func TestVerifyBundleAndTamperRejection(t *testing.T) {
	valid := buildSignedBundle(t)

	res, err := proof.VerifyBundle(valid)
	if err != nil || !res.Valid || res.EventsVerified != 2 {
		t.Fatalf("expected valid bundle with 2 events, got res=%+v err=%v", res, err)
	}

	// 1. Tamper with event summary.
	tamperedSummary := buildSignedBundle(t)
	tamperedSummary.Events[0].Summary = "Authorized deploy.staging"
	if _, err := proof.VerifyBundle(tamperedSummary); err == nil {
		t.Fatal("expected tampered summary to fail verification")
	}

	// 2. Tamper with signature bytes.
	tamperedSig := buildSignedBundle(t)
	tamperedSig.Events[1].Signature = "AAAA" + tamperedSig.Events[1].Signature[4:]
	if _, err := proof.VerifyBundle(tamperedSig); err == nil {
		t.Fatal("expected tampered signature to fail verification")
	}

	// 3. Break hash chain.
	brokenChain := buildSignedBundle(t)
	brokenChain.Events[1].PreviousEventHash = "deadbeef"
	if _, err := proof.VerifyBundle(brokenChain); err == nil {
		t.Fatal("expected broken hash chain to fail verification")
	}

	// 4. Swap public key.
	otherID, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatalf("other identity: %v", err)
	}
	swappedKey := buildSignedBundle(t)
	swappedKey.PublicKeyPEM = otherID.PublicPEM
	if _, err := proof.VerifyBundle(swappedKey); err == nil {
		t.Fatal("expected swapped public key to fail verification")
	}

	// 5. Markdown PR Proof Card contains key sections.
	md := proof.FormatMarkdown(valid)
	for _, want := range []string{"Seigo Proof Card", "run_abc123", "Claim Boundary", "Signed Event Log", "seigo verify"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}
