package proof

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

func TestKeyRingRotationAndAuthorityIncarnationFencing(t *testing.T) {
	id1, _, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id1.AuthorityIncarnation = 1

	id2, _, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id2.AuthorityIncarnation = 2

	ev1, err := id1.SignEvent(Event{
		Seq:            1,
		RunID:          "run-rot-1",
		ActionName:     "charge",
		IdempotencyKey: "k1",
		EventType:      EventAuthorized,
		TimestampUTC:   "2026-03-01T00:00:00Z",
		Summary:        "authorized under key 1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev2, err := id2.SignEvent(Event{
		Seq:               2,
		RunID:             "run-rot-1",
		ActionName:        "charge",
		IdempotencyKey:    "k1",
		EventType:         EventTargetReported,
		TimestampUTC:      "2026-03-01T00:00:01Z",
		Summary:           "reported under rotated key 2",
		PreviousEventHash: ev1.EventHash,
	})
	if err != nil {
		t.Fatal(err)
	}

	bundle := Bundle{
		SchemaVersion:        SchemaVersion,
		Run:                  RunSummary{RunID: "run-rot-1", ActionName: "charge", IdempotencyKey: "k1"},
		KeyID:                id2.KeyID,
		AuthorityIncarnation: 2,
		RootHash:             ev2.EventHash,
		Events:               []Event{ev1, ev2},
	}

	// Historical receipt spanning key rotation verifies cleanly with both kids in the KeyRing.
	ring := KeyRing{
		Keys: map[string]ed25519.PublicKey{
			id1.KeyID: id1.PublicKey,
			id2.KeyID: id2.PublicKey,
		},
		MinAuthorityIncarnation: 1,
	}
	res, err := VerifyBundleWithKeyRing(bundle, ring)
	if err != nil || !res.Valid || res.EventsVerified != 2 {
		t.Fatalf("expected rotated-key bundle to verify, got res=%+v err=%v", res, err)
	}

	// Raising MinAuthorityIncarnation to 2 rejects ev1 (incarnation 1) fail-closed.
	ring.MinAuthorityIncarnation = 2
	if _, err := VerifyBundleWithKeyRing(bundle, ring); !errors.Is(err, ErrStaleAuthorityIncarnation) {
		t.Fatalf("expected ErrStaleAuthorityIncarnation, got %v", err)
	}
}
