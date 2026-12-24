package proof_test

// One corpus for both bundle verifiers. VerifyBundleWithKeys used to skip the
// checks of the run, the action, the key and the event schema.
//
// Evidence class: implementation (real Ed25519, real digests).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

// resign signs the events of b again as a chain, so that only the property
// under test is wrong with the bundle.
func resign(t *testing.T, id *proof.Identity, b *proof.Bundle, schemas ...string) {
	t.Helper()
	prev := ""
	for i := range b.Events {
		ev := &b.Events[i]
		ev.PreviousEventHash, ev.KeyID, ev.SchemaVersion = prev, id.KeyID, proof.EventSchemaVersion
		if i < len(schemas) {
			ev.SchemaVersion = schemas[i]
		}
		digest, err := proof.EventDigest(*ev)
		if err != nil {
			digest = make([]byte, 32)
		}
		ev.EventHash = hex.EncodeToString(digest)
		ev.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, digest))
		prev = ev.EventHash
	}
	b.RootHash = prev
}

func TestBothVerifiersRefuseTheSameBundles(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	trusted := map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}
	cases := map[string]struct {
		change func(*proof.Bundle)
		ok     bool
	}{
		"unchanged":               {func(*proof.Bundle) {}, true},
		"old events":              {func(b *proof.Bundle) { resign(t, id, b, "1", "1") }, true},
		"old events, then new":    {func(b *proof.Bundle) { resign(t, id, b, "1", "2") }, true},
		"new events, then old":    {func(b *proof.Bundle) { resign(t, id, b, "2", "1") }, false},
		"unknown event schema":    {func(b *proof.Bundle) { resign(t, id, b, "3", "3") }, false},
		"no event schema":         {func(b *proof.Bundle) { resign(t, id, b, "", "") }, false},
		"relabelled event schema": {func(b *proof.Bundle) { b.Events[0].SchemaVersion = "1" }, false},
		"other bundle schema":     {func(b *proof.Bundle) { b.SchemaVersion = "seigo.proof.v2" }, false},
		"run of the bundle":       {func(b *proof.Bundle) { b.Run.RunID = "run_other" }, false},
		"action of the bundle":    {func(b *proof.Bundle) { b.Run.ActionName = "other" }, false},
		"key of the bundle":       {func(b *proof.Bundle) { b.Run.IdempotencyKey = "other" }, false},
		"run of one event":        {func(b *proof.Bundle) { b.Events[1].RunID = "run_other"; resign(t, id, b) }, false},
		"action of one event":     {func(b *proof.Bundle) { b.Events[1].ActionName = "other"; resign(t, id, b) }, false},
		"idempotency key of one":  {func(b *proof.Bundle) { b.Events[1].IdempotencyKey = "other"; resign(t, id, b) }, false},
		"no run": {func(b *proof.Bundle) {
			b.Run.RunID = ""
			b.Events[0].RunID = ""
			b.Events[1].RunID = ""
			resign(t, id, b)
		}, false},
		"key ID of the bundle":       {func(b *proof.Bundle) { b.KeyID = other.KeyID }, false},
		"another key ID alone":       {func(b *proof.Bundle) { b.KeyID, b.PublicKeyPEM = other.KeyID, "" }, false},
		"no key ID":                  {func(b *proof.Bundle) { b.KeyID = "" }, false},
		"public key of the bundle":   {func(b *proof.Bundle) { b.PublicKeyPEM = other.PublicPEM }, false},
		"signed by another key":      {func(b *proof.Bundle) { resign(t, other, b) }, false},
		"signature with a line feed": {func(b *proof.Bundle) { b.Events[0].Signature += "\n" }, false},
		"root hash":                  {func(b *proof.Bundle) { b.RootHash = b.Events[0].EventHash }, false},
		"last event missing":         {func(b *proof.Bundle) { b.Events = b.Events[:1] }, false},
		"first event missing":        {func(b *proof.Bundle) { b.Events = b.Events[1:] }, false},
		"no events":                  {func(b *proof.Bundle) { b.Events = nil }, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := buildSignedBundle(t)
			b.KeyID, b.PublicKeyPEM = id.KeyID, id.PublicPEM
			resign(t, id, &b)
			c.change(&b)
			if _, err := proof.VerifyBundle(b); (err == nil) != c.ok {
				t.Errorf("VerifyBundle: %v", err)
			}
			if _, err := proof.VerifyBundleWithKeys(b, trusted); (err == nil) != c.ok {
				t.Errorf("VerifyBundleWithKeys: %v", err)
			}
		})
	}
}

// A run that was open while the signing key changed verifies with both public
// keys, and with neither alone.
func TestVerifyAcrossAKeyChange(t *testing.T) {
	b := buildSignedBundle(t)
	old, err := proof.ParsePublicKeyPEM(b.PublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ev := b.Events[1]
	if ev, err = next.SignEvent(ev); err != nil {
		t.Fatal(err)
	}
	b.Events[1], b.RootHash, b.KeyID, b.PublicKeyPEM = ev, ev.EventHash, next.KeyID, next.PublicPEM
	both := map[string]ed25519.PublicKey{proof.KeyIDFor(old): old, next.KeyID: next.PublicKey}
	if _, err := proof.VerifyBundleWithKeys(b, both); err != nil {
		t.Fatal(err)
	}
	for id, pub := range both {
		if _, err := proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{id: pub}); err == nil {
			t.Fatalf("verified with %s alone", id)
		}
	}
	if _, err := proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{proof.KeyIDFor(old): next.PublicKey, next.KeyID: next.PublicKey}); err == nil {
		t.Fatal("a trusted key under the ID of another was used")
	}
}

// The digest of an event is that of its canonical JSON behind a domain.
func TestEventDigestHasADomain(t *testing.T) {
	ev := buildSignedBundle(t).Events[0]
	if ev.SchemaVersion != "2" {
		t.Fatalf("new event of schema %q", ev.SchemaVersion)
	}
	plain := map[string]any{"schema_version": ev.SchemaVersion, "seq": ev.Seq, "run_id": ev.RunID, "action_name": ev.ActionName,
		"idempotency_key": ev.IdempotencyKey, "event_type": ev.EventType, "timestamp_utc": ev.TimestampUTC, "actor": ev.Actor,
		"summary": ev.Summary, "key_id": ev.KeyID, "previous_event_hash": ""}
	canon, err := proof.CanonicalJSON(plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(append([]byte("seigo.event.v1\x00"), canon...)); ev.EventHash != hex.EncodeToString(want[:]) {
		t.Fatal("the digest does not start with the event domain")
	}
}
