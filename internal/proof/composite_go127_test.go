//go:build go1.27

package proof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// The published vector: the key pair, and both signatures, with and without a
// context.
func TestCompositeKnownAnswer(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc10073_mldsa65_ed25519.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		M            []byte `json:"m"`
		Ctx          []byte `json:"ctx"`
		PK           []byte `json:"pk"`
		SK           []byte `json:"sk"`
		S            []byte `json:"s"`
		SWithContext []byte `json:"sWithContext"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for ctx, sig := range map[string][]byte{"": v.S, string(v.Ctx): v.SWithContext} {
		s, err := newCompositeSigner(v.SK, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(s.PublicKey(), v.PK) {
			t.Error("another public key")
		}
		check, err := newCompositeVerifier(v.PK, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := check.Verify(v.M, sig); err != nil {
			t.Errorf("context %q: %v", ctx, err)
		}
		// Ed25519 is deterministic, so its half has to be the published one.
		own, err := s.Sign(t.Context(), v.M)
		if err != nil || !bytes.Equal(own[mldsa.MLDSA65SignatureSize:], sig[mldsa.MLDSA65SignatureSize:]) {
			t.Errorf("context %q: another Ed25519 half, %v", ctx, err)
		}
		if err := check.Verify(v.M, own); err != nil {
			t.Error(err)
		}
	}
}

func composite(t *testing.T) (*Identity, *compositeSigner) {
	t.Helper()
	s, seed, err := GenerateComposite()
	if err != nil || len(seed) != CompositeSeedSize {
		t.Fatal(err)
	}
	id, err := NewIdentity(s)
	if err != nil {
		t.Fatal(err)
	}
	return id, s.(*compositeSigner)
}

// Neither half stands alone, in either direction.
func TestCompositeIsNotSeparable(t *testing.T) {
	id, key := composite(t)
	m, n := []byte("message"), mldsa.MLDSA65SignatureSize
	v, err := id.Verifier()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := id.Sign(m)
	if err != nil {
		t.Fatal(err)
	}
	_, other := composite(t)
	foreign, err := other.Sign(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	flip := func(i int) []byte {
		out := bytes.Clone(sig)
		out[i] ^= 1
		return out
	}
	for name, bad := range map[string][]byte{
		"ML-DSA alone":           sig[:n],
		"Ed25519 alone":          sig[n:],
		"empty Ed25519 half":     append(bytes.Clone(sig[:n]), make([]byte, ed25519.SignatureSize)...),
		"empty ML-DSA half":      append(make([]byte, n), sig[n:]...),
		"ML-DSA half changed":    flip(0),
		"Ed25519 half changed":   flip(n),
		"last byte changed":      flip(len(sig) - 1),
		"one byte more":          append(bytes.Clone(sig), 0),
		"ML-DSA of another key":  append(bytes.Clone(foreign[:n]), sig[n:]...),
		"Ed25519 of another key": append(bytes.Clone(sig[:n]), foreign[n:]...),
		"halves the other way":   append(bytes.Clone(sig[n:]), sig[:n]...),
		"Ed25519 of the message": append(bytes.Clone(sig[:n]), ed25519.Sign(key.ed, m)...),
		"nothing":                nil,
	} {
		if v.Verify(m, bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if v.Verify([]byte("massage"), sig) == nil {
		t.Error("another message")
	}
	// Stripped to one scheme, the signature is none of the message.
	pub := key.ed.Public().(ed25519.PublicKey)
	if ed25519.Verify(pub, m, sig[n:]) || mldsa.Verify(key.ml.PublicKey(), m, sig[:n], nil) == nil {
		t.Error("a half verifies alone")
	}
	// Nor does ML-DSA verify without the label as its context.
	if mldsa.Verify(key.ml.PublicKey(), compositeMessage(m, compositeContext), sig[:n], nil) == nil {
		t.Error("the ML-DSA half verifies in another context")
	}
}

// A signature for another application, or for one without a context, is not ours.
func TestCompositeContext(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, CompositeSeedSize)
	ours, err := NewCompositeSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(AlgComposite, ours.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []string{"", "seigo.proof.v2", compositeContext + "\x00"} {
		s, err := newCompositeSigner(seed, ctx)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := s.Sign(t.Context(), []byte("m"))
		if err != nil {
			t.Fatal(err)
		}
		if v.Verify([]byte("m"), sig) == nil {
			t.Errorf("context %q", ctx)
		}
	}
	if _, err := newCompositeSigner(seed, strings.Repeat("x", 256)); err == nil {
		t.Error("a context of 256 bytes")
	}
}

// Events, roots and the anchor log take the composite key, and a history can go from
// Ed25519 to it. Execution witnesses of version 1 cannot.
func TestCompositeIdentity(t *testing.T) {
	id, _ := composite(t)
	if !strings.HasPrefix(id.KeyID, AlgComposite+":") || len(id.KeyID) != len(AlgComposite)+65 {
		t.Errorf("key ID %s", id.KeyID)
	}
	old := open(t, t.TempDir(), nil)
	h, err := KeyHistory{}.With(old, noon)
	if err != nil {
		t.Fatal(err)
	}
	if h, err = h.With(id, noon.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	b := Bundle{SchemaVersion: SchemaVersion, Run: RunSummary{RunID: "r", ActionName: "a", IdempotencyKey: "k"}, KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM}
	for i, signer := range []*Identity{old, id, id} {
		ev, err := signer.SignEvent(Event{Seq: i + 1, RunID: "r", ActionName: "a", IdempotencyKey: "k", TimestampUTC: "2026-12-24T12:00:00Z", PreviousEventHash: b.RootHash})
		if err != nil {
			t.Fatal(err)
		}
		b.Events, b.RootHash = append(b.Events, ev), ev.EventHash
	}
	ring, err := h.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.VerifyBundle(b, nil); err != nil {
		t.Error(err)
	}
	att, err := BuildMerkleAttestation(id, b, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyMerkleAttestation(b, att, ring, nil); err != nil {
		t.Error(err)
	}
	// The key ID says the algorithm, so an Ed25519 key cannot stand in for it.
	b.Events[1].KeyID = old.KeyID
	if _, err := ring.VerifyBundle(b, nil); err == nil {
		t.Error("a downgraded event was accepted")
	}
	if _, err := SignEd25519(id.Key(), []byte("m")); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("a fixed format: %v", err)
	}
}
