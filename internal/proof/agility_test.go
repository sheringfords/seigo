package proof_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// remote is a signer outside of Seigo: it shows a public key and signs, and it has no
// file and no private key that Seigo can see.
type remote struct {
	sign      func(ctx context.Context, m []byte) ([]byte, error)
	public    []byte
	algorithm string
}

func (r remote) Algorithm() string                                  { return r.algorithm }
func (r remote) PublicKey() []byte                                  { return r.public }
func (r remote) Sign(ctx context.Context, m []byte) ([]byte, error) { return r.sign(ctx, m) }
func ed25519Remote(key ed25519.PrivateKey) remote {
	return remote{func(_ context.Context, m []byte) ([]byte, error) { return ed25519.Sign(key, m), nil },
		key.Public().(ed25519.PublicKey), proof.AlgEd25519}
}

// chain signs a run of n events, each with the key that keyOf returns.
func chain(t testing.TB, run string, n int, keyOf func(seq int) *proof.Identity) proof.Bundle {
	t.Helper()
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: run, ActionName: "a", IdempotencyKey: "k-" + run}}
	for seq := 1; seq <= n; seq++ {
		id := keyOf(seq)
		ev, err := id.SignEvent(proof.Event{Seq: seq, RunID: run, ActionName: "a", IdempotencyKey: "k-" + run, EventType: proof.EventAuthorized,
			TimestampUTC: time.Date(2026, 1, seq, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), PreviousEventHash: b.RootHash})
		if err != nil {
			t.Fatal(err)
		}
		b.Events, b.RootHash, b.KeyID, b.PublicKeyPEM = append(b.Events, ev), ev.EventHash, id.KeyID, id.PublicPEM
	}
	return b
}

func always(id *proof.Identity) func(int) *proof.Identity {
	return func(int) *proof.Identity { return id }
}

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte(strings.Repeat(string(b), ed25519.SeedSize)))
}

func remoteIdentity(t testing.TB, b byte) *proof.Identity {
	t.Helper()
	id, err := proof.NewIdentity(ed25519Remote(seedKey(b)))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// What a signer without a file signs verifies like what the key file signs, and is
// the same bytes.
func TestExternalSigner(t *testing.T) {
	id := remoteIdentity(t, 'r')
	if len(id.PrivateKey) != 0 {
		t.Fatal("the identity has a private key")
	}
	b := chain(t, "run", 5, always(id))
	if _, err := proof.VerifyBundle(b); err != nil {
		t.Fatal(err)
	}
	local := &proof.Identity{PrivateKey: seedKey('r'), PublicKey: id.PublicKey, KeyID: id.KeyID, PublicPEM: id.PublicPEM}
	if same := chain(t, "run", 5, always(local)); !slices.EqualFunc(b.Events, same.Events, func(x, y proof.Event) bool { return x.Signature == y.Signature }) {
		t.Error("the signer and the key file sign differently")
	}
	keys := proof.TrustEd25519(id.PublicKey)
	att, err := proof.BuildMerkleAttestation(id, b, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.VerifyMerkleAttestation(b, att, keys, nil); err != nil {
		t.Error(err)
	}
	if sig, err := proof.SignEd25519(id.Key(), []byte("m")); err != nil || !ed25519.Verify(id.PublicKey, []byte("m"), sig) {
		t.Errorf("the adapter for fixed formats: %v", err)
	}
}

func TestExternalSignerFailures(t *testing.T) {
	good := ed25519Remote(seedKey('r'))
	down := errors.New("the KMS is down")
	for name, sign := range map[string]func(context.Context, []byte) ([]byte, error){
		"error":        func(context.Context, []byte) ([]byte, error) { return nil, down },
		"other key":    ed25519Remote(seedKey('x')).sign,
		"no signature": func(context.Context, []byte) ([]byte, error) { return nil, nil },
	} {
		bad := good
		bad.sign = sign
		id, err := proof.NewIdentity(bad)
		if err != nil {
			t.Fatal(err)
		}
		if ev, err := id.SignEvent(proof.Event{Seq: 1}); !errors.Is(err, proof.ErrSigner) || ev.Signature != "" {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := proof.SignEpochRoots(id, "s", [][]byte{{1}}, 1); !errors.Is(err, proof.ErrSigner) {
			t.Errorf("%s: a root: %v", name, err)
		}
		if _, err := proof.SignEpochHead(id, "s", [][]byte{{1}}); !errors.Is(err, proof.ErrSigner) {
			t.Errorf("%s: a head: %v", name, err)
		}
	}
	var deadline bool
	slow := good
	slow.sign = func(ctx context.Context, m []byte) ([]byte, error) {
		_, deadline = ctx.Deadline()
		return good.sign(ctx, m)
	}
	id, _ := proof.NewIdentity(slow)
	if _, err := id.Sign([]byte("m")); err != nil || !deadline {
		t.Errorf("a signer may take for ever: %v", err)
	}

	unknown := good
	unknown.algorithm = "rot13"
	if _, err := proof.NewIdentity(unknown); !errors.Is(err, proof.ErrAlgorithm) {
		t.Errorf("an unknown algorithm: %v", err)
	}
	short := good
	short.public = short.public[:31]
	if _, err := proof.NewIdentity(short); err == nil {
		t.Error("a short public key was accepted")
	}
	for _, id := range []*proof.Identity{nil, {}} {
		if _, err := id.Sign([]byte("m")); !errors.Is(err, proof.ErrNoSigner) {
			t.Errorf("no key: %v", err)
		}
		if _, err := proof.SignEd25519(id.Key(), []byte("m")); err == nil {
			t.Error("no key signed a fixed format")
		}
	}
}

// history makes a history of keys, one per letter.
func history(t *testing.T, letters string) (proof.KeyHistory, []*proof.Identity) {
	t.Helper()
	var h proof.KeyHistory
	var ids []*proof.Identity
	for i := range len(letters) {
		id := remoteIdentity(t, letters[i])
		v, err := id.Verifier()
		if err != nil {
			t.Fatal(err)
		}
		if h, err = h.Add(v, id.PublicKey, time.Date(2026, 1, 1+10*i, 0, 0, 0, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return h, ids
}

func ringOf(t *testing.T, h proof.KeyHistory) *proof.Keyring {
	t.Helper()
	r, err := h.Keyring()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The keys of a history follow each other. An old key that signs after a new one is
// somebody who kept it.
func TestKeyVersionsDoNotGoBack(t *testing.T) {
	h, ids := history(t, "ab")
	ring := ringOf(t, h)
	turn := func(seq int) *proof.Identity { return ids[min(seq/3, 1)] }
	if _, err := ring.VerifyBundle(chain(t, "run", 4, turn), nil); err != nil {
		t.Errorf("a run over a change of the key: %v", err)
	}
	back := func(seq int) *proof.Identity { return ids[seq%2] }
	if _, err := ring.VerifyBundle(chain(t, "run", 4, back), nil); err == nil {
		t.Error("the old key signed after the new one")
	}
	if _, err := ring.VerifyBundle(chain(t, "run", 2, always(remoteIdentity(t, 'x'))), nil); !errors.Is(err, proof.ErrUntrustedKey) {
		t.Errorf("a key that is not in the history: %v", err)
	}
	var none *proof.Keyring
	if _, err := none.VerifyBundle(chain(t, "run", 1, always(ids[0])), nil); err == nil {
		t.Error("no keys verified a bundle")
	}
}

func TestKeyHistoryIsChecked(t *testing.T) {
	good, _ := history(t, "abc")
	edit := func(f func(k []proof.KeyRecord)) proof.KeyHistory {
		h := good
		h.Keys = slices.Clone(good.Keys)
		f(h.Keys)
		return h
	}
	for name, h := range map[string]proof.KeyHistory{
		"empty":        {Schema: proof.KeyHistorySchema},
		"other schema": {Schema: "x", Keys: good.Keys},
		"version":      edit(func(k []proof.KeyRecord) { k[1].Version = 5 }),
		"key ID":       edit(func(k []proof.KeyRecord) { k[1].KeyID = k[0].KeyID }),
		"public key":   edit(func(k []proof.KeyRecord) { k[1].PublicKey = k[0].PublicKey }),
		"twice":        edit(func(k []proof.KeyRecord) { v := k[1].Version; k[1] = k[0]; k[1].Version = v }),
		"algorithm":    edit(func(k []proof.KeyRecord) { k[1].Algorithm = "none" }),
		"two in use":   edit(func(k []proof.KeyRecord) { k[1].RetiredAt = "" }),
		"none in use":  edit(func(k []proof.KeyRecord) { k[2].RetiredAt = k[1].RetiredAt }),
		"time":         edit(func(k []proof.KeyRecord) { k[1].CompromisedAt = "yesterday" }),
		"lone checkpoint": edit(func(k []proof.KeyRecord) {
			k[1].Checkpoint = &proof.Checkpoint{Scope: "s", Epoch: 1, Digest: strings.Repeat("0", 64)}
		}),
	} {
		if _, err := h.Keyring(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := proof.ParseKeyHistory([]byte(`{"schema":"seigo.key-history.v1","keys":[],"trust_all":true}`)); err == nil {
		t.Error("an unknown field was accepted")
	}

	at := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	marked, err := good.Compromised(good.Keys[0].KeyID, at, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := marked.Compromised(good.Keys[0].KeyID, at.Add(time.Hour), nil); err == nil {
		t.Error("a mark moved forward")
	}
	if _, err := marked.Compromised(good.Keys[0].KeyID, at.Add(-time.Hour), nil); err != nil {
		t.Errorf("a mark cannot move back: %v", err)
	}
	if _, err := good.Compromised("ed25519:0", at, nil); err == nil {
		t.Error("a key that is not in the history was marked")
	}
	if keys := marked.SafeKeys(); len(keys) != 2 || keys[good.Keys[0].KeyID] != nil {
		t.Errorf("safe keys: %v", keys)
	}
}
