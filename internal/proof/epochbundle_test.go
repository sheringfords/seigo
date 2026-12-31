package proof_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

// bundleOf returns a signed bundle with one epoch for each run.
func bundleOf(t testing.TB, id *proof.Identity, runs ...proof.Bundle) (proof.EpochBundle, []proof.AnchorRecord) {
	t.Helper()
	recs, _ := anchored(t, runs...)
	b := proof.EpochBundle{Scope: "store:1", Runs: runs}
	for i, r := range runs {
		b.Epochs = append(b.Epochs, proof.BundledEpoch{Record: recs[i], Leaves: hashesOf(r)})
	}
	return signBundle(t, id, b), recs
}

func signBundle(t testing.TB, id *proof.Identity, b proof.EpochBundle) proof.EpochBundle {
	t.Helper()
	b, err := id.SignEpochBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEpochBundle(t *testing.T) {
	a, other := remoteIdentity(t, 'a'), remoteIdentity(t, 'x')
	keys := proof.TrustEd25519(a.PublicKey)
	one, two, three := chain(t, "one", 3, always(a)), chain(t, "two", 1, always(a)), chain(t, "three", 2, always(a))
	good, recs := bundleOf(t, a, one, two)
	log, err := keys.VerifyAnchorLog(recs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	read, err := proof.ParseEpochBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []*proof.AnchorLog{nil, log} {
		v, err := keys.VerifyEpochBundle(read, l)
		if err != nil || v.Runs != 2 || v.Events != 4 || v.First != 1 || v.Last != 2 || len(v.Digest) != 64 {
			t.Fatalf("%+v %v", v, err)
		}
	}
	for what, text := range map[string]string{
		"a field that nothing signs": strings.Replace(string(raw), `"scope"`, `"note":"x","scope"`, 1),
		"more after the end":         string(raw) + "{}",
		"no JSON":                    "x",
	} {
		if _, err := proof.ParseEpochBundle([]byte(text)); !errors.Is(err, proof.ErrEpochBundle) {
			t.Errorf("%s: %v", what, err)
		}
	}

	// refused checks that a bundle fails for its own reason, and not for its signature.
	refused := func(what, why string, l *proof.AnchorLog, signer *proof.Identity, change func(*proof.EpochBundle)) {
		t.Helper()
		b, err := proof.ParseEpochBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		change(&b)
		if signer != nil {
			schema := b.Schema
			b = signBundle(t, signer, b)
			b.Schema = schema
		}
		if _, err := keys.VerifyEpochBundle(b, l); !errors.Is(err, proof.ErrEpochBundle) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v, want %q", what, err, why)
		}
	}
	refused("another schema", "schema", log, a, func(b *proof.EpochBundle) { b.Schema = "x" })
	refused("no runs", "no epoch or no run", log, a, func(b *proof.EpochBundle) { b.Runs = nil })
	refused("no epochs", "no epoch or no run", log, a, func(b *proof.EpochBundle) { b.Epochs = nil })
	refused("another key", "key", log, other, func(*proof.EpochBundle) {})
	refused("a state that was changed", "signature", log, nil, func(b *proof.EpochBundle) { b.Runs[0].Run.State = "FAILED" })
	refused("another log", "is not of the log", log, a, func(b *proof.EpochBundle) { b.Scope = "store:2" })
	refused("epochs in another order", "is not after", log, a, func(b *proof.EpochBundle) { slices.Reverse(b.Epochs) })
	refused("an epoch twice", "is not after", log, a, func(b *proof.EpochBundle) { b.Epochs = append(b.Epochs, b.Epochs[1]) })
	refused("a forged root", "signature", log, a, func(b *proof.EpochBundle) { b.Epochs[0].Record.Root.Root = strings.Repeat("0", 64) })
	refused("a hash that is missing", "of their hashes", log, a, func(b *proof.EpochBundle) { b.Epochs[0].Leaves = b.Epochs[0].Leaves[1:] })
	refused("a hash that is no hash", "malformed", log, a, func(b *proof.EpochBundle) { b.Epochs[0].Leaves[0] = "x" })
	refused("a hash that was changed", "do not give its root", log, a, func(b *proof.EpochBundle) { b.Epochs[0].Leaves[0] = strings.Repeat("0", 64) })
	refused("a run twice", "there twice", log, a, func(b *proof.EpochBundle) { b.Runs = append(b.Runs, b.Runs[0]) })
	refused("an event that was changed", "event_hash", log, a, func(b *proof.EpochBundle) { b.Runs[0].Events[1].Summary = "x" })
	refused("a run in no epoch", "in no epoch", log, a, func(b *proof.EpochBundle) { b.Runs = append(b.Runs, three) })

	// The same epoch number with other events: signed, and never anchored.
	fork, _ := bundleOf(t, a, three)
	if _, err := keys.VerifyEpochBundle(fork, nil); err != nil {
		t.Errorf("without a log: %v", err)
	}
	if _, err := keys.VerifyEpochBundle(fork, log); !errors.Is(err, proof.ErrNotAnchored) {
		t.Errorf("an epoch that was not anchored: %v", err)
	}
	// An epoch after the end of the log.
	short, err := keys.VerifyAnchorLog(recs[:1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.VerifyEpochBundle(good, short); !errors.Is(err, proof.ErrNotAnchored) {
		t.Errorf("an epoch that is not anchored yet: %v", err)
	}
}

// Whoever does not have the key cannot make a bundle that verifies: what is accepted says
// the same as the one that was signed.
func FuzzEpochBundle(f *testing.F) {
	id := remoteIdentity(f, 'a')
	good, recs := bundleOf(f, id, chain(f, "one", 2, always(id)), chain(f, "two", 1, always(id)))
	keys := proof.TrustEd25519(id.PublicKey)
	log, err := keys.VerifyAnchorLog(recs)
	if err != nil {
		f.Fatal(err)
	}
	want, err := keys.VerifyEpochBundle(good, log)
	if err != nil {
		f.Fatal(err)
	}
	raw, err := json.Marshal(good)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte(`{"schema":"seigo.epoch-bundle.v1","epochs":[{}],"runs":[{}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := proof.ParseEpochBundle(raw)
		if err != nil {
			return
		}
		for _, l := range []*proof.AnchorLog{nil, log} {
			if v, err := keys.VerifyEpochBundle(b, l); err == nil && *v != *want {
				t.Errorf("%+v was accepted, and only %+v was signed", v, want)
			}
		}
	})
}
