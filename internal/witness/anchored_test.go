package witness

import (
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// signedRun signs a run with these event types.
func signedRun(t *testing.T, id *proof.Identity, types ...string) proof.Bundle {
	t.Helper()
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: "run-1", ActionName: "deploy", IdempotencyKey: "k"}, KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM}
	for i, typ := range types {
		ev, err := id.SignEvent(proof.Event{Seq: i + 1, RunID: "run-1", ActionName: "deploy", IdempotencyKey: "k", EventType: typ,
			TimestampUTC: time.Date(2026, 12, 24, 12, i, 0, 0, time.UTC).Format("2006-01-02T15:04:05.000000Z"), PreviousEventHash: b.RootHash})
		if err != nil {
			t.Fatal(err)
		}
		b.Events, b.RootHash = append(b.Events, ev), ev.EventHash
	}
	return b
}

func exportOf(t *testing.T, id *proof.Identity, b proof.Bundle, state string) []byte {
	t.Helper()
	raw, err := Export{Identity: id, Config: &config.Config{}, Now: time.Now()}.Run(
		store.RunRecord{ID: "run-1", ActionName: "deploy", IdempotencyKey: "k", InputHash: strings.Repeat("a", 64), State: state}, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// anchorOf makes the anchor log of a store with one run.
func anchorOf(t *testing.T, id *proof.Identity, b proof.Bundle) ([]proof.AnchorRecord, proof.AnchorProof) {
	t.Helper()
	var leaves [][]byte
	for _, ev := range b.Events {
		h, _ := hex.DecodeString(ev.EventHash)
		leaves = append(leaves, h)
	}
	root, err := proof.NextEpochRoot(id, "store:1", nil, leaves)
	if err != nil {
		t.Fatal(err)
	}
	p := proof.AnchorProof{Schema: proof.AnchorProofSchema, Scope: "store:1"}
	for i := range leaves {
		inc, err := proof.ProveAnchored(1, leaves, i)
		if err != nil {
			t.Fatal(err)
		}
		p.Inclusions = append(p.Inclusions, inc)
	}
	return []proof.AnchorRecord{{Schema: proof.AnchorSchema, Root: root, AnchoredAt: "2026-12-24T13:00:00Z"}}, p
}

// The run failed, and that was anchored. Later somebody with the signing key and the
// database makes a history in which it succeeded. All that they make verifies with
// the pinned key. Against the anchored root it does not, and no server is needed.
func TestOfflineWitnessRejectsRewrittenHistoryAgainstAnchoredRoot(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]ed25519.PublicKey{KeyID(id.PublicKey): id.PublicKey}
	keys := proof.TrustEd25519(id.PublicKey)
	open := func(recs []proof.AnchorRecord, p proof.AnchorProof) (*proof.Anchored, error) {
		t.Helper()
		log, err := keys.VerifyAnchorLog(recs)
		if err != nil {
			return nil, err
		}
		return log.VerifyProof(p)
	}

	genuine := signedRun(t, id, proof.EventAdmitted, proof.EventDispatched, proof.EventFailed)
	recs, p := anchorOf(t, id, genuine)
	in, err := open(recs, p)
	if err != nil {
		t.Fatal(err)
	}
	honest := exportOf(t, id, genuine, store.StateFailed)
	wrapped, err := InToto(id.Key(), honest)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range [][]byte{honest, wrapped} {
		if r, epoch, err := VerifyAnchored(file, pins, genuine, keys, in); err != nil || epoch != 1 || r.Finality != Failed {
			t.Fatalf("the honest witness: %+v %v", r, err)
		}
	}

	rewritten := signedRun(t, id, proof.EventAdmitted, proof.EventDispatched, proof.EventTargetReported)
	lie := exportOf(t, id, rewritten, store.StateReported)
	if r, err := Verify(lie, pins); err != nil || !r.Trusted || r.Finality != Confirmed {
		t.Fatalf("control: the key makes a witness that verifies alone: %+v %v", r, err)
	}
	if _, err := keys.VerifyBundle(rewritten, in); err != nil {
		t.Fatalf("control: the events verify alone: %v", err)
	}
	refuse := func(what string, file []byte, b proof.Bundle, in *proof.Anchored) {
		t.Helper()
		if r, _, err := VerifyAnchored(file, pins, b, keys, in); err == nil {
			t.Errorf("%s: %+v", what, r)
		}
	}
	refuse("a rewritten history", lie, rewritten, in)
	refuse("a rewritten witness beside the true events", lie, genuine, in)
	refuse("the true witness beside rewritten events", honest, rewritten, in)
	refuse("no anchor", honest, genuine, nil)

	// Proof material of the rewriter: a log of their own does not go together with
	// the one outside, and their proof does not fit that one.
	forgedLog, forgedProof := anchorOf(t, id, rewritten)
	if _, err := open(recs, forgedProof); err == nil {
		t.Error("a proof of another log")
	}
	if _, err := open(slices.Concat(recs, forgedLog), forgedProof); err == nil {
		t.Error("two roots of one epoch")
	}

	// A witness that has the true hashes beside false types.
	events := []Event{}
	for i, ev := range genuine.Events {
		events = append(events, Event{Type: rewritten.Events[i].EventType, At: ev.TimestampUTC, Detail: map[string]any{
			"source": map[string]any{"schema": "seigo.proof.v1", "type": rewritten.Events[i].EventType, "seq": ev.Seq, "hash": ev.EventHash, "key_id": ev.KeyID}}})
	}
	x := Export{Identity: id, Config: &config.Config{}, Now: time.Now()}
	mixed, err := x.issue(Draft{Finality: Confirmed, Events: events, NotClaimed: []string{"x"},
		Subject: map[string]any{"kind": "effect", "run_id": "run-1", "action": "deploy", "tool": "deploy", "target": "command", "effect_class": "pivot",
			"idempotency_key": "k", "args_digest": "sha256:" + strings.Repeat("a", 64)},
		Authorization: map[string]any{"decision": "allow", "policy_rev": "x", "policy_digest": "sha256:" + strings.Repeat("a", 64), "taint": []any{}}})
	if err != nil {
		t.Fatal(err)
	}
	refuse("true hashes beside false events", mixed, genuine, in)

	// The same types and times, of other events.
	other := genuine
	other.Events, other.RootHash = nil, ""
	for _, ev := range genuine.Events {
		ev.Summary, ev.PreviousEventHash = "another one", other.RootHash
		if ev, err = id.SignEvent(ev); err != nil {
			t.Fatal(err)
		}
		other.Events, other.RootHash = append(other.Events, ev), ev.EventHash
	}
	refuse("other events that look alike", exportOf(t, id, other, store.StateFailed), genuine, in)

	strange := map[string]ed25519.PublicKey{}
	if _, _, err := VerifyAnchored(honest, strange, genuine, keys, in); err == nil {
		t.Error("a witness of a key that is not pinned")
	}
}

// Version 1 takes a key that is not in a file, and no other algorithm.
func TestIssueWithAnExternalSigner(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	remote, err := proof.NewIdentity(proof.Ed25519Signer(id.PrivateKey))
	if err != nil || len(remote.PrivateKey) != 0 {
		t.Fatal(err)
	}
	b := signedRun(t, remote, proof.EventAdmitted, proof.EventDispatched, proof.EventFailed)
	raw := exportOf(t, remote, b, store.StateFailed)
	if r, err := Verify(raw, map[string]ed25519.PublicKey{KeyID(id.PublicKey): id.PublicKey}); err != nil || !r.Trusted {
		t.Errorf("%+v %v", r, err)
	}
	if _, err := Issue(nil, Draft{}); err == nil {
		t.Error("no key")
	}
}
