package proof_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// anchored puts each bundle into an epoch of its own, signed by its key, and returns
// the log and the proofs of all events.
func anchored(t *testing.T, bundles ...proof.Bundle) (recs []proof.AnchorRecord, p proof.AnchorProof) {
	t.Helper()
	ids := map[string]*proof.Identity{}
	for _, b := range []byte("abcx") {
		id := remoteIdentity(t, b)
		ids[id.KeyID] = id
	}
	p = proof.AnchorProof{Schema: proof.AnchorProofSchema, Scope: "store:1"}
	var prev *proof.EpochRoot
	for i, b := range bundles {
		var leaves [][]byte
		for _, ev := range b.Events {
			h, _ := hex.DecodeString(ev.EventHash)
			leaves = append(leaves, h)
		}
		root, err := proof.NextEpochRoot(ids[b.KeyID], "store:1", prev, leaves)
		if err != nil {
			t.Fatal(err)
		}
		prev = &root
		for j := range leaves {
			inc, err := proof.ProveAnchored(root.Epoch, leaves, j)
			if err != nil {
				t.Fatal(err)
			}
			p.Inclusions = append(p.Inclusions, inc)
		}
		recs = append(recs, proof.AnchorRecord{Schema: proof.AnchorSchema, Root: root, AnchoredAt: time.Date(2026, 1, 10*(i+1), 0, 0, 0, 0, time.UTC).Format(time.RFC3339)})
	}
	return recs, p
}

func hashesOf(b proof.Bundle) (out []string) {
	for _, ev := range b.Events {
		out = append(out, ev.EventHash)
	}
	return out
}

func TestAnchorLog(t *testing.T) {
	a := remoteIdentity(t, 'a')
	keys := proof.TrustEd25519(a.PublicKey)
	one, two, three := chain(t, "one", 3, always(a)), chain(t, "two", 1, always(a)), chain(t, "three", 5, always(a))
	recs, p := anchored(t, one, two, three)

	// In any order, and with copies from two places.
	mixed := []proof.AnchorRecord{recs[2], recs[0], recs[1], recs[0]}
	log, err := keys.VerifyAnchorLog(mixed)
	if err != nil || log.Len() != 3 || log.Head().Epoch != 3 {
		t.Fatalf("%+v %v", log, err)
	}
	in, err := log.VerifyProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if last, err := in.Require(slices.Concat(hashesOf(one), hashesOf(two))); err != nil || last != 2 {
		t.Errorf("epoch %d %v", last, err)
	}
	if _, err := in.Require([]string{strings.Repeat("0", 64)}); !errors.Is(err, proof.ErrNotAnchored) {
		t.Errorf("an event that is not there: %v", err)
	}
	if _, err := in.Require(nil); !errors.Is(err, proof.ErrNotAnchored) {
		t.Errorf("no events: %v", err)
	}
	if c := log.Before(time.Date(2026, 1, 25, 0, 0, 0, 0, time.UTC)); c == nil || c.Epoch != 2 {
		t.Errorf("before the 25th: %+v", c)
	}
	if c := log.Before(time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)); c != nil {
		t.Errorf("before the first: %+v", c)
	}

	resign := func(i int, edit func(*proof.EpochRoot)) []proof.AnchorRecord {
		out := slices.Clone(recs)
		edit(&out[i].Root)
		return out
	}
	stranger, _ := anchored(t, chain(t, "one", 3, always(remoteIdentity(t, 'x'))))
	for name, bad := range map[string][]proof.AnchorRecord{
		"nothing":     nil,
		"gap":         {recs[0], recs[2]},
		"no start":    recs[1:],
		"size":        resign(1, func(r *proof.EpochRoot) { r.Size = 2 }),
		"root":        resign(1, func(r *proof.EpochRoot) { r.Root = recs[0].Root.Root }),
		"signature":   resign(1, func(r *proof.EpochRoot) { r.Signature = recs[0].Root.Signature }),
		"another key": stranger,
	} {
		if _, err := keys.VerifyAnchorLog(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, edit := range map[string]func(*proof.AnchorProof){
		"other log":     func(p *proof.AnchorProof) { p.Scope = "store:2" },
		"other event":   func(p *proof.AnchorProof) { p.Inclusions[0].EventHash = p.Inclusions[1].EventHash },
		"other epoch":   func(p *proof.AnchorProof) { p.Inclusions[0].Epoch = 2 },
		"later epoch":   func(p *proof.AnchorProof) { p.Inclusions[0].Epoch = 4 },
		"no epoch":      func(p *proof.AnchorProof) { p.Inclusions[0].Epoch = 0 },
		"negative":      func(p *proof.AnchorProof) { p.Inclusions[0].Index = -1 },
		"shorter proof": func(p *proof.AnchorProof) { p.Inclusions[0].Proof = nil },
	} {
		bad := p
		bad.Inclusions = slices.Clone(p.Inclusions)
		edit(&bad)
		if _, err := log.VerifyProof(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The server shows one history to one reader and another to the other. Each is well
// signed and complete. Side by side they are proof against the server.
func TestSplitViewIsEquivocation(t *testing.T) {
	a := remoteIdentity(t, 'a')
	keys := proof.TrustEd25519(a.PublicKey)
	first := chain(t, "one", 3, always(a))
	left, _ := anchored(t, first, chain(t, "two", 2, always(a)))
	right, _ := anchored(t, first, chain(t, "other", 2, always(a)))
	for _, view := range [][]proof.AnchorRecord{left, right} {
		if _, err := keys.VerifyAnchorLog(view); err != nil {
			t.Fatal(err)
		}
	}
	for _, both := range [][]proof.AnchorRecord{slices.Concat(left, right), slices.Concat(right, left[1:])} {
		if _, err := keys.VerifyAnchorLog(both); !errors.Is(err, proof.ErrEquivocation) {
			t.Errorf("two views: %v", err)
		}
	}
	// A stranger cannot accuse the server.
	forged := left[1]
	forged.Root.Root = right[1].Root.Root
	if _, err := keys.VerifyAnchorLog(append(slices.Clone(left), forged)); err == nil || errors.Is(err, proof.ErrEquivocation) {
		t.Errorf("a root that is not signed: %v", err)
	}
}

// Somebody had key a from January 15th on. Epoch 1 was anchored before.
func TestKeyCompromiseCutoff(t *testing.T) {
	h, ids := history(t, "ab")
	old, cur := always(ids[0]), always(ids[1])
	before, between, after := chain(t, "before", 3, old), chain(t, "between", 3, old), chain(t, "after", 3, cur)
	recs, p := anchored(t, before, between, after)
	log, err := ringOf(t, h).VerifyAnchorLog(recs)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	checkpoint := log.Before(since)
	if checkpoint == nil || checkpoint.Epoch != 1 {
		t.Fatalf("checkpoint %+v", checkpoint)
	}
	marked, err := h.Compromised(ids[0].KeyID, since, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	ring := ringOf(t, marked)
	if log, err = ring.VerifyAnchorLog(recs); err != nil || log.Len() != 3 {
		t.Fatalf("a log that goes on with the new key: %v", err)
	}
	in, err := log.VerifyProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.VerifyBundle(before, in); err != nil {
		t.Errorf("a run from before: %v", err)
	}
	if _, err := ring.VerifyBundle(after, nil); err != nil {
		t.Errorf("a run of the new key: %v", err)
	}
	// The events of between say that they are from January 1st to 3rd, as a thief
	// would. The epoch shows that they came later.
	if _, err := ring.VerifyBundle(between, in); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("a backdated run: %v", err)
	}
	if _, err := ring.VerifyBundle(before, nil); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("without an anchor: %v", err)
	}
	// An event from after the theft in an epoch from before it contradicts itself.
	early, err := h.Compromised(ids[0].KeyID, time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ringOf(t, early).VerifyBundle(before, in); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("events after the cutoff: %v", err)
	}
	none, err := h.Compromised(ids[0].KeyID, since, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ringOf(t, none).VerifyBundle(before, in); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("without a checkpoint: %v", err)
	}
	// Roots that the server signs on demand have no place in the log.
	att, err := proof.BuildMerkleAttestation(ids[0], before, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.VerifyMerkleAttestation(before, att, ring, in); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("a Merkle attestation: %v", err)
	}

	// Without an epoch of the new key, the log counts up to the checkpoint only.
	if log, err := ring.VerifyAnchorLog(recs[:2]); err != nil || log.Len() != 1 {
		t.Errorf("a tail of the stolen key: %v", err)
	}
	if head, err := ring.AnchorHead(recs[:2]); err != nil || head.Epoch != 2 {
		t.Errorf("the writer goes on after %+v: %v", head, err)
	}
	// The thief makes a whole new log.
	forged, _ := anchored(t, chain(t, "forged", 3, old))
	if _, err := ring.VerifyAnchorLog(forged); err == nil {
		t.Error("a forged log was accepted")
	}
	if _, err := ringOf(t, none).VerifyAnchorLog(recs[:2]); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("a log of a stolen key without a checkpoint: %v", err)
	}
}

func TestReadAnchorLog(t *testing.T) {
	a := remoteIdentity(t, 'a')
	recs, _ := anchored(t, chain(t, "one", 1, always(a)), chain(t, "two", 1, always(a)))
	var file bytes.Buffer
	for _, r := range recs {
		line, _ := json.Marshal(r)
		file.Write(line[:40]) // a write that was cut off
		file.WriteByte('\n')
		file.Write(append(line, '\n'))
	}
	got, skipped, err := proof.ReadAnchorLog(bytes.NewReader(file.Bytes()))
	if err != nil || skipped != 2 || !slices.Equal(got, recs) {
		t.Errorf("%d records, %d skipped, %v", len(got), skipped, err)
	}
	if got, skipped, err := proof.ReadAnchorLog(bytes.NewReader(file.Bytes()[:file.Len()-9])); err != nil || skipped != 3 || len(got) != 1 {
		t.Errorf("a cut end: %d records, %d skipped, %v", len(got), skipped, err)
	}
	if _, _, err := proof.ReadAnchorLog(strings.NewReader(strings.Repeat("x", 1<<20))); err == nil {
		t.Error("a line without an end was read")
	}
}

// A checkpoint names one history. Another one, of the same length and by the same key,
// is not it.
func TestCheckpointFixesTheLog(t *testing.T) {
	h, ids := history(t, "ab")
	old := always(ids[0])
	recs, _ := anchored(t, chain(t, "one", 2, old), chain(t, "after", 2, always(ids[1])))
	forgedRun := chain(t, "forged", 2, old)
	forged, p := anchored(t, forgedRun, chain(t, "after", 2, always(ids[1])))
	log, err := ringOf(t, h).VerifyAnchorLog(recs)
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	marked, err := h.Compromised(ids[0].KeyID, since, log.Before(since))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ringOf(t, marked).VerifyAnchorLog(forged); !errors.Is(err, proof.ErrEquivocation) {
		t.Errorf("another history: %v", err)
	}
	// Verified with keys that know no checkpoint, it still admits nothing.
	log, err = ringOf(t, h).VerifyAnchorLog(forged)
	if err != nil {
		t.Fatal(err)
	}
	in, err := log.VerifyProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ringOf(t, marked).VerifyBundle(forgedRun, in); !errors.Is(err, proof.ErrKeyCompromised) {
		t.Errorf("a run of another history: %v", err)
	}
}

func TestMerkleAttestationIsOfTheBundlesKey(t *testing.T) {
	a, b := remoteIdentity(t, 'a'), remoteIdentity(t, 'b')
	run := chain(t, "run", 3, always(a))
	keys := proof.TrustEd25519(a.PublicKey, b.PublicKey)
	for id, ok := range map[*proof.Identity]bool{a: true, b: false} {
		att, err := proof.BuildMerkleAttestation(id, run, 2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proof.VerifyMerkleAttestation(run, att, keys, nil); (err == nil) != ok {
			t.Errorf("signed by %s: %v", id.KeyID, err)
		}
	}
}
