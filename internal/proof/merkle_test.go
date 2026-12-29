package proof_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
)

func leavesN(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		s := sha256.Sum256([]byte(fmt.Sprintf("leaf-%d", i)))
		out[i] = s[:]
	}
	return out
}

func TestMerkleRootKnownValues(t *testing.T) {
	// RFC 6962: the tree hash of one empty leaf is SHA-256(0x00).
	root, err := proof.BuildMerkleRoot([][]byte{{}})
	if err != nil || hex.EncodeToString(root) != "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d" {
		t.Fatalf("single empty leaf root = %x %v", root, err)
	}
	// Three leaves split 2+1: H(1 || H(1||h0||h1) || h2).
	l := leavesN(3)
	h := func(prefix byte, parts ...[]byte) []byte {
		s := sha256.New()
		s.Write([]byte{prefix})
		for _, p := range parts {
			s.Write(p)
		}
		return s.Sum(nil)
	}
	want := h(1, h(1, h(0, l[0]), h(0, l[1])), h(0, l[2]))
	if got, _ := proof.BuildMerkleRoot(l); hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Fatalf("3-leaf root %x, want %x", got, want)
	}
	if _, err := proof.BuildMerkleRoot(nil); !errors.Is(err, proof.ErrMerkle) {
		t.Fatal("empty tree must be refused")
	}
}

// Every leaf of every tree size up to 70 has a valid, logarithmic proof, and
// any change to the leaf, index or proof is rejected. (As in RFC 9162, an
// audit path alone does not bind the tree size; the signed EpochRoot does.)
func TestMerkleInclusionProofsExhaustive(t *testing.T) {
	for n := 1; n <= 70; n++ {
		l := leavesN(n)
		root, _ := proof.BuildMerkleRoot(l)
		maxLen := bits.Len(uint(n - 1))
		for i := 0; i < n; i++ {
			p, err := proof.InclusionProof(l, i)
			if err != nil {
				t.Fatal(err)
			}
			if len(p) > maxLen {
				t.Fatalf("n=%d i=%d: proof length %d > %d", n, i, len(p), maxLen)
			}
			if err := proof.VerifyInclusionProof(root, l[i], i, n, p); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			bad := append([]byte(nil), l[i]...)
			bad[0] ^= 1
			if proof.VerifyInclusionProof(root, bad, i, n, p) == nil {
				t.Fatalf("n=%d i=%d: tampered leaf accepted", n, i)
			}
			if n > 1 {
				if proof.VerifyInclusionProof(root, l[i], (i+1)%n, n, p) == nil {
					t.Fatalf("n=%d i=%d: wrong index accepted", n, i)
				}
				if len(p) > 0 {
					q := append([][]byte(nil), p...)
					q[len(q)-1] = append([]byte(nil), q[len(q)-1]...)
					q[len(q)-1][3] ^= 0x80
					if proof.VerifyInclusionProof(root, l[i], i, n, q) == nil {
						t.Fatalf("n=%d i=%d: tampered proof accepted", n, i)
					}
					if proof.VerifyInclusionProof(root, l[i], i, n, p[:len(p)-1]) == nil {
						t.Fatalf("n=%d i=%d: truncated proof accepted", n, i)
					}
				}
			}
		}
	}
}

func TestEpochRootChainDetectsTamperOmissionTruncationAndGaps(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := proof.LoadOrCreateIdentity(t.TempDir())
	l := leavesN(23)
	roots, err := proof.SignEpochRoots(id, "log", l, 5)
	if err != nil || len(roots) != 5 || roots[4].Size != 3 {
		t.Fatalf("roots: %d %v", len(roots), err)
	}
	chain, err := proof.VerifyEpochBatches(roots, l, proof.TrustEd25519(id.PublicKey), "")
	if err != nil || chain.Leaves != 23 || chain.Epochs != 5 {
		t.Fatalf("clean chain: %+v %v", chain, err)
	}
	again, _ := proof.SignEpochRoots(id, "log", l, 5)
	if again[4].Root != roots[4].Root || again[4].PrevRootHash != roots[4].PrevRootHash {
		t.Fatal("epoch roots are not deterministic")
	}

	mustFail := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, proof.ErrMerkle) {
			t.Fatalf("%s: want ErrMerkle, got %v", name, err)
		}
	}
	tampered := append([][]byte(nil), l...)
	tampered[7] = leavesN(24)[23]
	_, err = proof.VerifyEpochBatches(roots, tampered, proof.TrustEd25519(id.PublicKey), "")
	mustFail("tampered leaf", err)

	omitted := append(append([][]byte(nil), l[:7]...), l[8:]...)
	_, err = proof.VerifyEpochBatches(roots, omitted, proof.TrustEd25519(id.PublicKey), "")
	mustFail("omitted leaf", err)

	_, err = proof.VerifyEpochBatches(roots, l[:22], proof.TrustEd25519(id.PublicKey), "")
	mustFail("truncated leaves", err)

	swapped := append([][]byte(nil), l...)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	_, err = proof.VerifyEpochBatches(roots, swapped, proof.TrustEd25519(id.PublicKey), "")
	mustFail("reordered leaves", err)

	gap := append(append([]proof.EpochRoot(nil), roots[:2]...), roots[3:]...)
	_, err = proof.VerifyEpochRootChain(gap, proof.TrustEd25519(id.PublicKey), "")
	mustFail("missing middle epoch", err)

	// Dropping the last epoch leaves a valid shorter chain: only a head
	// obtained out of band, or the leaves themselves, reveal it.
	if _, err := proof.VerifyEpochRootChain(roots[:4], proof.TrustEd25519(id.PublicKey), ""); err != nil {
		t.Fatalf("prefix chain should verify on its own: %v", err)
	}
	_, err = proof.VerifyEpochRootChain(roots[:4], proof.TrustEd25519(id.PublicKey), chain.Head)
	mustFail("truncated chain against pinned head", err)
	_, err = proof.VerifyEpochBatches(roots[:4], l, proof.TrustEd25519(id.PublicKey), "")
	mustFail("truncated chain against leaves", err)

	edited := append([]proof.EpochRoot(nil), roots...)
	edited[2].Size++
	_, err = proof.VerifyEpochRootChain(edited, proof.TrustEd25519(id.PublicKey), "")
	mustFail("edited root", err)

	forged, _ := proof.SignEpochRoots(other, "log", l, 5)
	_, err = proof.VerifyEpochRootChain(forged, proof.TrustEd25519(id.PublicKey), "")
	mustFail("foreign key", err)

	// Re-signing a forked root with the right key still breaks the link.
	early := append([][]byte(nil), l...)
	early[0] = leavesN(24)[23] // differs in epoch 1, so every later link differs
	fork, _ := proof.SignEpochRoots(id, "log", early, 5)
	mixed := append(append([]proof.EpochRoot(nil), roots[:1]...), fork[1:]...)
	if _, err := proof.VerifyEpochRootChain(mixed, proof.TrustEd25519(id.PublicKey), chain.Head); err == nil {
		t.Fatal("forked chain accepted against the pinned head")
	}
	_, err = proof.VerifyEpochRootChain(mixed, proof.TrustEd25519(id.PublicKey), "")
	mustFail("forked chain (previous-root link)", err)

	// Swapping the last root's Merkle root keeps every range and link
	// intact; only the signature catches it.
	resealed := append([]proof.EpochRoot(nil), roots...)
	resealed[4].Root = roots[3].Root
	_, err = proof.VerifyEpochRootChain(resealed, proof.TrustEd25519(id.PublicKey), "")
	mustFail("unsigned root edit", err)
}

func longBundle(t *testing.T, n int) (proof.Bundle, *proof.Identity) {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: "run_m", ActionName: "a", IdempotencyKey: "k"}, KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM}
	prev := ""
	for i := 1; i <= n; i++ {
		ev, err := id.SignEvent(proof.Event{Seq: i, RunID: "run_m", ActionName: "a", IdempotencyKey: "k", EventType: proof.EventAuthorized,
			TimestampUTC: fmt.Sprintf("2026-12-19T00:00:%02d.000000Z", i), Summary: fmt.Sprint(i), PreviousEventHash: prev})
		if err != nil {
			t.Fatal(err)
		}
		b.Events = append(b.Events, ev)
		prev = ev.EventHash
	}
	b.RootHash = prev
	return b, id
}

func TestMerkleAttestationOverBundle(t *testing.T) {
	b, id := longBundle(t, 11)
	a, err := proof.BuildMerkleAttestation(id, b, 4)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := proof.VerifyMerkleAttestation(b, a, proof.TrustEd25519(id.PublicKey), nil); err != nil || c.Leaves != 11 || c.Epochs != 3 {
		t.Fatalf("verify: %+v %v", c, err)
	}
	for seq := 1; seq <= 11; seq++ {
		inc, err := proof.ProveEvent(b, a, seq)
		if err != nil {
			t.Fatal(err)
		}
		er := a.Roots[inc.Epoch-1]
		if err := proof.VerifyEventInclusion(b.Run.RunID, er, inc, proof.TrustEd25519(id.PublicKey)); err != nil {
			t.Fatalf("seq %d: %v", seq, err)
		}
		inc.EventHash = b.Events[(seq % 11)].EventHash
		if proof.VerifyEventInclusion(b.Run.RunID, er, inc, proof.TrustEd25519(id.PublicKey)) == nil {
			t.Fatalf("seq %d: inclusion of another event accepted", seq)
		}
	}

	// A truncated bundle (last event dropped, chain re-rooted) no longer
	// matches the attestation.
	short := b
	short.Events = b.Events[:10]
	short.RootHash = b.Events[9].EventHash
	if _, err := proof.VerifyMerkleAttestation(short, a, proof.TrustEd25519(id.PublicKey), nil); err == nil {
		t.Fatal("truncated bundle accepted")
	}
	// An attestation with a re-batched (non-uniform) epoch is refused.
	odd, _ := proof.BuildMerkleAttestation(id, b, 4)
	odd.BatchSize = 5
	if _, err := proof.VerifyMerkleAttestation(b, odd, proof.TrustEd25519(id.PublicKey), nil); err == nil {
		t.Fatal("batch-size mismatch accepted")
	}
	// An attestation signed by another key is refused.
	other, _, _ := proof.LoadOrCreateIdentity(t.TempDir())
	foreign, _ := proof.BuildMerkleAttestation(other, b, 4)
	if _, err := proof.VerifyMerkleAttestation(b, foreign, proof.TrustEd25519(id.PublicKey), nil); err == nil {
		t.Fatal("foreign attestation accepted")
	}
}

// One key signs the epoch roots of all runs. A valid root and inclusion of one
// run must not prove an event of another.
func TestEventInclusionIsBoundToTheRun(t *testing.T) {
	b, id := longBundle(t, 5)
	a, err := proof.BuildMerkleAttestation(id, b, 4)
	if err != nil {
		t.Fatal(err)
	}
	inc, err := proof.ProveEvent(b, a, 2)
	if err != nil {
		t.Fatal(err)
	}
	er := a.Roots[inc.Epoch-1]
	if err := proof.VerifyEventInclusion("run_m", er, inc, proof.TrustEd25519(id.PublicKey)); err != nil {
		t.Fatal(err)
	}
	for _, run := range []string{"run_other", ""} {
		if err := proof.VerifyEventInclusion(run, er, inc, proof.TrustEd25519(id.PublicKey)); err == nil {
			t.Fatalf("an epoch root of run_m proved an event of %q", run)
		}
	}
	er.Scope = "run_other"
	if err := proof.VerifyEventInclusion("run_other", er, inc, proof.TrustEd25519(id.PublicKey)); err == nil {
		t.Fatal("a root with a rewritten scope was accepted")
	}
}
