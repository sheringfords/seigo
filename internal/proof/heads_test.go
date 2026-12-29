package proof

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func logOf(n int, prefix string) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = fmt.Appendf(nil, "%s%d", prefix, i)
	}
	return out
}

func TestMerkleTreeGrowsLikeTheWholeTree(t *testing.T) {
	leaves := logOf(300, "leaf")
	var tree MerkleTree
	if _, err := tree.Root(); err == nil {
		t.Fatal("an empty tree has a root")
	}
	for i, leaf := range leaves {
		tree.Append(leaf)
		got, err := tree.Root()
		if err != nil || tree.Size() != i+1 || !bytes.Equal(got, mth(leaves[:i+1])) {
			t.Fatalf("root of %d leaves: %x %v", i+1, got, err)
		}
		if len(tree.roots) > 9 {
			t.Fatalf("%d leaves are kept as %d hashes", i+1, len(tree.roots))
		}
	}
}

// The test vectors of the Certificate Transparency log, for a tree of 8 leaves.
func TestConsistencyProofVectors(t *testing.T) {
	var leaves [][]byte
	for _, s := range []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"} {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		leaves = append(leaves, b)
	}
	if got := hex.EncodeToString(mth(leaves)); got != "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328" {
		t.Fatalf("root %s", got)
	}
	for _, v := range []struct {
		old, size int
		want      []string
	}{
		{1, 1, nil},
		{1, 8, []string{"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7", "5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
			"6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4"}},
		{6, 8, []string{"0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a", "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
			"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7"}},
		{2, 5, []string{"5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e", "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b"}},
	} {
		p, err := ConsistencyProof(leaves[:v.size], v.old)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range p {
			got = append(got, hex.EncodeToString(h))
		}
		if !slices.Equal(got, v.want) {
			t.Errorf("proof from %d to %d: %v", v.old, v.size, got)
		}
	}
}

func TestConsistencyProofs(t *testing.T) {
	const most = 40
	leaves := logOf(most, "leaf")
	other := slices.Clone(leaves)
	other[0] = []byte("changed")
	for size := 1; size <= most; size++ {
		root := mth(leaves[:size])
		for old := 1; old <= size; old++ {
			was := mth(leaves[:old])
			p, err := ConsistencyProof(leaves[:size], old)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyConsistencyProof(was, root, old, size, p); err != nil {
				t.Fatalf("%d to %d: %v", old, size, err)
			}
			bad := func(what string, err error) {
				t.Helper()
				if !errors.Is(err, ErrMerkle) {
					t.Fatalf("%d to %d with %s: %v", old, size, what, err)
				}
			}
			bad("another old root", VerifyConsistencyProof(mth(other[:old]), root, old, size, p))
			bad("another new root", VerifyConsistencyProof(was, mth(other[:size]), old, size, p))
			bad("one hash more", VerifyConsistencyProof(was, root, old, size, append(slices.Clone(p), root)))
			forged, err := ConsistencyProof(other[:size], old)
			if err != nil {
				t.Fatal(err)
			}
			bad("a changed history", VerifyConsistencyProof(was, mth(other[:size]), old, size, forged))
			if len(p) > 0 {
				bad("one hash less", VerifyConsistencyProof(was, root, old, size, p[:len(p)-1]))
			}
			for i := range p {
				q := slices.Clone(p)
				q[i] = leafHash(q[i])
				bad("a changed hash", VerifyConsistencyProof(was, root, old, size, q))
			}
			if old < size {
				bad("the sizes swapped", VerifyConsistencyProof(root, was, size, old, p))
			}
		}
	}
	for _, size := range []int{-1, 0, most + 1} {
		if _, err := ConsistencyProof(leaves, size); !errors.Is(err, ErrMerkle) {
			t.Errorf("a proof from %d leaves: %v", size, err)
		}
		if size <= 0 {
			if err := VerifyConsistencyProof(nil, mth(leaves), size, most, nil); !errors.Is(err, ErrMerkle) {
				t.Errorf("verified from %d leaves", size)
			}
		}
	}

	// The root of two leaves is not the root of a longer log, whoever says so.
	two := [][]byte{{1}, {2}}
	path, err := ConsistencyProof(two, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistencyProof(mth(two[:1]), mth(two), 1, 2, path); err != nil {
		t.Fatal(err)
	}
	for size := 3; size < 9; size++ {
		if VerifyConsistencyProof(mth(two[:1]), mth(two), 1, size, path) == nil {
			t.Errorf("a tree of 2 leaves passed for one of %d", size)
		}
	}
}

func TestEpochHeads(t *testing.T) {
	id, _, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stranger, _, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	head := func(scope string, leaves [][]byte) EpochHead {
		t.Helper()
		h, err := SignEpochHead(id, scope, leaves)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Verify(TrustEd25519(id.PublicKey)); err != nil {
			t.Fatal(err)
		}
		return h
	}
	leaves := logOf(9, "leaf")
	changed := slices.Clone(leaves)
	changed[1] = []byte("x")
	five, nine := head("log", leaves[:5]), head("log", leaves)

	if err := nine.Verify(TrustEd25519(stranger.PublicKey)); !errors.Is(err, ErrMerkle) {
		t.Error("another key signed it")
	}
	for name, change := range map[string]func(*EpochHead){
		"scope": func(h *EpochHead) { h.Scope = "other" }, "size": func(h *EpochHead) { h.Size++ }, "root": func(h *EpochHead) { h.Root = five.Root },
		"short root": func(h *EpochHead) { h.Root = "00" }, "schema": func(h *EpochHead) { h.Schema = "x" }, "signature": func(h *EpochHead) { h.Signature = five.Signature },
	} {
		h := nine
		change(&h)
		if err := h.Verify(TrustEd25519(id.PublicKey)); !errors.Is(err, ErrMerkle) {
			t.Errorf("a head with another %s: %v", name, err)
		}
	}
	for _, bad := range []func() (EpochHead, error){
		func() (EpochHead, error) { return SignEpochHead(id, "log", nil) },
		func() (EpochHead, error) { return SignEpochHead(id, "", leaves) },
		func() (EpochHead, error) { return SignEpochHead(nil, "log", leaves) },
	} {
		if _, err := bad(); !errors.Is(err, ErrMerkle) {
			t.Error(err)
		}
	}

	p, err := ConsistencyProof(leaves, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := nine.Extends(five, p); err != nil {
		t.Fatal(err)
	}
	if err := five.Extends(five, nil); err != nil {
		t.Fatal(err)
	}
	if err := head("log", changed[:5]).Extends(five, nil); !errors.Is(err, ErrEquivocation) {
		t.Errorf("two histories of one length: %v", err)
	}
	fp, err := ConsistencyProof(changed, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := head("log", changed).Extends(five, fp); err == nil {
		t.Error("a changed history extends the first one")
	}
	if err := head("other", leaves).Extends(five, p); err == nil {
		t.Error("the head of another log extends it")
	}
	if err := five.Extends(nine, p); err == nil {
		t.Error("a shorter log extends a longer one")
	}

	if err := five.Holds(leaves); err != nil {
		t.Error(err)
	}
	for what, l := range map[string][][]byte{"changed": changed, "cut": leaves[:4], "empty": nil} {
		if err := five.Holds(l); !errors.Is(err, ErrEquivocation) {
			t.Errorf("a log that was %s: %v", what, err)
		}
	}
}
