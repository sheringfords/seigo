package proof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// Heads of a log that grows (RFC 6962). The root of a longer log is computed from
// the one before without its leaves, and a consistency proof shows that the longer
// log only adds to the shorter one. Whoever keeps the last head it saw can thus
// tell whether the owner of the log changed what it had shown, or shows one
// history here and another one there.

// EpochHeadSchema versions EpochHead.
const EpochHeadSchema = "seigo.epoch_head.v1"

// ErrEquivocation is returned for two heads of one log that cannot both be true.
var ErrEquivocation = errors.New("proof: the log was changed: its heads contradict each other")

// MerkleTree computes the RFC 6962 root of leaves that arrive one by one. It keeps
// one hash per complete subtree, so a tree of n leaves holds at most log2(n)+1
// hashes, and Append costs O(1) on average. The zero value is an empty tree.
type MerkleTree struct {
	size  int
	roots [][]byte // of the complete subtrees, the largest first
}

// Append adds the next leaf.
func (t *MerkleTree) Append(leaf []byte) {
	h := leafHash(leaf)
	for n := t.size; n&1 == 1; n >>= 1 {
		last := len(t.roots) - 1
		h, t.roots = nodeHash(t.roots[last], h), t.roots[:last]
	}
	t.roots = append(t.roots, h)
	t.size++
}

// Size is the number of leaves.
func (t *MerkleTree) Size() int { return t.size }

// Root returns the root of the leaves so far. An empty tree has none.
func (t *MerkleTree) Root() ([]byte, error) {
	if t.size == 0 {
		return nil, merkleErr("no leaves")
	}
	h := t.roots[len(t.roots)-1]
	for i := len(t.roots) - 2; i >= 0; i-- {
		h = nodeHash(t.roots[i], h)
	}
	return bytes.Clone(h), nil
}

// ConsistencyProof returns the hashes that show that the tree of the first size
// leaves is the beginning of the tree of all of them.
func ConsistencyProof(leaves [][]byte, size int) ([][]byte, error) {
	if size < 1 || size > len(leaves) {
		return nil, merkleErr("size %d outside [1,%d]", size, len(leaves))
	}
	return subproof(size, leaves, true), nil
}

// subproof is SUBPROOF of RFC 6962 section 2.1.2. whole says that the root of the
// first m leaves is known to the verifier.
func subproof(m int, leaves [][]byte, whole bool) [][]byte {
	if m == len(leaves) {
		if whole {
			return nil
		}
		return [][]byte{mth(leaves)}
	}
	k := splitPoint(len(leaves))
	if m <= k {
		return append(subproof(m, leaves[:k], whole), mth(leaves[k:]))
	}
	return append(subproof(m-k, leaves[k:], false), mth(leaves[:k]))
}

// VerifyConsistencyProof checks that a tree of size leaves with root starts with
// the tree of oldSize leaves with oldRoot (RFC 9162 section 2.1.4.2).
func VerifyConsistencyProof(oldRoot, root []byte, oldSize, size int, proof [][]byte) error {
	if oldSize < 1 || oldSize > size {
		return merkleErr("size %d outside [1,%d]", oldSize, size)
	}
	if oldSize == size {
		if len(proof) > 0 {
			return merkleErr("a proof between trees of one size")
		}
		if !bytes.Equal(oldRoot, root) {
			return merkleErr("two roots of size %d", size)
		}
		return nil
	}
	if oldSize&(oldSize-1) == 0 { // a complete subtree: the verifier has its root
		proof = slices.Insert(slices.Clone(proof), 0, oldRoot)
	}
	if len(proof) == 0 {
		return merkleErr("proof shorter than the tree")
	}
	fn, sn := oldSize-1, size-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	was, is := proof[0], proof[0]
	for _, p := range proof[1:] {
		if sn == 0 {
			return merkleErr("proof longer than the tree")
		}
		if fn&1 == 1 || fn == sn {
			was, is = nodeHash(p, was), nodeHash(p, is)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			is = nodeHash(is, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return merkleErr("proof shorter than the tree")
	}
	if !bytes.Equal(was, oldRoot) || !bytes.Equal(is, root) {
		return merkleErr("the tree of %d leaves does not start with the one of %d", size, oldSize)
	}
	return nil
}

// EpochHead is what the owner of a log says about it: how many leaves it has, and
// their root. Two heads of one log that contradict each other prove, with the
// owner's own signatures, that the owner showed two histories.
type EpochHead struct {
	Schema string `json:"schema"`
	// Scope names the log.
	Scope     string `json:"scope"`
	Size      int    `json:"size"`
	Root      string `json:"root"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature,omitempty"`
}

// Digest is the domain-separated SHA-256 of the head without its signature.
func (h EpochHead) Digest() ([]byte, error) {
	h.Signature = ""
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(EpochHeadSchema+"\x00"), b...))
	return sum[:], nil
}

// SignEpochHead signs the head of the log scope with these leaves.
func SignEpochHead(id *Identity, scope string, leaves [][]byte) (EpochHead, error) {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return EpochHead{}, merkleErr("signing identity required")
	}
	if scope == "" {
		return EpochHead{}, merkleErr("a head needs the name of its log")
	}
	var t MerkleTree
	for _, leaf := range leaves {
		t.Append(leaf)
	}
	root, err := t.Root()
	if err != nil {
		return EpochHead{}, err
	}
	h := EpochHead{Schema: EpochHeadSchema, Scope: scope, Size: t.Size(), Root: hex.EncodeToString(root), KeyID: KeyIDFor(id.PublicKey)}
	d, err := h.Digest()
	if err != nil {
		return EpochHead{}, err
	}
	h.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, d))
	return h, nil
}

// Verify checks the head's form and its signature with a key that the caller
// trusts already.
func (h EpochHead) Verify(pub ed25519.PublicKey) error {
	if h.Schema != EpochHeadSchema || h.Scope == "" || h.Size < 1 {
		return merkleErr("malformed head")
	}
	if _, err := h.root(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize || h.KeyID != KeyIDFor(pub) {
		return merkleErr("head: key_id %q is not the trusted key", h.KeyID)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(h.Signature)
	if err != nil {
		return merkleErr("head: bad signature encoding")
	}
	if d, err := h.Digest(); err != nil || !ed25519.Verify(pub, d, sig) {
		return merkleErr("head: signature does not verify")
	}
	return nil
}

func (h EpochHead) root() ([]byte, error) {
	root, err := hex.DecodeString(h.Root)
	if err != nil || len(root) != sha256.Size {
		return nil, merkleErr("head: malformed root")
	}
	return root, nil
}

// Extends checks that h only adds to last, an earlier head of the same log. Both
// signatures have been checked. ErrEquivocation says that no proof could show it;
// after any other error another proof might.
func (h EpochHead) Extends(last EpochHead, proof [][]byte) error {
	if h.Scope != last.Scope || h.KeyID != last.KeyID {
		return merkleErr("heads of two logs")
	}
	was, err := last.root()
	if err != nil {
		return err
	}
	is, err := h.root()
	if err != nil {
		return err
	}
	if h.Size == last.Size && !bytes.Equal(was, is) {
		return fmt.Errorf("%w: two roots of size %d in %s", ErrEquivocation, h.Size, h.Scope)
	}
	return VerifyConsistencyProof(was, is, last.Size, h.Size, proof)
}

// Holds checks that leaves start with exactly what h covers.
func (h EpochHead) Holds(leaves [][]byte) error {
	want, err := h.root()
	if err != nil {
		return err
	}
	if h.Size > len(leaves) {
		return fmt.Errorf("%w: %s has %d entries, and had %d", ErrEquivocation, h.Scope, len(leaves), h.Size)
	}
	var t MerkleTree
	for _, leaf := range leaves[:h.Size] {
		t.Append(leaf)
	}
	if got, err := t.Root(); err != nil || !bytes.Equal(got, want) {
		return fmt.Errorf("%w: the first %d entries of %s are others than before", ErrEquivocation, h.Size, h.Scope)
	}
	return nil
}
