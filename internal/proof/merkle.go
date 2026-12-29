package proof

// Merkle epoch roots (v0.8 C2).
//
// The linear hash chain proves order and integrity of a whole run log but
// needs every event to check one. Merkle batching adds O(log N) inclusion
// proofs: events are grouped into fixed-size batches ("epochs"), each batch
// gets an RFC 6962-style SHA-256 Merkle root, and each epoch root is
// signed and names the digest of the previous epoch root, giving a
// second, coarser chain next to the event chain. Everything verifies offline.
// A verifier detects tampering, omission, reordering and gaps inside what it
// holds. Detecting a truncated tail needs a head (latest root hash or leaf
// count) from somewhere else; see VerifyEpochRootChain. The roots of one run
// are signed when somebody asks for them. For roots over all runs that are kept
// outside of the server, see AnchorLog. For a log that grows, see EpochHead.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// EpochRootSchema versions EpochRoot.
	EpochRootSchema = "seigo.merkle_epoch_root.v1"
	// MerkleAttestationSchema versions MerkleAttestation.
	MerkleAttestationSchema = "seigo.merkle_attestation.v1"
	// MaxMerkleBatch bounds the batch size of an attestation.
	MaxMerkleBatch = 4096
)

// ErrMerkle wraps every Merkle verification failure.
var ErrMerkle = errors.New("proof: merkle verification failed")

func merkleErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMerkle, fmt.Sprintf(format, a...))
}

func leafHash(leaf []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	return h.Sum(nil)
}

func nodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// splitPoint is the largest power of two strictly smaller than n (n >= 2).
func splitPoint(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leafHash(leaves[0])
	}
	k := splitPoint(len(leaves))
	return nodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

// BuildMerkleRoot returns the RFC 6962 Merkle tree hash of leaves (leaf
// hashes are domain-separated from node hashes). It is deterministic and
// refuses an empty list.
func BuildMerkleRoot(leaves [][]byte) ([]byte, error) {
	if len(leaves) == 0 {
		return nil, merkleErr("no leaves")
	}
	return mth(leaves), nil
}

func path(m int, leaves [][]byte) [][]byte {
	if len(leaves) <= 1 {
		return nil
	}
	k := splitPoint(len(leaves))
	if m < k {
		return append(path(m, leaves[:k]), mth(leaves[k:]))
	}
	return append(path(m-k, leaves[k:]), mth(leaves[:k]))
}

// InclusionProof returns the audit path for leaves[index]: at most
// ceil(log2(len(leaves))) sibling hashes.
func InclusionProof(leaves [][]byte, index int) ([][]byte, error) {
	if index < 0 || index >= len(leaves) {
		return nil, merkleErr("index %d outside [0,%d)", index, len(leaves))
	}
	return path(index, leaves), nil
}

// VerifyInclusionProof checks that leaf is at index in a tree of size
// leaves whose root is root (RFC 9162 section 2.1.3.2). It needs only the
// O(log size) proof.
func VerifyInclusionProof(root, leaf []byte, index, size int, proof [][]byte) error {
	if size <= 0 || index < 0 || index >= size {
		return merkleErr("index %d outside tree of size %d", index, size)
	}
	fn, sn := index, size-1
	r := leafHash(leaf)
	for _, p := range proof {
		if sn == 0 {
			return merkleErr("proof longer than the tree")
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return merkleErr("proof shorter than the tree")
	}
	if !bytes.Equal(r, root) {
		return merkleErr("leaf %d is not in the tree", index)
	}
	return nil
}

// EpochRoot is one signed batch root. Epochs are numbered from 1 and cover
// consecutive leaf ranges; PrevRootHash is the Digest of the previous epoch
// root ("" for epoch 1).
type EpochRoot struct {
	Schema       string `json:"schema"`
	Scope        string `json:"scope"`
	Epoch        uint64 `json:"epoch"`
	StartIndex   int    `json:"start_index"`
	Size         int    `json:"size"`
	Root         string `json:"root"`
	PrevRootHash string `json:"prev_root_hash"`
	KeyID        string `json:"key_id"`
	Signature    string `json:"signature,omitempty"`
}

// Digest is the domain-separated SHA-256 of the root without its signature.
func (e EpochRoot) Digest() ([]byte, error) {
	e.Signature = ""
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("seigo.merkle.epoch_root.v1\x00"), b...))
	return sum[:], nil
}

func (e EpochRoot) hashHex() (string, error) {
	d, err := e.Digest()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(d), nil
}

// SignEpochRoots batches leaves into epochs of batch leaves (the last may be
// shorter) and returns the signed, chained epoch roots.
func SignEpochRoots(id *Identity, scope string, leaves [][]byte, batch int) ([]EpochRoot, error) {
	if id == nil {
		return nil, merkleErr("signing identity required")
	}
	if batch < 1 || batch > MaxMerkleBatch {
		return nil, merkleErr("batch size %d outside [1,%d]", batch, MaxMerkleBatch)
	}
	if len(leaves) == 0 {
		return nil, merkleErr("no leaves")
	}
	var out []EpochRoot
	var prev *EpochRoot
	for start := 0; start < len(leaves); start += batch {
		er, err := NextEpochRoot(id, scope, prev, leaves[start:min(start+batch, len(leaves))])
		if err != nil {
			return nil, err
		}
		out = append(out, er)
		prev = &er
	}
	return out, nil
}

// NextEpochRoot signs the epoch after prev, which is nil for the first one.
func NextEpochRoot(id *Identity, scope string, prev *EpochRoot, leaves [][]byte) (EpochRoot, error) {
	if len(leaves) > MaxMerkleBatch {
		return EpochRoot{}, merkleErr("%d leaves in one epoch", len(leaves))
	}
	root, err := BuildMerkleRoot(leaves)
	if err != nil {
		return EpochRoot{}, err
	}
	if id == nil {
		return EpochRoot{}, merkleErr("signing identity required")
	}
	er := EpochRoot{
		Schema: EpochRootSchema, Scope: scope, Epoch: 1, Size: len(leaves),
		Root: hex.EncodeToString(root), KeyID: id.KeyID,
	}
	if prev != nil {
		er.Epoch, er.StartIndex = prev.Epoch+1, prev.StartIndex+prev.Size
		if er.PrevRootHash, err = prev.hashHex(); err != nil {
			return EpochRoot{}, err
		}
	}
	d, err := er.Digest()
	if err != nil {
		return EpochRoot{}, err
	}
	sig, err := id.Sign(d)
	if err != nil {
		return EpochRoot{}, err
	}
	er.Signature = base64.StdEncoding.EncodeToString(sig)
	return er, nil
}

// VerifyEpochRoot checks one root's schema, key and signature.
func VerifyEpochRoot(er EpochRoot, keys *Keyring) error {
	if err := keys.verifyRootSignature(er); err != nil {
		return err
	}
	if k, err := keys.key(er.KeyID); err != nil || !k.compromised.IsZero() {
		return fmt.Errorf("%w: %s signed epoch %d", ErrKeyCompromised, er.KeyID, er.Epoch)
	}
	return nil
}

// verifyRootSignature is VerifyEpochRoot for a key that may be compromised.
func (r *Keyring) verifyRootSignature(er EpochRoot) error {
	if er.Schema != EpochRootSchema {
		return merkleErr("epoch %d: unsupported schema %q", er.Epoch, er.Schema)
	}
	k, err := r.key(er.KeyID)
	if err != nil {
		return fmt.Errorf("%w: epoch %d: %w", ErrMerkle, er.Epoch, err)
	}
	d, err := er.Digest()
	if err != nil {
		return merkleErr("epoch %d: %v", er.Epoch, err)
	}
	if err := verify64(k.v, d, er.Signature); err != nil {
		return merkleErr("epoch %d: signature does not verify", er.Epoch)
	}
	if !isDigest(er.Root) {
		return merkleErr("epoch %d: malformed root", er.Epoch)
	}
	if er.Size < 1 || er.Size > MaxMerkleBatch || er.StartIndex < 0 {
		return merkleErr("epoch %d: empty, too large or negative range", er.Epoch)
	}
	return nil
}

// EpochChain summarizes a verified root chain.
type EpochChain struct {
	Epochs int    `json:"epochs"`
	Leaves int    `json:"leaves"`
	Head   string `json:"head"` // digest of the last epoch root
}

// VerifyEpochRootChain checks that roots form one gap-free signed chain from
// epoch 1: consecutive epoch numbers, contiguous leaf ranges, matching
// previous-root digests and valid signatures. If wantHead is non-empty the
// chain must end at that digest, which detects a truncated tail; without an
// out-of-band head, dropping trailing epochs is undetectable by design.
func VerifyEpochRootChain(roots []EpochRoot, keys *Keyring, wantHead string) (EpochChain, error) {
	for _, er := range roots {
		if err := VerifyEpochRoot(er, keys); err != nil {
			return EpochChain{}, err
		}
	}
	return linkRoots(roots, wantHead)
}

// linkRoots is VerifyEpochRootChain for roots whose signatures were checked.
func linkRoots(roots []EpochRoot, wantHead string) (EpochChain, error) {
	if len(roots) == 0 {
		return EpochChain{}, merkleErr("no epoch roots")
	}
	prev, next, scope := "", 0, roots[0].Scope
	for i, er := range roots {
		if er.Epoch != uint64(i+1) {
			return EpochChain{}, merkleErr("epoch gap: position %d holds epoch %d", i, er.Epoch)
		}
		if er.Scope != scope {
			return EpochChain{}, merkleErr("epoch %d: scope %q differs from %q", er.Epoch, er.Scope, scope)
		}
		if er.StartIndex != next {
			return EpochChain{}, merkleErr("epoch %d: starts at leaf %d, want %d", er.Epoch, er.StartIndex, next)
		}
		if er.PrevRootHash != prev {
			return EpochChain{}, merkleErr("epoch %d: previous-root link broken", er.Epoch)
		}
		h, err := er.hashHex()
		if err != nil {
			return EpochChain{}, err
		}
		prev, next = h, next+er.Size
	}
	if wantHead != "" && wantHead != prev {
		return EpochChain{}, merkleErr("chain head %s is not the expected head %s (truncated or forked)", prev, wantHead)
	}
	return EpochChain{Epochs: len(roots), Leaves: next, Head: prev}, nil
}

// VerifyEpochBatches verifies the root chain and that leaves are exactly the
// leaves it commits to: any altered, missing, extra or reordered leaf fails.
func VerifyEpochBatches(roots []EpochRoot, leaves [][]byte, keys *Keyring, wantHead string) (EpochChain, error) {
	chain, err := VerifyEpochRootChain(roots, keys, wantHead)
	if err != nil {
		return EpochChain{}, err
	}
	if chain.Leaves != len(leaves) {
		return EpochChain{}, merkleErr("roots commit to %d leaves, %d supplied (omission or truncation)", chain.Leaves, len(leaves))
	}
	for _, er := range roots {
		got, _ := BuildMerkleRoot(leaves[er.StartIndex : er.StartIndex+er.Size])
		if hex.EncodeToString(got) != er.Root {
			return EpochChain{}, merkleErr("epoch %d: leaves do not match the signed root", er.Epoch)
		}
	}
	return chain, nil
}

// MerkleAttestation commits a proof bundle's event hashes to signed epoch
// roots. It travels next to the bundle; the bundle format is unchanged.
type MerkleAttestation struct {
	Schema         string      `json:"schema"`
	RunID          string      `json:"run_id"`
	BatchSize      int         `json:"batch_size"`
	BundleRootHash string      `json:"bundle_root_hash"`
	Roots          []EpochRoot `json:"roots"`
}

func bundleLeaves(b Bundle) ([][]byte, error) {
	leaves := make([][]byte, 0, len(b.Events))
	for _, ev := range b.Events {
		h, err := hex.DecodeString(ev.EventHash)
		if err != nil || len(h) != sha256.Size {
			return nil, merkleErr("event #%d: malformed event_hash", ev.Seq)
		}
		leaves = append(leaves, h)
	}
	return leaves, nil
}

// BuildMerkleAttestation signs epoch roots over b's event hashes.
func BuildMerkleAttestation(id *Identity, b Bundle, batch int) (MerkleAttestation, error) {
	leaves, err := bundleLeaves(b)
	if err != nil {
		return MerkleAttestation{}, err
	}
	roots, err := SignEpochRoots(id, b.Run.RunID, leaves, batch)
	if err != nil {
		return MerkleAttestation{}, err
	}
	return MerkleAttestation{Schema: MerkleAttestationSchema, RunID: b.Run.RunID, BatchSize: batch, BundleRootHash: b.RootHash, Roots: roots}, nil
}

// VerifyMerkleAttestation verifies b (linear chain and signatures) and that a
// commits to exactly b's events under b's key, in fixed-size batches. The caller
// pins keys: the public key in b is never used, because whoever makes a bundle
// chooses it. anchored may be nil (Keyring.VerifyBundle).
func VerifyMerkleAttestation(b Bundle, a MerkleAttestation, keys *Keyring, anchored *Anchored) (EpochChain, error) {
	if _, err := keys.VerifyBundle(b, anchored); err != nil {
		return EpochChain{}, err
	}
	if a.Schema != MerkleAttestationSchema || a.RunID != b.Run.RunID || a.BundleRootHash != b.RootHash {
		return EpochChain{}, merkleErr("attestation does not describe this bundle")
	}
	if a.BatchSize < 1 || a.BatchSize > MaxMerkleBatch {
		return EpochChain{}, merkleErr("batch size %d", a.BatchSize)
	}
	for i, er := range a.Roots {
		if er.KeyID != b.KeyID {
			return EpochChain{}, merkleErr("epoch %d: signed by %s, and the bundle is of %s", er.Epoch, er.KeyID, b.KeyID)
		}
		if er.Scope != b.Run.RunID || (i < len(a.Roots)-1 && er.Size != a.BatchSize) || er.Size > a.BatchSize {
			return EpochChain{}, merkleErr("epoch %d: not a %d-leaf batch of run %s", er.Epoch, a.BatchSize, b.Run.RunID)
		}
	}
	leaves, err := bundleLeaves(b)
	if err != nil {
		return EpochChain{}, err
	}
	return VerifyEpochBatches(a.Roots, leaves, keys, "")
}

// EventInclusion proves one event is in an epoch without the other events.
type EventInclusion struct {
	Seq       int      `json:"seq"`
	EventHash string   `json:"event_hash"`
	Epoch     uint64   `json:"epoch"`
	Index     int      `json:"index"` // position inside the epoch
	Proof     []string `json:"proof"`
}

// ProveEvent returns the inclusion proof of event seq (1-based) under a.
func ProveEvent(b Bundle, a MerkleAttestation, seq int) (EventInclusion, error) {
	leaves, err := bundleLeaves(b)
	if err != nil {
		return EventInclusion{}, err
	}
	if seq < 1 || seq > len(leaves) {
		return EventInclusion{}, merkleErr("no event #%d", seq)
	}
	g := seq - 1
	for _, er := range a.Roots {
		if g >= er.StartIndex && g < er.StartIndex+er.Size {
			p, err := InclusionProof(leaves[er.StartIndex:er.StartIndex+er.Size], g-er.StartIndex)
			if err != nil {
				return EventInclusion{}, err
			}
			inc := EventInclusion{Seq: seq, EventHash: b.Events[g].EventHash, Epoch: er.Epoch, Index: g - er.StartIndex}
			for _, h := range p {
				inc.Proof = append(inc.Proof, hex.EncodeToString(h))
			}
			return inc, nil
		}
	}
	return EventInclusion{}, merkleErr("event #%d is in no epoch", seq)
}

// VerifyEventInclusion checks inc against one signed epoch root of the run
// runID, offline and in O(log batch). The same key signs the roots of every run,
// so without the run a root of another one would do.
func VerifyEventInclusion(runID string, er EpochRoot, inc EventInclusion, keys *Keyring) error {
	if err := VerifyEpochRoot(er, keys); err != nil {
		return err
	}
	if runID == "" || er.Scope != runID {
		return merkleErr("epoch root is for %q, not for run %q", er.Scope, runID)
	}
	if inc.Epoch != er.Epoch || inc.Seq-1 != er.StartIndex+inc.Index {
		return merkleErr("inclusion for epoch %d/seq %d does not match epoch %d", inc.Epoch, inc.Seq, er.Epoch)
	}
	return er.includes(inc.EventHash, inc.Index, inc.Proof)
}

// includes checks an inclusion proof against the root, whose signature was checked.
func (e EpochRoot) includes(eventHash string, index int, nodes []string) error {
	root, _ := hex.DecodeString(e.Root)
	leaf, err := hex.DecodeString(eventHash)
	if err != nil || !isDigest(eventHash) {
		return merkleErr("malformed event hash")
	}
	proof := make([][]byte, 0, len(nodes))
	for _, p := range nodes {
		h, err := hex.DecodeString(p)
		if err != nil || len(h) != sha256.Size {
			return merkleErr("malformed proof node")
		}
		proof = append(proof, h)
	}
	return VerifyInclusionProof(root, leaf, index, e.Size, proof)
}
