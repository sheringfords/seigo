package proof

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// An epoch bundle takes runs out of a store. It has the signed roots of the epochs that
// the events of these runs are in, all event hashes of those epochs, and each run with
// its whole event chain. Whoever has the public key can check that nothing in it was
// changed, and whoever has the anchor log as well, that the epochs are the ones that were
// anchored at the time.
//
// A run can have events in several epochs, and an epoch has events of runs that are not
// in the bundle. Of those the bundle has the hashes only.

// EpochBundleSchema versions EpochBundle.
const EpochBundleSchema = "seigo.epoch-bundle.v1"

const epochBundleDomain = EpochBundleSchema + "\x00"

// MaxEpochBundle is the size of the largest bundle that is read, in bytes.
const MaxEpochBundle = 1 << 30

// ErrEpochBundle: an epoch bundle is not what its server signed.
var ErrEpochBundle = errors.New("proof: the epoch bundle does not verify")

// BundledEpoch is an epoch with the hashes of all its events, in order.
type BundledEpoch struct {
	Record AnchorRecord `json:"record"`
	Leaves []string     `json:"leaves"`
}

// EpochBundle has runs that are over, with the epochs of their events.
type EpochBundle struct {
	Schema    string         `json:"schema"`
	Scope     string         `json:"scope"`
	CreatedAt string         `json:"created_at"`
	Epochs    []BundledEpoch `json:"epochs"`
	Runs      []Bundle       `json:"runs"`
	KeyID     string         `json:"key_id"`
	Signature string         `json:"signature,omitempty"`
}

// Digest is the domain-separated SHA-256 of the bundle without its signature.
func (b EpochBundle) Digest() ([]byte, error) {
	b.Signature = ""
	h := sha256.New()
	_, _ = io.WriteString(h, epochBundleDomain)
	if err := json.NewEncoder(h).Encode(b); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// SignEpochBundle fills in the schema, the key and the signature.
func (id *Identity) SignEpochBundle(b EpochBundle) (EpochBundle, error) {
	if id == nil {
		return EpochBundle{}, ErrNoSigner
	}
	b.Schema, b.KeyID = EpochBundleSchema, id.KeyID
	d, err := b.Digest()
	if err != nil {
		return EpochBundle{}, err
	}
	sig, err := id.Sign(d)
	if err != nil {
		return EpochBundle{}, err
	}
	b.Signature = base64.StdEncoding.EncodeToString(sig)
	return b, nil
}

// ParseEpochBundle reads a bundle. It refuses a field that it does not know, because no
// signature would cover it.
func ParseEpochBundle(raw []byte) (EpochBundle, error) {
	var b EpochBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return EpochBundle{}, fmt.Errorf("%w: %w", ErrEpochBundle, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return EpochBundle{}, fmt.Errorf("%w: there is something after its end", ErrEpochBundle)
	}
	return b, nil
}

// VerifiedEpochBundle says what a bundle has.
type VerifiedEpochBundle struct {
	Digest       string
	Runs, Events int
	First, Last  uint64 // epochs
}

// VerifyEpochBundle checks the signature of the bundle, that the hashes of each epoch
// give its signed root, that each run verifies like a proof of its own, and that each of
// its events is in one of these epochs. With log it also checks that each epoch is the
// one that was anchored. Without log a bundle that a compromised key signed is refused.
func (r *Keyring) VerifyEpochBundle(b EpochBundle, log *AnchorLog) (*VerifiedEpochBundle, error) {
	bad := func(format string, a ...any) (*VerifiedEpochBundle, error) {
		return nil, fmt.Errorf("%w: %w", ErrEpochBundle, fmt.Errorf(format, a...))
	}
	if b.Schema != EpochBundleSchema {
		return bad("unsupported schema %q", b.Schema)
	}
	if len(b.Epochs) == 0 || len(b.Runs) == 0 {
		return bad("it has no epoch or no run")
	}
	k, err := r.key(b.KeyID)
	if err != nil {
		return bad("%w", err)
	}
	if !k.compromised.IsZero() {
		return bad("%w: %s signed it", ErrKeyCompromised, b.KeyID)
	}
	digest, err := b.Digest()
	if err != nil {
		return bad("%w", err)
	}
	if !canonical64(b.Signature) || verify64(k.v, digest, b.Signature) != nil {
		return bad("its signature does not verify")
	}
	out := &VerifiedEpochBundle{Digest: hex.EncodeToString(digest), First: b.Epochs[0].Record.Root.Epoch}
	in := map[string]uint64{}
	for _, e := range b.Epochs {
		root := e.Record.Root
		if root.Epoch <= out.Last {
			return bad("epoch %d is not after epoch %d", root.Epoch, out.Last)
		}
		out.Last = root.Epoch
		if e.Record.Schema != AnchorSchema || root.Scope != b.Scope {
			return bad("epoch %d is not of the log %q", root.Epoch, b.Scope)
		}
		if err := r.verifyRootSignature(root); err != nil {
			return bad("%w", err)
		}
		if log != nil && !log.Has(root) {
			return bad("%w: the anchor log does not have epoch %d", ErrNotAnchored, root.Epoch)
		} else if log == nil {
			if err := VerifyEpochRoot(root, r); err != nil {
				return bad("%w", err)
			}
		}
		if len(e.Leaves) != root.Size {
			return bad("epoch %d has %d events, and the bundle has %d of their hashes", root.Epoch, root.Size, len(e.Leaves))
		}
		leaves := make([][]byte, len(e.Leaves))
		for i, h := range e.Leaves {
			if !isDigest(h) {
				return bad("epoch %d: hash %d is malformed", root.Epoch, i)
			}
			leaves[i], _ = hex.DecodeString(h)
			in[h] = root.Epoch
		}
		if got, err := BuildMerkleRoot(leaves); err != nil || hex.EncodeToString(got) != root.Root {
			return bad("the hashes of epoch %d do not give its root", root.Epoch)
		}
	}
	anchored := &Anchored{log: log, epochs: in}
	seen := map[string]bool{}
	for _, run := range b.Runs {
		if seen[run.Run.RunID] {
			return bad("run %s is there twice", run.Run.RunID)
		}
		seen[run.Run.RunID] = true
		if _, err := r.VerifyBundle(run, anchored); err != nil {
			return bad("run %s: %w", run.Run.RunID, err)
		}
		for _, ev := range run.Events {
			if in[ev.EventHash] == 0 {
				return bad("%w: event %d of run %s is in no epoch of the bundle", ErrNotAnchored, ev.Seq, run.Run.RunID)
			}
		}
		out.Runs, out.Events = out.Runs+1, out.Events+len(run.Events)
	}
	return out, nil
}

// Has reports whether the log has this very root.
func (l *AnchorLog) Has(er EpochRoot) bool {
	if er.Epoch < 1 || er.Epoch > uint64(len(l.digests)) {
		return false
	}
	d, err := er.hashHex()
	return err == nil && d == l.digests[er.Epoch-1]
}
