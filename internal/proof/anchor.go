package proof

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"
)

// An anchor log is the chain of epoch roots over all events of a store, kept where
// the server cannot change it later. Its scope names the store. A record that was
// anchored cannot be replaced, not even with the signing key: the new version is not
// in the epoch, and a new epoch in place of the old one is a second root with the
// same number.

const (
	// AnchorSchema versions AnchorRecord.
	AnchorSchema = "seigo.anchor.v1"
	// AnchorProofSchema versions AnchorProof.
	AnchorProofSchema = "seigo.anchor-proof.v1"

	maxAnchorLine = 64 << 10
)

// ErrNotAnchored: an anchor log does not have an event.
var ErrNotAnchored = errors.New("proof: the event is not in the anchor log")

// AnchorRecord is one line of an anchor log.
type AnchorRecord struct {
	Schema string    `json:"schema"`
	Root   EpochRoot `json:"root"`
	// AnchoredAt is the server's clock. Whoever keeps the log may know better.
	AnchoredAt string `json:"anchored_at"`
}

// ReadAnchorLog reads a log of JSON lines. It leaves out lines that are no record,
// such as one that a crash cut off, and says how many. That hides nothing but the
// end of the log: VerifyAnchorLog finds an epoch that is missing before that.
func ReadAnchorLog(r io.Reader) (recs []AnchorRecord, skipped int, err error) {
	in := bufio.NewReaderSize(r, maxAnchorLine)
	for {
		line, err := in.ReadSlice('\n')
		if err != nil && err != io.EOF {
			return nil, 0, merkleErr("read the anchor log after %d records: %v", len(recs), err)
		}
		if line = bytes.TrimSpace(line); len(line) > 0 {
			var rec AnchorRecord
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.DisallowUnknownFields()
			if dec.Decode(&rec) == nil && !dec.More() && rec.Schema == AnchorSchema {
				recs = append(recs, rec)
			} else {
				skipped++
			}
		}
		if err == io.EOF {
			return recs, skipped, nil
		}
	}
}

// AnchorLog is a verified anchor log.
type AnchorLog struct {
	records []AnchorRecord
	digests []string
}

// VerifyAnchorLog checks that recs, in any order, are one signed chain from epoch 1.
// They can be joined from several places that hold the log: a record that is there
// twice counts once, and two roots of one epoch are ErrEquivocation.
//
// An epoch of a compromised key counts if the key's checkpoint fixes it, or if a good
// key signed a later epoch, which names it. Epochs of such a key at the end of the
// log, after its checkpoint, are left out.
func (r *Keyring) VerifyAnchorLog(recs []AnchorRecord) (*AnchorLog, error) {
	l, err := r.linkAnchorLog(recs)
	if err != nil {
		return nil, err
	}
	end, vouched := len(l.records), false
	for i := len(l.records) - 1; i >= 0; i-- {
		er := l.records[i].Root
		k, err := r.key(er.KeyID)
		if err != nil {
			return nil, err
		}
		if k.compromised.IsZero() {
			vouched = true
			continue
		}
		if c := k.checkpoint; c != nil && c.Scope == er.Scope && c.Epoch <= uint64(len(l.digests)) && l.digests[c.Epoch-1] != c.Digest {
			return nil, fmt.Errorf("%w: epoch %d is not the one of the checkpoint of %s", ErrEquivocation, c.Epoch, er.KeyID)
		}
		if !vouched && !l.fixes(k.checkpoint, er.Epoch) {
			end = i
		}
	}
	if end == 0 {
		return nil, fmt.Errorf("%w: no epoch of the anchor log is from before", ErrKeyCompromised)
	}
	l.records, l.digests = l.records[:end], l.digests[:end]
	return l, nil
}

// AnchorHead returns the last epoch of a log for the server that writes it. It checks
// what VerifyAnchorLog checks, but does not ask whether a key was compromised: the
// next epoch, by the new key, settles that.
func (r *Keyring) AnchorHead(recs []AnchorRecord) (Checkpoint, error) {
	l, err := r.linkAnchorLog(recs)
	if err != nil {
		return Checkpoint{}, err
	}
	return l.Head(), nil
}

func (r *Keyring) linkAnchorLog(recs []AnchorRecord) (*AnchorLog, error) {
	byEpoch := map[uint64]AnchorRecord{}
	digest := map[uint64]string{}
	for _, rec := range recs {
		if rec.Schema != AnchorSchema {
			return nil, merkleErr("unsupported anchor schema %q", rec.Schema)
		}
		if err := r.verifyRootSignature(rec.Root); err != nil {
			return nil, err
		}
		d, err := rec.Root.hashHex()
		if err != nil {
			return nil, err
		}
		if was, ok := digest[rec.Root.Epoch]; ok && was != d {
			return nil, fmt.Errorf("%w: two signed roots of epoch %d: %s and %s", ErrEquivocation, rec.Root.Epoch, was, d)
		} else if !ok {
			byEpoch[rec.Root.Epoch], digest[rec.Root.Epoch] = rec, d
		}
	}
	l := &AnchorLog{}
	var roots []EpochRoot
	version := 0
	for _, n := range slices.Sorted(maps.Keys(byEpoch)) {
		er := byEpoch[n].Root
		if v := r.keys[er.KeyID].version; v < version {
			return nil, merkleErr("epoch %d: signed by key version %d after version %d", n, v, version)
		} else {
			version = v
		}
		l.records = append(l.records, byEpoch[n])
		l.digests = append(l.digests, digest[n])
		roots = append(roots, er)
	}
	_, err := linkRoots(roots, "")
	return l, err
}

// fixes says whether the log has the checkpoint and epoch is not after it.
func (l *AnchorLog) fixes(c *Checkpoint, epoch uint64) bool {
	return l != nil && c != nil && epoch >= 1 && epoch <= c.Epoch && c.Epoch <= uint64(len(l.digests)) &&
		l.records[0].Root.Scope == c.Scope && l.digests[c.Epoch-1] == c.Digest
}

// Len is the number of epochs.
func (l *AnchorLog) Len() int { return len(l.records) }

// Head is the last epoch.
func (l *AnchorLog) Head() Checkpoint { return l.at(len(l.records)) }

func (l *AnchorLog) at(epoch int) Checkpoint {
	return Checkpoint{Scope: l.records[epoch-1].Root.Scope, Epoch: uint64(epoch), Digest: l.digests[epoch-1]}
}

// Before returns the last epoch that was anchored before t, as the checkpoint of a
// key that was safe until then. It is nil if there is none.
func (l *AnchorLog) Before(t time.Time) *Checkpoint {
	n := 0
	for i, rec := range l.records {
		at, err := time.Parse(time.RFC3339Nano, rec.AnchoredAt)
		if err != nil || !at.Before(t) {
			break // an epoch after this one may have a false time
		}
		n = i + 1
	}
	if n == 0 {
		return nil
	}
	c := l.at(n)
	return &c
}

// AnchorInclusion shows that an epoch has an event.
type AnchorInclusion struct {
	EventHash string   `json:"event_hash"`
	Epoch     uint64   `json:"epoch"`
	Index     int      `json:"index"` // position inside the epoch
	Proof     []string `json:"proof"`
}

// AnchorProof shows for a set of events which epochs have them. It is not secret
// and needs no signature.
type AnchorProof struct {
	Schema     string            `json:"schema"`
	Scope      string            `json:"scope"`
	Inclusions []AnchorInclusion `json:"inclusions"`
}

// ProveAnchored returns the inclusion of leaf index of an epoch with these leaves.
func ProveAnchored(epoch uint64, leaves [][]byte, index int) (AnchorInclusion, error) {
	p, err := InclusionProof(leaves, index)
	if err != nil {
		return AnchorInclusion{}, err
	}
	inc := AnchorInclusion{EventHash: hex.EncodeToString(leaves[index]), Epoch: epoch, Index: index, Proof: []string{}}
	for _, h := range p {
		inc.Proof = append(inc.Proof, hex.EncodeToString(h))
	}
	return inc, nil
}

// Anchored says which events an anchor log has. The nil Anchored has none.
type Anchored struct {
	log    *AnchorLog
	epochs map[string]uint64 // event hash to its first epoch
}

// VerifyProof checks every inclusion of p against the log.
func (l *AnchorLog) VerifyProof(p AnchorProof) (*Anchored, error) {
	if p.Schema != AnchorProofSchema || p.Scope != l.records[0].Root.Scope {
		return nil, merkleErr("the anchor proof is not for the log %q", l.records[0].Root.Scope)
	}
	a := &Anchored{log: l, epochs: map[string]uint64{}}
	for _, inc := range p.Inclusions {
		if inc.Epoch < 1 || inc.Epoch > uint64(len(l.records)) {
			return nil, fmt.Errorf("%w: %s is said to be in epoch %d, and the log ends at %d", ErrNotAnchored, inc.EventHash, inc.Epoch, len(l.records))
		}
		er := l.records[inc.Epoch-1].Root
		if err := er.includes(inc.EventHash, inc.Index, inc.Proof); err != nil {
			return nil, err
		}
		if was, ok := a.epochs[inc.EventHash]; !ok || inc.Epoch < was {
			a.epochs[inc.EventHash] = inc.Epoch
		}
	}
	return a, nil
}

// Require returns the last epoch that one of these events is in, or ErrNotAnchored
// if the log does not have them all.
func (a *Anchored) Require(eventHashes []string) (uint64, error) {
	var last uint64
	if len(eventHashes) == 0 {
		return 0, fmt.Errorf("%w: there is no event", ErrNotAnchored)
	}
	for _, h := range eventHashes {
		if a == nil || a.epochs[h] == 0 {
			return 0, fmt.Errorf("%w: %s", ErrNotAnchored, h)
		}
		last = max(last, a.epochs[h])
	}
	return last, nil
}

// before says whether an epoch up to c has the event.
func (a *Anchored) before(eventHash string, c *Checkpoint) bool {
	return a != nil && a.log.fixes(c, a.epochs[eventHash])
}
