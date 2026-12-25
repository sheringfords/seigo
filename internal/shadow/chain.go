package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// The chain of a verifier's attestations (fork consistency, after SUNDR). A
// copy of a verifier has the same key and the same incarnation, so a signature
// cannot tell the two apart. Their histories can. Every attestation has a
// number and names the chain of everything that its verifier signed before.
// Seigo keeps the last link it accepted. Once a verifier and its copy have
// both answered, one of them continues from a link that Seigo does not have,
// and Seigo stops believing that incarnation.
//
// An answer can also be lost, and answers to two sessions can arrive in
// another order than they were signed. Neither is a fork: an attestation lists
// the digests of the ones before it, so Seigo can follow the chain over those
// that it has not seen, and accept them if they still arrive.

const (
	chainNamespace = "shadow_verifier_chain"
	chainSchema    = "seigo.verifier-chain.v1"
	// maxRecent is how many lost answers in a row Seigo can follow.
	maxRecent = 64
)

var (
	// errFork is returned for every word of an incarnation that has two
	// histories.
	errFork = errors.New("two verifiers share this key and incarnation: one is a copy, or was restored from one. Find out which, and enroll the verifier again (seigo verifier enroll --replaces)")
	errGap  = errors.New("its attestations cannot be followed to the last one that Seigo has; enroll the verifier again (seigo verifier enroll --replaces)")
)

// link adds an attestation to the chain that ends in prev.
func link(prev, attestation string) (string, error) {
	return digest(chainSchema, []string{prev, attestation})
}

// workerChain is what Seigo knows of one verifier's history.
type workerChain struct {
	Incarnation uint64 `json:"worker_incarnation"`
	Seq         uint64 `json:"chain_seq"`
	Head        string `json:"head"`
	// Missing holds the attestations before Seq that have not arrived.
	Missing map[uint64]string `json:"missing,omitempty"`
	Fork    *chainFork        `json:"fork,omitempty"`
}

// chainFork is why an incarnation is no longer believed.
type chainFork struct {
	Seq         uint64 `json:"chain_seq"`
	Attestation string `json:"attestation_digest"`
	At          string `json:"detected_at"`
}

// follow records a in c, or returns errFork or errGap.
func (c *workerChain) follow(a *Attestation) error {
	switch {
	case c.Fork != nil:
		return errFork
	case a.ChainSeq == 0:
		return errors.New("it has no place in a chain")
	}
	this, err := a.digest()
	if err != nil {
		return err
	}
	if a.ChainSeq <= c.Seq {
		if c.Missing[a.ChainSeq] != this {
			return errFork
		}
		delete(c.Missing, a.ChainSeq)
		return nil
	}
	missing := a.ChainSeq - c.Seq - 1
	if missing > uint64(len(a.Recent)) {
		return errGap
	}
	head, found := c.Head, map[uint64]string{}
	for i, d := range a.Recent[uint64(len(a.Recent))-missing:] {
		found[c.Seq+1+uint64(i)] = d
		if head, err = link(head, d); err != nil {
			return err
		}
	}
	if head != a.PrevAttestation {
		return errFork
	}
	next, err := link(a.PrevAttestation, this)
	if err != nil {
		return err
	}
	if c.Missing == nil {
		c.Missing = map[uint64]string{}
	}
	for seq, d := range found {
		c.Missing[seq] = d
	}
	for seq := range c.Missing {
		if seq+2*maxRecent < a.ChainSeq {
			delete(c.Missing, seq)
		}
	}
	c.Seq, c.Head = a.ChainSeq, next
	return nil
}

// followChain records an attestation that is right in every other way. The
// first one that does not fit marks the incarnation for good.
func (m *Manager) followChain(ctx context.Context, a *Attestation) error {
	var refusal error
	err := m.Store.UpdateKV(ctx, chainNamespace, a.WorkerID, func(cur []byte, exists bool) ([]byte, error) {
		refusal = nil
		c := &workerChain{}
		if exists {
			if err := json.Unmarshal(cur, c); err != nil {
				return nil, errors.New("the record of its chain is unreadable")
			}
		}
		if c.Incarnation > a.Incarnation {
			return nil, errors.New("a later incarnation has answered already")
		}
		if c.Incarnation < a.Incarnation {
			c = &workerChain{Incarnation: a.Incarnation} // enrolled again: a new chain
		}
		if refusal = c.follow(a); errors.Is(refusal, errFork) && c.Fork == nil {
			d, err := a.digest()
			if err != nil {
				return nil, err
			}
			c.Fork = &chainFork{Seq: a.ChainSeq, Attestation: d, At: m.timestamp()}
		}
		return json.Marshal(c)
	})
	return errors.Join(err, refusal)
}

// checkFork refuses an incarnation that has two histories.
func (m *Manager) checkFork(ctx context.Context, id string, incarnation uint64) error {
	cur, exists, err := m.Store.GetKV(ctx, chainNamespace, id)
	if err != nil {
		return err
	}
	c := workerChain{}
	if exists && json.Unmarshal(cur, &c) != nil {
		return errors.New("the record of its chain is unreadable")
	}
	if c.Incarnation == incarnation && c.Fork != nil {
		return errFork
	}
	return nil
}

// chainState is a verifier's own end of its chain. It has to survive a
// restart: a verifier that forgets it looks like a copy.
type chainState struct {
	WorkerID    string   `json:"worker_id"`
	Incarnation uint64   `json:"worker_incarnation"`
	Seq         uint64   `json:"chain_seq"`
	Head        string   `json:"head"`
	Recent      []string `json:"recent,omitempty"`
}

// OpenChain reads the worker's chain from file, or begins it there. The file
// must be writable: the worker signs nothing that it could forget.
func (k *Worker) OpenChain(file string) error {
	raw, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c := chainState{WorkerID: k.ID, Incarnation: k.Incarnation}
	if err == nil {
		var old chainState
		switch err := json.Unmarshal(raw, &old); {
		case err != nil:
			return fmt.Errorf("%s is not the chain of a verifier: %w", file, err)
		case old.WorkerID != k.ID || old.Incarnation > k.Incarnation:
			return fmt.Errorf("%s belongs to worker %s, incarnation %d", file, old.WorkerID, old.Incarnation)
		case old.Incarnation == k.Incarnation:
			c = old
		}
	}
	k.chainFile, k.chain = file, c
	return k.saveChain(c)
}

func (k *Worker) saveChain(c chainState) error {
	if k.chainFile == "" {
		return nil
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(k.chainFile)
	f, err := os.CreateTemp(dir, ".chain-*") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), k.chainFile)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// sign puts a at the end of the worker's chain and signs it. The chain is
// stored first, so an attestation that left the worker is never forgotten.
func (k *Worker) sign(a *Attestation) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	c := k.chain
	a.ChainSeq, a.PrevAttestation, a.Recent = c.Seq+1, c.Head, c.Recent
	d, err := a.digest()
	if err != nil {
		return err
	}
	head, err := link(c.Head, d)
	if err != nil {
		return err
	}
	c.Recent = append(slices.Clone(c.Recent[max(0, len(c.Recent)-maxRecent+1):]), d)
	c.WorkerID, c.Incarnation, c.Seq, c.Head = k.ID, k.Incarnation, a.ChainSeq, head
	if err := k.saveChain(c); err != nil {
		fmt.Fprintf(k.Log, "seigo verifier: the chain cannot be stored: %v\n", err)
		return errors.New("the worker cannot store its chain of attestations")
	}
	k.chain = c
	a.Signature, err = signWith(k.Key, d, nil)
	return err
}
