package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/proof"
)

func writeMerkleAttestation(id *proof.Identity, b proof.Bundle, batch int, path string) error {
	a, err := proof.BuildMerkleAttestation(id, b, batch)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(raw, '\n'), 0o600)
}

func verifyMerkleAttestationFile(b proof.Bundle, path, wantHead string, keys *proof.Keyring, anchored *proof.Anchored) (proof.EpochChain, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return proof.EpochChain{}, err
	}
	var a proof.MerkleAttestation
	if err := json.Unmarshal(raw, &a); err != nil {
		return proof.EpochChain{}, fmt.Errorf("invalid merkle attestation JSON: %w", err)
	}
	chain, err := proof.VerifyMerkleAttestation(b, a, keys, anchored)
	if err != nil {
		return chain, err
	}
	if wantHead != "" && chain.Head != wantHead {
		return chain, fmt.Errorf("%w: chain head %s is not the expected head %s", proof.ErrMerkle, chain.Head, wantHead)
	}
	return chain, nil
}
