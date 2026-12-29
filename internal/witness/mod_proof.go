package witness

import (
	"crypto/ed25519"
	"encoding/base64"
	"slices"

	"github.com/sheringfords/seigo/internal/shadow"
)

// A mod proof (seigo.mod-proof.v1) says which patch was promoted, what it added
// to what production does, and which tests of the operator it could not change. It
// is an entry of evidence[]: artifact_digest is its digest, and mod_proof its
// content. A verifier of seigo.execution-witness.v1 that does not know it sees an
// entry with one more field, which v1 allows.

// ModProofSchema names the format and is the kind of its evidence entry.
const ModProofSchema = "seigo.mod-proof.v1"

const (
	modProofDomain = "seigo.mod-proof.v1\x00"
	modPatchDomain = "seigo.mod-patch.v1\x00"
)

// ModProof is the content of a verified mod proof.
type ModProof struct {
	Schema string `json:"schema"`
	// PatchDigest covers the base, the candidate, the combined tree, the database
	// changes and the API calls.
	PatchDigest string `json:"patch_digest"`
	// CapabilityDiff compares production before and after, sorted.
	CapabilityDiff CapabilityDiff `json:"capability_diff"`
	// VerifierTestPathsDigest covers the protected test files (verifier_test_paths)
	// of the base: names, modes and blobs.
	VerifierTestPathsDigest string `json:"verifier_test_paths_digest"`
}

// CapabilityDiff lists what a patch adds and removes.
type CapabilityDiff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
}

// value has the types that parse gives, so that a new entry and one that was read
// pass the same check.
func (p ModProof) value() map[string]any {
	list := func(names []string) []any {
		out := []any{}
		for _, n := range names {
			out = append(out, n)
		}
		return out
	}
	return map[string]any{"schema": p.Schema, "patch_digest": p.PatchDigest, "verifier_test_paths_digest": p.VerifierTestPathsDigest,
		"capability_diff": map[string]any{"added": list(p.CapabilityDiff.Added), "removed": list(p.CapabilityDiff.Removed)}}
}

// Digest is the address of the proof: "sha256:" and the SHA-256 of its domain and
// canonical form.
func (p ModProof) Digest() (string, error) { return Digest(modProofDomain, p.value()) }

// Evidence is the entry for evidence[] of a witness.
func (p ModProof) Evidence(at string) (map[string]any, error) {
	d, err := p.Digest()
	if err != nil {
		return nil, err
	}
	e := map[string]any{"kind": ModProofSchema, "verdict": "passed", "artifact_digest": d, "at": at, "mod_proof": p.value()}
	_, err = checkModProof(e)
	return e, err
}

// VerifyModProof verifies a witness of either format and the one mod proof in it.
// The proof counts only if the result is trusted.
func VerifyModProof(data []byte, pins map[string]ed25519.PublicKey) (*ModProof, *Result, error) {
	r, err := Verify(data, pins)
	if err != nil {
		return nil, nil, err
	}
	w, err := predicate(data)
	if err != nil {
		return nil, nil, err
	}
	var found *ModProof
	for _, e := range w["evidence"].([]any) { // Verify looked at the types
		entry := e.(map[string]any)
		if entry["kind"] != ModProofSchema {
			continue
		}
		if found != nil {
			return nil, nil, fail("mod_proof", "the witness has more than one")
		}
		if found, err = checkModProof(entry); err != nil {
			return nil, nil, err
		}
	}
	if found == nil {
		return nil, nil, fail("mod_proof", "the witness has none")
	}
	return found, r, nil
}

// predicate returns the witness in a file that Verify accepted.
func predicate(data []byte) (map[string]any, error) {
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	w := v.(map[string]any)
	payload, wrapped := w["payload"].(string)
	if !wrapped {
		return w, nil
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, fail("bad_field", "envelope.payload is not base64")
	}
	if v, err = parse(raw); err != nil {
		return nil, err
	}
	return v.(map[string]any)["predicate"].(map[string]any), nil
}

func checkModProof(entry map[string]any) (*ModProof, error) {
	e := asObject("evidence", entry)
	verdict, address := e.str("verdict"), e.digest("artifact_digest")
	o := e.object("mod_proof")
	p := ModProof{Schema: o.str("schema"), PatchDigest: o.digest("patch_digest"), VerifierTestPathsDigest: o.digest("verifier_test_paths_digest")}
	diff := o.object("capability_diff")
	names := func(k string) []string {
		out := []string{}
		for _, v := range diff.texts(k) {
			s, _ := v.(string)
			out = append(out, s)
		}
		return out
	}
	p.CapabilityDiff = CapabilityDiff{Added: names("added"), Removed: names("removed")}
	diff.only("added", "removed")
	o.only("schema", "patch_digest", "capability_diff", "verifier_test_paths_digest")
	for _, err := range []error{e.err, o.err, diff.err} {
		if err != nil {
			return nil, err
		}
	}
	if p.Schema != ModProofSchema || verdict != "passed" {
		return nil, fail("mod_proof", "not a passed %s", ModProofSchema)
	}
	for _, list := range [][]string{p.CapabilityDiff.Added, p.CapabilityDiff.Removed} {
		if !slices.IsSorted(list) || len(slices.Compact(slices.Clone(list))) != len(list) {
			return nil, fail("mod_proof", "the capabilities are not sorted, or one is there twice")
		}
	}
	if slices.ContainsFunc(p.CapabilityDiff.Added, func(c string) bool { return slices.Contains(p.CapabilityDiff.Removed, c) }) {
		return nil, fail("mod_proof", "a capability is both added and removed")
	}
	if got, err := p.Digest(); err != nil || got != address {
		return nil, fail("mod_proof", "artifact_digest is not the digest of the proof")
	}
	return &p, nil
}

// modProof makes the proof of a promoted session, from what the server signed at
// its verification and promotion. There is none if the app protects no tests or
// the session has no code: then nothing was frozen.
func modProof(s *shadow.Session) (map[string]any, error) {
	w := s.Witness
	if w.VerifierTestsDigest == "" {
		return nil, nil
	}
	patch, err := Digest(modPatchDomain, map[string]any{"base_sha": w.BaseSHA, "candidate_sha": w.CandidateSHA, "combined_tree_sha": w.CombinedTree,
		"changes_digest": w.ChangesDigest, "api_intents_digest": w.IntentsDigest})
	if err != nil {
		return nil, err
	}
	added := []string{}
	if s.Receipt.Code != nil {
		added = append(added, "code:"+s.Receipt.Code.TargetRef)
	}
	if s.Receipt.Database != nil && len(s.Receipt.Database.Changes) > 0 {
		added = append(added, "database:change")
	}
	for _, c := range s.Receipt.API {
		if c.Outcome != shadow.OutcomeNotSent {
			added = append(added, "api:"+c.Target)
		}
	}
	slices.Sort(added)
	return ModProof{Schema: ModProofSchema, PatchDigest: patch, VerifierTestPathsDigest: "sha256:" + w.VerifierTestsDigest,
		CapabilityDiff: CapabilityDiff{Added: slices.Compact(added)}}.Evidence(s.Receipt.PromotedAt)
}
