package witness

import (
	"crypto/ed25519"
	"errors"
	"maps"
	"strings"
	"testing"
)

func testModProof() ModProof {
	return ModProof{Schema: ModProofSchema, PatchDigest: "sha256:" + strings.Repeat("1", 64), VerifierTestPathsDigest: "sha256:" + strings.Repeat("2", 64),
		CapabilityDiff: CapabilityDiff{Added: []string{"api:stripe", "code:refs/heads/main"}, Removed: []string{"api:mail"}}}
}

func modEntry(t *testing.T, p ModProof) map[string]any {
	t.Helper()
	e, err := p.Evidence("2026-12-24T00:00:05Z")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func modDraft(evidence ...any) Draft {
	d := testDraft(Confirmed, "dispatched", "target_reported")
	d.Evidence = evidence
	return d
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Errorf("%s: %v, want %s", name, err, code)
	}
}

func TestVerifyModProof(t *testing.T) {
	pins := map[string]ed25519.PublicKey{KeyID(pub(testKey(1))): pub(testKey(1))}
	other := map[string]any{"kind": "ci", "verdict": "passed", "artifact_digest": "sha256:" + strings.Repeat("d", 64), "at": "2026-12-24T00:00:05Z"}
	want := testModProof()
	file := issue(t, modDraft(other, modEntry(t, want)))
	wrapped, err := InToto(testKey(1), file)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"standalone": file, "in-toto": wrapped} {
		got, r, err := VerifyModProof(data, pins)
		if err != nil || !r.Trusted {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
		a, _ := got.Digest()
		if b, _ := want.Digest(); a != b || got.PatchDigest != want.PatchDigest || len(got.CapabilityDiff.Added) != 2 || len(got.CapabilityDiff.Removed) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
		// Without the pinned key the proof is intact, and nobody vouches for it.
		if _, r, err := VerifyModProof(data, nil); err != nil || r.Trusted {
			t.Errorf("%s without a pin: %+v %v", name, r, err)
		}
		// The verifier of v1 accepts the same bytes.
		if r, err := Verify(data, pins); err != nil || !r.Trusted {
			t.Errorf("%s: v1 refused: %+v %v", name, r, err)
		}
	}

	// Somebody without the key.
	_, _, err = VerifyModProof([]byte(strings.Replace(string(file), strings.Repeat("1", 64), strings.Repeat("3", 64), 1)), pins)
	wantCode(t, "tampered", err, "witness_id_mismatch")
	_, _, err = VerifyModProof(issue(t, modDraft(other)), pins)
	wantCode(t, "no proof", err, "mod_proof")

	// An issuer that signs what does not hold together. The verifier of v1 does not
	// know the proof, so only VerifyModProof refuses.
	entry := func(w tree) tree { return w["evidence"].([]any)[1].(tree) }
	body := func(w tree) tree { return entry(w)["mod_proof"].(tree) }
	diff := func(w tree) tree { return body(w)["capability_diff"].(tree) }
	// readdress gives the changed proof its right digest.
	readdress := func(w tree) {
		d, err := Digest(modProofDomain, body(w))
		if err != nil {
			t.Fatal(err)
		}
		entry(w)["artifact_digest"] = d
	}
	for _, c := range []struct {
		name, code string
		change     func(w tree)
	}{
		{"another patch", "mod_proof", func(w tree) { body(w)["patch_digest"] = "sha256:" + strings.Repeat("3", 64) }},
		{"other tests", "mod_proof", func(w tree) { body(w)["verifier_test_paths_digest"] = "sha256:" + strings.Repeat("3", 64) }},
		{"a capability left out", "mod_proof", func(w tree) { diff(w)["added"] = []any{"code:refs/heads/main"} }},
		{"another address", "mod_proof", func(w tree) { entry(w)["artifact_digest"] = "sha256:" + strings.Repeat("3", 64) }},
		{"not passed", "mod_proof", func(w tree) { entry(w)["verdict"] = "failed" }},
		{"another schema", "mod_proof", func(w tree) { body(w)["schema"] = "seigo.mod-proof.v2"; readdress(w) }},
		{"not sorted", "mod_proof", func(w tree) { diff(w)["added"] = []any{"b", "a"}; readdress(w) }},
		{"twice", "mod_proof", func(w tree) { diff(w)["removed"] = []any{"a", "a"}; readdress(w) }},
		{"added and removed", "mod_proof", func(w tree) { diff(w)["added"], diff(w)["removed"] = []any{"a"}, []any{"a"}; readdress(w) }},
		{"no body", "missing_field", func(w tree) { delete(entry(w), "mod_proof") }},
		{"a field is missing", "missing_field", func(w tree) { delete(body(w), "verifier_test_paths_digest"); readdress(w) }},
		{"an unknown field", "unknown_field", func(w tree) { body(w)["note"] = "x"; readdress(w) }},
		{"an unknown field in the diff", "unknown_field", func(w tree) { diff(w)["changed"] = []any{}; readdress(w) }},
		{"a digest of another form", "bad_field", func(w tree) { body(w)["patch_digest"] = strings.Repeat("1", 64); readdress(w) }},
		{"a capability that is a number", "bad_field", func(w tree) { diff(w)["added"] = []any{1}; readdress(w) }},
		{"two proofs", "mod_proof", func(w tree) { w["evidence"] = append(w["evidence"].([]any), maps.Clone(entry(w))) }},
	} {
		bad := []byte(edit(t, file, false, true, c.change))
		if r, err := Verify(bad, pins); err != nil || !r.Trusted {
			t.Errorf("%s: the case is not about the proof: %+v %v", c.name, r, err)
		}
		p, r, err := VerifyModProof(bad, pins)
		wantCode(t, c.name, err, c.code)
		if p != nil || r != nil {
			t.Errorf("%s: a result with an error", c.name)
		}
	}
}

// What VerifyModProof would refuse is not signed.
func TestIssueRefusesABadModProof(t *testing.T) {
	bad := modEntry(t, testModProof())
	bad["mod_proof"].(map[string]any)["patch_digest"] = "sha256:" + strings.Repeat("3", 64)
	_, err := Issue(testKey(1), modDraft(bad))
	wantCode(t, "changed", err, "mod_proof")
	_, err = Issue(testKey(1), modDraft(modEntry(t, testModProof()), modEntry(t, testModProof())))
	wantCode(t, "two", err, "mod_proof")
	p := testModProof()
	p.CapabilityDiff.Added = []string{"b", "a"}
	_, err = p.Evidence("2026-12-24T00:00:05Z")
	wantCode(t, "not sorted", err, "mod_proof")
}
