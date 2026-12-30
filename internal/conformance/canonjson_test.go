package conformance

import (
	"maps"
	"slices"
	"testing"
)

// legacyCanonical are the packages that may use the canonical forms from before
// RFC 8785, and what for. The list may only get shorter.
var legacyCanonical = map[string]string{
	"proof":    "events and the hash of the inputs",
	"identity": "the fingerprint of an identity",
	"lease":    "signed leases and authority snapshots",
	"protocol": "signed receipts",
	"ifc":      "the digest of a signed exception",
}

// There is one package that puts JSON into a canonical form. A second one would
// have an order of members or an escape of its own, and a digest that one part of
// Seigo makes would not be the digest that another part looks for.
func TestOneCanonicalJSON(t *testing.T) {
	used := map[string]bool{}
	for pkg, src := range parseInternal(t) {
		if pkg == "canonjson" {
			continue
		}
		if pos := src.imports["unicode/utf16"]; pos != "" {
			t.Errorf("%s: %s imports unicode/utf16: the order of canonical members belongs to canonjson", pos, pkg)
		}
		for _, use := range []string{internalPath + "canonjson.Legacy", internalPath + "canonjson.LegacyArguments", internalPath + "proof.CanonicalJSON"} {
			if pos := src.uses[use]; pos != "" {
				if used[pkg] = true; legacyCanonical[pkg] == "" {
					t.Errorf("%s: %s uses a form from before RFC 8785: use canonjson.JCS", pos, pkg)
				}
			}
		}
	}
	if want := slices.Sorted(maps.Keys(legacyCanonical)); !slices.Equal(slices.Sorted(maps.Keys(used)), want) {
		t.Errorf("used by %v, listed are %v", slices.Sorted(maps.Keys(used)), want)
	}
}
