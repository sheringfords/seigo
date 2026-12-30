package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// strictParsers are the parsers that were written by hand and read what others send,
// each with its fuzz target.
var strictParsers = map[string]string{
	"FuzzJCSCanonicalize":      "internal/canonjson", // RFC 8785
	"FuzzParseProfile":         "internal/canonjson", // the witness profile
	"FuzzMCPEnvelope":          "internal/canonjson", // JSON-RPC messages
	"FuzzParamsFromJSONStrict": "internal/policy",    // what a policy judges
	"FuzzParseRequestHeaders":  "internal/protocol",
	"FuzzParseFenceToken":      "internal/protocol",
	"FuzzTraceContext":         "internal/tracectx",
}

// TestFuzzTargets: each strict parser has a target, and CI runs all that there are,
// in the way that make fuzz finds them.
func TestFuzzTargets(t *testing.T) {
	root := repoRoot(t)
	found := map[string]string{}
	target := regexp.MustCompile(`(?m)^func (Fuzz[A-Za-z0-9_]+)`)
	for _, dir := range []string{"cmd", "internal", "sdk"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, _ os.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, err := os.ReadFile(path)
			rel, _ := filepath.Rel(root, filepath.Dir(path))
			for _, m := range target.FindAllSubmatch(raw, -1) {
				found[string(m[1])] = filepath.ToSlash(rel)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, dir := range strictParsers {
		if found[name] != dir {
			t.Errorf("%s is in %q, want %q", name, found[name], dir)
		}
	}
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if !strings.Contains(read(".github/workflows/ci.yml"), "run: make fuzz") {
		t.Error("CI does not run make fuzz")
	}
	if !strings.Contains(read("Makefile"), `'^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' cmd internal sdk`) {
		t.Error("make fuzz looks somewhere else than this test")
	}
}

// TestNightlyMutants: only a person starts the workflow, because its minutes are paid. Its
// shards are all of them, and it has what the mutants with an environment need. Without it they would be skipped.
func TestNightlyMutants(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), ".github", "workflows", "mutants-nightly.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	m := regexp.MustCompile(`shard: \[([0-9, ]+)\]`).FindStringSubmatch(text)
	n := regexp.MustCompile(`SEIGO_MUTATION_SHARD: \$\{\{ matrix\.shard \}\}/(\d+)`).FindStringSubmatch(text)
	if m == nil || n == nil {
		t.Fatal("the workflow has no shards")
	}
	if on := regexp.MustCompile(`(?m)^on:\n((?:  .*\n)+)`).FindStringSubmatch(text); on == nil || on[1] != "  workflow_dispatch:\n" {
		t.Errorf("the workflow starts by itself: %q", on)
	}
	shards := strings.Split(m[1], ", ")
	if shards[0] != "1" || shards[len(shards)-1] != n[1] || len(slices.Compact(slices.Clone(shards))) != len(shards) {
		t.Errorf("shards %v of %s", shards, n[1])
	}
	for _, mutant := range mutants {
		if mutant.env != "" && !strings.Contains(text, mutant.env+": ") {
			t.Errorf("%q needs %s", mutant.name, mutant.env)
		}
	}
	for _, need := range []string{"contents: read", "make mutants"} {
		if !strings.Contains(text, need) {
			t.Errorf("the workflow has no %q", need)
		}
	}
}
