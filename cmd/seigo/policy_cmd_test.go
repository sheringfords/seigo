package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePolicySuite(t *testing.T, policyYAML, fixtures string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	p, f := filepath.Join(dir, "policy.yaml"), filepath.Join(dir, "fixtures.json")
	if err := os.WriteFile(p, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(fixtures), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, f
}

const numericPolicy = "default: allow\ndeny_if:\n  - \"amount > 1000\"\nrequire_approval_if:\n  - \"amount > 100\"\n"
const numericFixtures = `{"cases":[
 {"name":"small","params":{"amount":5},"expect":"ALLOW"},
 {"name":"medium","params":{"amount":500},"expect":"REQUIRE_APPROVAL"},
 {"name":"huge","params":{"amount":5000},"expect":"DENY"},
 {"name":"missing amount fails closed","params":{"refund":{"amount":5000}},"expect":"DENY"}
]}`

func runPolicy(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := runPolicyCmd(args, &out, &errb)
	return code, out.String() + errb.String()
}

func TestPolicyTestCLI_ExitCodesAndBlindSpots(t *testing.T) {
	p, f := writePolicySuite(t, numericPolicy, numericFixtures)
	if code, out := runPolicy(t, "test", p, f); code != 0 {
		t.Fatalf("numeric suite: exit %d\n%s", code, out)
	}
	// A mismatching expectation exits 1.
	p2, f2 := writePolicySuite(t, numericPolicy, `{"cases":[{"name":"wrong","params":{"amount":5000},"expect":"ALLOW"}]}`)
	if code, out := runPolicy(t, "test", p2, f2); code != 1 || !strings.Contains(out, "FAIL") {
		t.Fatalf("mismatch: exit %d\n%s", code, out)
	}
	// A case-sensitive string rule has blind spots: exit 3, or 0 when allowed.
	p3, f3 := writePolicySuite(t, "default: allow\nrequire_approval_if:\n  - 'currency == \"usd\"'\n",
		`{"cases":[{"name":"usd","params":{"currency":"usd"},"expect":"REQUIRE_APPROVAL"}]}`)
	code, out := runPolicy(t, "test", p3, f3)
	if code != 3 || !strings.Contains(out, "BLIND SPOT") || !strings.Contains(out, "string case variant currency") {
		t.Fatalf("blind spot: exit %d\n%s", code, out)
	}
	if code, _ := runPolicy(t, "test", "--allow-blind-spots", p3, f3); code != 0 {
		t.Fatalf("--allow-blind-spots: exit %d", code)
	}
	// Usage and invalid input exit 2.
	for _, args := range [][]string{{}, {"test"}, {"test", p}, {"lint", p, f}} {
		if code, _ := runPolicy(t, args...); code != 2 {
			t.Fatalf("usage %v: exit %d", args, code)
		}
	}
	bad, bf := writePolicySuite(t, "deny_iff:\n  - \"amount > 1\"\n", numericFixtures)
	if code, _ := runPolicy(t, "test", bad, bf); code != 2 {
		t.Fatalf("unknown policy key: exit %d", code)
	}
	_, badFix := writePolicySuite(t, numericPolicy, `{"cases":[{"name":"x","params":{},"expect":"MAYBE"}]}`)
	if code, _ := runPolicy(t, "test", p, badFix); code != 2 {
		t.Fatalf("bad expect: exit %d", code)
	}
}

func TestPolicyTestCLI_JSONIsDeterministicAndReportsUnmatchedRules(t *testing.T) {
	p, f := writePolicySuite(t, numericPolicy+"auto_approve_if:\n  - \"amount < 0\"\n", numericFixtures)
	_, a := runPolicy(t, "test", "--json", p, f)
	_, b := runPolicy(t, "test", "--json", p, f)
	if a != b {
		t.Fatal("report is not deterministic")
	}
	var rep struct {
		Cases          []map[string]any `json:"cases"`
		UnmatchedRules []string         `json:"unmatched_rules"`
		MutantsRun     int              `json:"mutants_run"`
		BlindSpots     []map[string]any `json:"blind_spots"`
	}
	if err := json.Unmarshal([]byte(a), &rep); err != nil {
		t.Fatalf("json: %v\n%s", err, a)
	}
	if len(rep.Cases) != 4 || rep.MutantsRun == 0 || len(rep.BlindSpots) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if len(rep.UnmatchedRules) != 1 || rep.UnmatchedRules[0] != "amount < 0" {
		t.Fatalf("unmatched rules: %v", rep.UnmatchedRules)
	}
}
