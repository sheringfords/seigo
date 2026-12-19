package identity_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/identity"
)

func TestFingerprintKeyOrderAndWhitespaceInvariance(t *testing.T) {
	a := json.RawMessage(`{ "b": 2, "a": { "y": true, "x": [1, 2, {"k2": "v2", "k1": "v1"}] } }`)
	b := json.RawMessage(`{"a":{"x":[1,2,{"k1":"v1","k2":"v2"}],"y":true},"b":2}`)

	fpA, err := identity.ForMCPTool("payments-mcp", "charge_card", a)
	if err != nil {
		t.Fatalf("fpA: %v", err)
	}
	fpB, err := identity.ForMCPTool("payments-mcp", "charge_card", b)
	if err != nil {
		t.Fatalf("fpB: %v", err)
	}
	if fpA != fpB {
		t.Fatalf("fingerprints differ for semantically identical JSON:\nA=%s\nB=%s", fpA, fpB)
	}
	if !strings.HasPrefix(fpA, identity.Prefix) || len(fpA) != len(identity.Prefix)+64 {
		t.Fatalf("unexpected fingerprint format: %q", fpA)
	}
}

func TestFingerprintScopeAndToolSeparation(t *testing.T) {
	args := json.RawMessage(`{"id":"42"}`)
	fp1, err := identity.ForMCPTool("server-a", "delete_row", args)
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := identity.ForMCPTool("server-b", "delete_row", args)
	if err != nil {
		t.Fatal(err)
	}
	fp3, err := identity.ForMCPTool("server-a", "archive_row", args)
	if err != nil {
		t.Fatal(err)
	}
	if fp1 == fp2 {
		t.Fatalf("different server scopes collided: %s", fp1)
	}
	if fp1 == fp3 {
		t.Fatalf("different tool names collided: %s", fp1)
	}
}

func TestFingerprintEmptyArgsNormalization(t *testing.T) {
	cases := []any{
		nil,
		json.RawMessage(nil),
		json.RawMessage(""),
		json.RawMessage("null"),
		json.RawMessage("{}"),
		map[string]any{},
		map[string]string{},
	}
	var base string
	for i, c := range cases {
		fp, err := identity.Fingerprint("mcp:srv", "noop", c)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if i == 0 {
			base = fp
		} else if fp != base {
			t.Fatalf("case %d (%T) produced %s, want %s", i, c, fp, base)
		}
	}
}

func TestFingerprintLargeIntegerPrecision(t *testing.T) {
	a := json.RawMessage(`{"amount": 9007199254740993}`)
	b := json.RawMessage(`{"amount": 9007199254740992}`)
	fpA, err := identity.ForMCPTool("ledger", "transfer", a)
	if err != nil {
		t.Fatal(err)
	}
	fpB, err := identity.ForMCPTool("ledger", "transfer", b)
	if err != nil {
		t.Fatal(err)
	}
	if fpA == fpB {
		t.Fatal("large integer precision lost in fingerprint")
	}
}

func TestForActionDeterminism(t *testing.T) {
	fp1, err := identity.ForAction("deploy.staging", map[string]string{"service": "api", "tag": "v1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	fp2, err := identity.ForAction("deploy.staging", map[string]string{"tag": "v1.2.3", "service": "api"})
	if err != nil {
		t.Fatal(err)
	}
	if fp1 != fp2 {
		t.Fatalf("ForAction not deterministic: %s vs %s", fp1, fp2)
	}
}
