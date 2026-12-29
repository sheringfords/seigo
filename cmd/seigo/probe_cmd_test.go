package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
)

const testPack = `schema: seigo.probe-pack.v0
name: acme-refunds
request:
  method: GET
  origin: https://api.acme.example
  path: /v1/refunds
  query: {reference: "{{.idempotency_key}}"}
correlation: {token: "{{.idempotency_key}}", pointer: /reference}
items: /data
pagination: {has_more: /has_more}
created: {pointer: /created, format: unix}
present_when: [{pointer: /status, equals: succeeded}]
absent_when: [{pointer: /data, empty: true}]
max_body_bytes: 2048
`

func TestProbeVerify(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SEIGO_WORKDIR", dir)
	cli := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runProbeCmd(args, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	file := func(name, text string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good, signed := file("good.yaml", testPack), filepath.Join(dir, "good.json")

	code, out, errOut := cli("verify", good)
	if code != 0 || errOut != "" || strings.Count(out, "\nok ") != len(reconcile.GateCaseNames()) || strings.Contains(out, "signed") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, ".seigo")); err == nil {
		t.Error("a check without --attest made a state directory")
	}

	type report struct {
		OK          bool
		PackDigest  string `json:"pack_digest"`
		Passed      bool
		Cases       []reconcile.GateCase
		Error       string
		Attestation string
		PackKey     string `json:"pack_key"`
	}
	read := func(out string) (r report) {
		t.Helper()
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return r
	}
	code, out, errOut = cli("verify", good, "--json", "--attest", signed)
	r := read(out)
	if code != 0 || !r.OK || !r.Passed || len(r.Cases) != 14 || r.Attestation != signed || r.PackKey == "" {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	// What the command wrote is what seigo.yaml takes.
	rc := &config.ReconcileConfig{Driver: "pack", PackFile: good, PackAttestation: signed, PackKey: r.PackKey}
	if _, err := reconcile.FromConfig(rc); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(good, []byte(testPack+"# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile.FromConfig(rc); err == nil {
		t.Error("a changed pack is still in use")
	}

	// Refused packs are not signed, and an old attestation is not touched.
	before, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ old, new, why string }{
		"a POST":           {"method: GET", "method: POST", "GET"},
		"no correlation":   {`query: {reference: "{{.idempotency_key}}"}`, "query: {reference: all}", "token"},
		"no such field":    {"items: /data", "items: /data\nscript: x", "script"},
		"never complete":   {"pagination: {has_more: /has_more}", "pagination: {}", "pagination"},
		"nothing required": {"[{pointer: /status, equals: succeeded}]", "[]", "present_when"},
	} {
		if strings.Count(testPack, c.old) != 1 {
			t.Fatalf("%s: the text is not in the pack once", name)
		}
		bad := file("bad.yaml", strings.Replace(testPack, c.old, c.new, 1))
		if code, out, errOut := cli("verify", bad, "--attest", signed); code != 1 || strings.Contains(out, "signed") || !strings.Contains(errOut, "REFUSED") || !strings.Contains(errOut, c.why) {
			t.Errorf("%s: %d %s %s", name, code, out, errOut)
		}
		code, out, _ := cli("verify", bad, "--json")
		if r := read(out); code != 1 || r.OK || r.Error == "" {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if after, err := os.ReadFile(signed); err != nil || !bytes.Equal(before, after) {
		t.Errorf("a refused pack changed the attestation: %v", err)
	}

	for _, args := range [][]string{{}, {"sign"}, {"verify"}, {"verify", good, good}, {"verify", good, "--state", dir}, {"verify", good, "--force"}, {"verify", filepath.Join(dir, "missing")}} {
		if code, out, _ := cli(args...); code != 2 || out != "" {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// The pack in the documents passes the gate.
func TestDocumentedPack(t *testing.T) {
	raw, err := os.ReadFile("../../docs/probe-packs.md")
	if err != nil {
		t.Fatal(err)
	}
	_, text, ok := strings.Cut(string(raw), "```yaml\nschema: ")
	text, _, closed := strings.Cut(text, "```")
	if !ok || !closed {
		t.Fatal("there is no pack in docs/probe-packs.md")
	}
	p, err := reconcile.ParseProbePack([]byte("schema: " + text))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := reconcile.VerifyProbePack(t.Context(), p); err != nil || !r.Passed {
		t.Errorf("%+v %v", r, err)
	}
}
