package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/shadow"
)

// The signatures are made here, not by the shadow package, so this also pins
// the signed format.
func TestShadowCheckReceipt(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(domain string, v any) []byte {
		raw, err := protocol.JCSValue(v)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
		return h[:]
	}
	session := func(complete bool) shadow.Session {
		w := shadow.Witness{Schema: "seigo.shadow-witness.v1", SessionID: "s1", App: "a", Tenant: "default"}
		w.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(w.Schema, w)))
		r := shadow.Receipt{Schema: "seigo.shadow-promotion-receipt.v1", SessionID: "s1", App: "a", Tenant: "default", WitnessDigest: w.Digest(), Complete: complete}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(r.Schema, r)))
		return shadow.Session{ID: "s1", App: "a", Tenant: "default", Witness: &w, Receipt: &r}
	}
	file := filepath.Join(dir, "receipt.json")
	check := func(v any, want int, flags ...string) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errs bytes.Buffer
		args := append([]string{"check-receipt", "--public-key", filepath.Join(dir, proof.PublicKeyFilename)}, flags...)
		got := runShadowCmd(append(args, file), &out, &errs)
		if got != want || (want == 0) != strings.HasPrefix(out.String(), "VALID") {
			t.Fatalf("exit %d, want %d: %s%s", got, want, out.String(), errs.String())
		}
	}
	good, partial := session(true), session(false)
	check(good, 0)
	check(good.Receipt, 0) // a bare receipt
	check(partial, 1)
	check(partial.Receipt, 1)
	check(partial, 0, "--allow-partial")
	for _, change := range []func(*shadow.Session){
		func(s *shadow.Session) { s.ID = "s2" }, func(s *shadow.Session) { s.App = "b" }, func(s *shadow.Session) { s.Tenant = "acme" },
		func(s *shadow.Session) { s.Witness = nil }, func(s *shadow.Session) { s.Witness.BaseSHA = "x" }, func(s *shadow.Session) { s.Receipt = nil },
		func(s *shadow.Session) { s.Receipt = partial.Receipt; s.Receipt.Complete = true },
	} {
		s := session(true)
		change(&s)
		check(s, 1, "--allow-partial")
	}
}
