package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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
	changes := []shadow.Change{{Name: "1.sql", SQL: "DELETE FROM t"}}
	results := []shadow.CallResult{{Seq: 1, Target: "pay", Outcome: shadow.OutcomeFailed}}
	session := func(complete bool) shadow.Session {
		w := shadow.Witness{Schema: "seigo.shadow-witness.v1", SessionID: "s1", App: "a", Tenant: "default", CreatedBy: "agent",
			ChangesDigest: hex.EncodeToString(sum("seigo.shadow-changes.v1", changes)), IntentsDigest: hex.EncodeToString(sum("seigo.shadow-intents.v1", []shadow.Intent{}))}
		w.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(w.Schema, w)))
		witness, err := w.Digest()
		if err != nil {
			t.Fatal(err)
		}
		r := shadow.Receipt{Schema: "seigo.shadow-promotion-receipt.v1", SessionID: "s1", App: "a", Tenant: "default", CreatedBy: "agent", Steward: "s",
			WitnessDigest: witness, Complete: complete, API: results}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(r.Schema, r)))
		state := shadow.StatePartial
		if complete {
			state = shadow.StatePromoted
		}
		return shadow.Session{ID: "s1", App: "a", Tenant: "default", CreatedBy: "agent", Steward: "s", State: state,
			Changes: changes, Results: slices.Clone(results), Witness: &w, Receipt: &r}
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

	// Changes that no copy of the database has seen.
	skipped := session(true)
	skipped.Witness.DatabaseSkipped, skipped.Witness.Signature = "no change", ""
	skipped.Witness.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(skipped.Witness.Schema, skipped.Witness)))
	if skipped.Receipt.WitnessDigest, err = skipped.Witness.Digest(); err != nil {
		t.Fatal(err)
	}
	skipped.Receipt.Signature = ""
	skipped.Receipt.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, sum(skipped.Receipt.Schema, skipped.Receipt)))
	check(skipped, 1)
	check(good.Receipt, 0) // a bare receipt
	check(partial, 1)
	check(partial.Receipt, 1)
	check(partial, 0, "--allow-partial")
	for _, change := range []func(*shadow.Session){
		func(s *shadow.Session) { s.ID = "s2" }, func(s *shadow.Session) { s.App = "b" }, func(s *shadow.Session) { s.Tenant = "acme" },
		func(s *shadow.Session) { s.Witness = nil }, func(s *shadow.Session) { s.Witness.BaseSHA = "x" }, func(s *shadow.Session) { s.Receipt = nil },
		func(s *shadow.Session) { s.CreatedBy = "steward" }, func(s *shadow.Session) { s.Steward = "other" }, func(s *shadow.Session) { s.State = shadow.StatePartial },
		func(s *shadow.Session) { s.Changes = nil }, func(s *shadow.Session) { s.Changes = []shadow.Change{{Name: "1.sql", SQL: "SELECT 1"}} },
		func(s *shadow.Session) { s.Intents = []shadow.Intent{{Seq: 1}} }, func(s *shadow.Session) { s.Results = nil },
		func(s *shadow.Session) { s.Results[0].Outcome = shadow.OutcomeSucceeded }, func(s *shadow.Session) { s.Commit = "x" },
		func(s *shadow.Session) { s.Receipt = partial.Receipt; s.Receipt.Complete = true },
	} {
		s := session(true)
		change(&s)
		check(s, 1, "--allow-partial")
	}
}
