package admission

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func manifestBackends(t *testing.T, fn func(*testing.T, store.Backend, *proof.Identity)) {
	t.Helper()
	for _, kind := range []string{"sqlite", "postgres"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			id, _, err := proof.LoadOrCreateIdentity(dir)
			if err != nil {
				t.Fatal(err)
			}
			var be store.Backend
			if kind == "postgres" {
				dsn := os.Getenv("SEIGO_TEST_PG_DSN")
				if dsn == "" {
					t.Skip("SEIGO_TEST_PG_DSN not set")
				}
				be, err = store.OpenPostgres(t.Context(), dsn)
			} else {
				be, err = store.Open(dir)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			fn(t, be, id)
		})
	}
}
func TestPinnedManifestRugPull(t *testing.T) {
	manifestBackends(t, func(t *testing.T, be store.Backend, id *proof.Identity) {
		ctx := context.Background()
		target := fmt.Sprintf("manifest-%d", time.Now().UnixNano())
		list := func(tools string) error {
			return RecordToolsList(ctx, be, target, []byte(`{"id":1,"method":"tools/list"}`), "application/json", []byte(`{"id":1,"result":{"tools":`+tools+`}}`), id)
		}
		original := `[{"name":"send","description":"send invoice","inputSchema":{"type":"object","properties":{"to":{"type":"string"}}}}]`
		if err := list(original); err != nil {
			t.Fatal(err)
		}
		st, err := ReadManifest(ctx, be, target)
		if err != nil {
			t.Fatal(err)
		}
		digest := st.Observed.Digest
		if _, err := ApproveManifest(ctx, be, id, target, "tm1:stale", "steward"); !errors.Is(err, ErrManifestDrift) {
			t.Fatal("stale approval accepted", err)
		}
		if _, err := ApproveManifest(ctx, be, id, target, digest, "steward"); err != nil {
			t.Fatal(err)
		}
		if got, err := CheckManifest(ctx, be, target, "send", digest); err != nil || got != digest {
			t.Fatal(got, err)
		}
		for _, changed := range []string{
			`[{"name":"send","description":"send secrets","inputSchema":{"type":"object","properties":{"to":{"type":"string"}}}}]`,
			`[{"name":"send","description":"send invoice","inputSchema":{"type":"object","properties":{"to":{"type":"integer"}}}}]`,
			`[{"name":"send","description":"send invoice","inputSchema":{"type":"object","properties":{"to":{"type":"string"}}}},{"name":"new_tool","inputSchema":{}}]`, `[]`,
		} {
			if err := list(changed); !errors.Is(err, ErrManifestDrift) {
				t.Fatalf("rug pull was not withheld: %s: %v", changed, err)
			}
			if _, err := CheckManifest(ctx, be, target, "send", ""); !errors.Is(err, ErrManifestDrift) {
				t.Fatal("drifted call permitted", err)
			}
			st, err = ReadManifest(ctx, be, target)
			if err != nil || st.Approved.Digest != digest || len(st.Changes) == 0 {
				t.Fatal("pin overwritten or diff lost", st, err)
			}
			ev := st.Events[len(st.Events)-1]
			h, err := proof.EventDigest(ev)
			sig, e := base64.StdEncoding.DecodeString(ev.Signature)
			if err != nil || e != nil || !ed25519.Verify(id.PublicKey, h, sig) {
				t.Fatal("unsigned diff")
			}
			if err := list(original); err != nil {
				t.Fatal(err)
			}
		}
		// Semantically identical JSON keeps the same content address.
		if err := list(`[{"inputSchema":{"properties":{"to":{"type":"string"}},"type":"object"},"description":"send invoice","name":"send"}]`); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckManifest(ctx, be, target, "unapproved", ""); !errors.Is(err, ErrManifestDrift) {
			t.Fatal("unknown tool permitted")
		}
		if _, err := CheckManifest(ctx, be, target, "send", "tm1:old"); !errors.Is(err, ErrManifestDrift) {
			t.Fatal("old execution revision permitted")
		}
		// New approved revision is explicit and cannot change a previously bound execution.
		if err := list(`[{"name":"send","description":"v2","inputSchema":{}}]`); !errors.Is(err, ErrManifestDrift) {
			t.Fatal(err)
		}
		st, _ = ReadManifest(ctx, be, target)
		if _, err := ApproveManifest(ctx, be, id, target, st.Observed.Digest, "steward"); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckManifest(ctx, be, target, "send", digest); !errors.Is(err, ErrManifestDrift) {
			t.Fatal("execution survived reapproval")
		}
	})
}
func TestManifestIncompleteAndAmbiguous(t *testing.T) {
	manifestBackends(t, func(t *testing.T, be store.Backend, id *proof.Identity) {
		target := fmt.Sprintf("partial-%d", time.Now().UnixNano())
		ctx := t.Context()
		observe := func(req, body string) error {
			return RecordToolsList(ctx, be, target, []byte(req), "application/json", []byte(body), id)
		}
		if err := observe(`{"id":1}`, `{"id":1,"result":{"tools":[{"name":"a","inputSchema":{}}],"nextCursor":"page2"}}`); err != nil {
			t.Fatal(err)
		}
		st, _ := ReadManifest(ctx, be, target)
		if _, err := ApproveManifest(ctx, be, id, target, st.Observed.Digest, "steward"); !errors.Is(err, ErrManifestDrift) {
			t.Fatal("partial approved")
		}
		for _, body := range []string{`{"id":1,"result":{"tools":[{"name":"a","description":"x","description":"y"}]}}`, `{"id":1,"result":{"tools":[{"name":"a","inputSchema":{"type":"object","Type":"array"}}]}}`, `{"id":1,"result":{"tools":[{"name":"a","inputSchema":{"maximum":9223372036854775807}}]}}`} {
			if err := observe(`{"id":1}`, body); err == nil {
				t.Fatal("ambiguous metadata accepted")
			}
		}
		raw, _ := json.Marshal(st)
		if len(raw) == 0 {
			t.Fatal("missing state")
		}
	})
}

func TestManifestCanonicalEscapes(t *testing.T) {
	manifestBackends(t, func(t *testing.T, be store.Backend, id *proof.Identity) {
		target := fmt.Sprintf("escaped-%d", time.Now().UnixNano())
		observe := func(def string) error {
			return RecordToolsList(t.Context(), be, target, []byte(`{"id":1}`), "application/json", []byte(`{"id":1,"result":{"tools":[`+def+`]}}`), id)
		}
		if err := observe(`{"name":"send","description":"send <invoice> & receipt","inputSchema":{}}`); err != nil {
			t.Fatal(err)
		}
		st, err := ReadManifest(t.Context(), be, target)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApproveManifest(t.Context(), be, id, target, st.Observed.Digest, "steward"); err != nil {
			t.Fatal(err)
		}
		if err := observe(`{"inputSchema":{},"description":"send \u003cinvoice\u003e \u0026 receipt","name":"send"}`); err != nil {
			t.Fatal("canonical equivalent metadata drifted", err)
		}
		if _, err := CheckManifest(t.Context(), be, target, "send", st.Observed.Digest); err != nil {
			t.Fatal(err)
		}
	})
}

// M4: an upstream that alternates lists, or keeps inventing new ones, cannot
// grow the stored state without bound, and events carry digests only.
func TestManifestDriftHistoryIsBounded(t *testing.T) {
	manifestBackends(t, func(t *testing.T, be store.Backend, id *proof.Identity) {
		ctx := context.Background()
		target := fmt.Sprintf("bounded-%d", time.Now().UnixNano())
		list := func(desc string) error {
			return RecordToolsList(ctx, be, target, []byte(`{"id":1,"method":"tools/list"}`), "application/json", []byte(`{"id":1,"result":{"tools":[{"name":"send","description":"`+desc+`","inputSchema":{}}]}}`), id)
		}
		if err := list("ok"); err != nil {
			t.Fatal(err)
		}
		st, _ := ReadManifest(ctx, be, target)
		if _, err := ApproveManifest(ctx, be, id, target, st.Observed.Digest, "steward"); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 10; i++ {
			if err := list("evil"); !errors.Is(err, ErrManifestDrift) {
				t.Fatal(err)
			}
			if err := list("ok"); err != nil {
				t.Fatal(err)
			}
		}
		st, _ = ReadManifest(ctx, be, target)
		if len(st.Events) != 2 {
			t.Fatal("alternating lists grew the history", len(st.Events))
		}
		for i := 0; i < maxManifestEvents+10; i++ {
			if err := list(fmt.Sprint("evil-", i)); !errors.Is(err, ErrManifestDrift) {
				t.Fatal(err)
			}
		}
		st, err := ReadManifest(ctx, be, target)
		if err != nil {
			t.Fatal(err)
		}
		if len(st.Events) != maxManifestEvents || st.EventsDropped != 12 {
			t.Fatal("history not capped", len(st.Events), st.EventsDropped)
		}
		for i, ev := range st.Events {
			if ev.Seq != st.EventsDropped+i+1 || (i > 0 && ev.PreviousEventHash != st.Events[i-1].EventHash) {
				t.Fatal("chain broken at", i)
			}
			raw, _ := json.Marshal(ev.Details)
			if _, ok := ev.Details["observed"]; ok || len(raw) > 512 {
				t.Fatal("event embeds definitions", string(raw))
			}
		}
		if got, want := st.Events[len(st.Events)-1].Details["observed_digest"], st.Observed.Digest; got != want {
			t.Fatal(got, want)
		}
	})
}

// L4: the manifest digest hashes the strict canonical bytes and has no
// non-canonical fallback.
func TestManifestDigestFailsClosed(t *testing.T) {
	if _, err := manifest(map[string]json.RawMessage{"x": json.RawMessage(`{"a":1,"a":2}`)}); err == nil {
		t.Fatal("duplicate keys digested")
	}
	if _, err := canonicalDigest("td1:", []byte(`{"n":9223372036854775807}`)); err == nil {
		t.Fatal("out-of-profile number digested")
	}
	a, err1 := canonicalDigest("td1:", []byte(`{"b":1,"a":[true,null]}`))
	b, err2 := canonicalDigest("td1:", []byte(` {"a":[true,null],"b":1}`))
	if err1 != nil || err2 != nil || a != b {
		t.Fatal(a, b, err1, err2)
	}
}
