package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestManifestLocalCLI(t *testing.T) {
	t.Setenv("SEIGO_DSN", "")
	dir := t.TempDir()
	be, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := admission.RecordToolsList(t.Context(), be, "stdio:test", []byte(`{"id":1}`), "application/json", []byte(`{"id":1,"result":{"tools":[{"name":"read","inputSchema":{}}]}}`), id); err != nil {
		t.Fatal(err)
	}
	out, code := output(t, func() int { return cmdManifest([]string{"show", "stdio:test", "--state", dir}) })
	var st admission.ManifestState
	if err := json.Unmarshal([]byte(out), &st); err != nil || code != 0 || st.Observed == nil {
		t.Fatal(out, code, err)
	}
	if _, code := output(t, func() int {
		return cmdManifest([]string{"approve", "stdio:test", "--state", dir, "--digest", st.Observed.Digest})
	}); code != 0 {
		t.Fatal(code)
	}
	if _, err := admission.CheckManifest(context.Background(), be, "stdio:test", "read", st.Observed.Digest); err != nil {
		t.Fatal(err)
	}
	if _, code := output(t, func() int {
		return cmdManifest([]string{"approve", "stdio:test", "--state", dir, "--digest", "tm1:stale"})
	}); code == 0 {
		t.Fatal("CLI stale approval")
	}
}
func TestManifestAndMemoryRemoteCLI(t *testing.T) {
	t.Setenv("SEIGO_TOKEN", "operator-fixture")
	seen := []string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer operator-fixture" {
			t.Error("operator auth not sent")
		}
		seen = append(seen, r.Method+" "+r.URL.Path)
		if r.Method == "POST" {
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("missing operator body")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	for _, call := range []func() int{
		func() int {
			return cmdManifest([]string{"approve", "stdio:test", "--server", ts.URL, "--digest", "tm1:reviewed"})
		},
		func() int { return cmdMemory([]string{"revoke", "principal:/writer", "--server", ts.URL}) },
		func() int { return cmdMemory([]string{"influence", "principal:/writer", "--server", ts.URL}) },
	} {
		if _, code := output(t, call); code != 0 {
			t.Fatal(code)
		}
	}
	if strings.Join(seen, ",") != "POST /v1/manifests/stdio:test/approve,POST /v1/memory/revoke,GET /v1/memory/influence" {
		t.Fatal(seen)
	}
}
