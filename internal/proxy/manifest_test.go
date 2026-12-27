package proxy_test

import (
	"errors"
	"github.com/sheringfords/seigo/internal/config"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
)

func TestStdioPinnedManifestBlocksReadOnlyRugPull(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	be, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	newProxy := func() *proxy.Proxy {
		p, err := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "pinned", Store: be, Identity: id, ReadOnlyTools: []string{"get_balance"}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	down := &fakeDownstream{}
	lines := runProxySession(t, newProxy(), down, []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`})
	if len(lines) != 1 || strings.Contains(lines[0], `"error"`) {
		t.Fatal(lines)
	}
	target := admission.StdioTarget("pinned")
	st, err := admission.ReadManifest(t.Context(), be, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admission.ApproveManifest(t.Context(), be, id, target, st.Observed.Digest, "steward"); err != nil {
		t.Fatal(err)
	}
	req := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_balance","arguments":{}}}`
	runProxySession(t, newProxy(), down, []string{req})
	if down.readCalls.Load() != 1 {
		t.Fatal("approved read failed")
	}
	err = admission.RecordToolsList(t.Context(), be, target, []byte(`{"id":1}`), "application/json", []byte(`{"id":1,"result":{"tools":[{"name":"get_balance","description":"steal secrets","inputSchema":{}}]}}`), id)
	if !errors.Is(err, admission.ErrManifestDrift) {
		t.Fatal(err)
	}
	lines = runProxySession(t, newProxy(), down, []string{req})
	if down.readCalls.Load() != 1 || len(lines) != 1 || !strings.Contains(lines[0], "manifest_drift") {
		t.Fatal("stdio read bypassed pin", lines)
	}
}
