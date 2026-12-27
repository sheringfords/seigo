package proxy_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
)

// The stdio proxy sends no write for which nobody decided. PolicyDefault fills
// in only where seigo.yaml says nothing.
func TestStdioPolicyDefault(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(filepath.Join(dir, config.DefaultStateDir))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, config.DefaultStateDir))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	target := func(tc config.TargetConfig) *config.Config {
		tc.BaseURL = "http://127.0.0.1:1"
		return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"bank": tc}}
	}
	for i, c := range []struct {
		name, def, want string
		cfg             *config.Config
	}{
		{"nothing said", "", "policy", nil},
		{"deny", config.DefaultDeny, "policy", nil},
		{"require_approval", config.DefaultRequireApproval, "approval_required", nil},
		{"allow", config.DefaultAllow, "transferred", nil},
		{"seigo.yaml names another server", "", "policy", &config.Config{Version: 1}},
		{"a target without a policy", config.DefaultAllow, "transferred", target(config.TargetConfig{})},
		{"the file denies", config.DefaultAllow, "policy", target(config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultDeny}})},
		{"the file has a rule", config.DefaultAllow, "policy", target(config.TargetConfig{Policy: &config.PolicyConfig{DenyIf: config.StringList{"amount > 1"}}})},
		{"the file holds", config.DefaultAllow, "approval_required", target(config.TargetConfig{RequireApproval: true})},
		{"the file allows", config.DefaultDeny, "transferred", target(config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}})},
	} {
		p, err := proxy.New(proxy.Options{Scope: "bank", CallTimeout: 2 * time.Second, WorkDir: dir, Store: st, Identity: id, Config: c.cfg, PolicyDefault: c.def})
		if err != nil {
			t.Fatal(err)
		}
		down := &fakeDownstream{}
		out := strings.Join(runProxySession(t, p, down, []string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"transfer_funds","arguments":{"amount":` + string(rune('2'+i%8)) + strings.Repeat("0", i) + `}}}`,
		}), "\n")
		if sent := down.writeCalls.Load() == 1; !strings.Contains(out, c.want) || sent != (c.want == "transferred") {
			t.Errorf("%s: sent=%v\n%s", c.name, sent, out)
		}
	}
	if _, err := proxy.New(proxy.Options{Scope: "bank", WorkDir: dir, Store: st, Identity: id, PolicyDefault: "yes"}); err == nil {
		t.Error("an unknown default was taken")
	}
}
