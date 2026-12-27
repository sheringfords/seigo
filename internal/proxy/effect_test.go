package proxy_test

import (
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
)

// TestIsReadOnlyHonoursDeclaredEffect pins the RFC-002 classification
// precedence: explicit CLI flags > seigo.yaml effect class > annotations.
func TestIsReadOnlyHonoursDeclaredEffect(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"tickets": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://127.0.0.1:1", ToolEffects: map[string]string{
			"search":       "read_only",
			"close_ticket": "pivot",
			"forced_ro":    "pivot",
			"forced_mut":   "read_only",
		}},
	}}
	p, err := proxy.New(proxy.Options{
		Scope:         "tickets",
		Config:        cfg,
		Store:         st,
		Identity:      id,
		WorkDir:       dir,
		ReadOnlyTools: []string{"forced_ro"},
		MutatingTools: []string{"forced_mut"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"search":       true,  // declared read_only
		"close_ticket": false, // declared pivot
		"forced_ro":    true,  // CLI flag wins over declared pivot
		"forced_mut":   false, // CLI flag wins over declared read_only
		"undeclared":   false, // fail-closed default
	}
	for tool, want := range cases {
		if got := p.IsReadOnly(tool); got != want {
			t.Errorf("IsReadOnly(%q) = %v, want %v", tool, got, want)
		}
	}
}
