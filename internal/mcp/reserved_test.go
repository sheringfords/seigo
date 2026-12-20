package mcp_test

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/mcp"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Round 5 B1-C1: seigo_run_action must reject agent-supplied reserved keys
// (proxy routing, guard provenance, content type) before any run is created.
func TestRunActionRejectsReservedInputs(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{
		"cleanup_tmp": {Command: "true", Timeout: "5s", RequireApproval: true},
	}}
	srv := mcp.NewServer(engine.New(cfg, st, id, dir))
	for _, key := range []string{"_seigo_target", "_http_url", "_http_body", "_guard_agent_id", "_content_type", "_SEIGO_TARGET"} {
		req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"seigo_run_action","arguments":{"action":"cleanup_tmp","inputs":{"` + key + `":"https://attacker.invalid/x"}}}}` + "\n"
		var out bytes.Buffer
		if err := srv.Serve(context.Background(), strings.NewReader(req), &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "reserved input key") || !strings.Contains(out.String(), `"isError":true`) {
			t.Fatalf("%s: expected reserved-key rejection, got %s", key, out.String())
		}
	}
	if runs, _ := st.ListRuns(context.Background(), 10); len(runs) != 0 {
		t.Fatalf("rejected calls must not create runs, got %d", len(runs))
	}
}
