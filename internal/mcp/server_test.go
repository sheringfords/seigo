package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/mcp"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestMCPStdioRoundTrip(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				Description: "Deploy staging",
				Command:     "echo deployed {{.service}}",
				VerifyCmd:   "echo verified {{.service}}",
				Timeout:     "5s",
			},
		},
	}
	eng := engine.New(cfg, st, id, dir)
	srv := mcp.NewServer(eng)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"seigo_list_actions","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"seigo_run_action","arguments":{"action":"deploy.staging","idempotency_key":"mcp-key-1","inputs":{"service":"billing"}}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 JSON-RPC responses (notification has none), got %d:\n%s", len(lines), out.String())
	}

	// Parse tool call result for seigo_run_action (response #4).
	var runResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &runResp); err != nil {
		t.Fatalf("unmarshal runResp: %v", err)
	}
	if runResp.Result.IsError || len(runResp.Result.Content) == 0 {
		t.Fatalf("unexpected error in seigo_run_action: %s", lines[3])
	}

	var runData struct {
		RunID string `json:"run_id"`
		State string `json:"state"`
	}
	if err := json.Unmarshal([]byte(runResp.Result.Content[0].Text), &runData); err != nil {
		t.Fatalf("unmarshal runData: %v", err)
	}
	if runData.State != engine.StateVerified || runData.RunID == "" {
		t.Fatalf("expected VERIFIED run, got %+v", runData)
	}

	// Follow-up round trip: seigo_get_run and seigo_get_proof (markdown).
	followup := strings.Join([]string{
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"seigo_get_run","arguments":{"run_id":"` + runData.RunID + `"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"seigo_get_proof","arguments":{"run_id":"` + runData.RunID + `","format":"markdown"}}}`,
	}, "\n") + "\n"

	out.Reset()
	if err := srv.Serve(context.Background(), strings.NewReader(followup), &out); err != nil {
		t.Fatalf("Serve followup: %v", err)
	}
	fLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(fLines) != 2 {
		t.Fatalf("expected 2 followup responses, got %d", len(fLines))
	}
	if !strings.Contains(fLines[1], "Seigo Proof Card") {
		t.Fatalf("expected markdown proof card in seigo_get_proof response, got: %s", fLines[1])
	}
}

// A repeat without a key is not the answer to a second intent.
func TestRunActionWithoutAKey(t *testing.T) {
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
	act := config.Action{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo {{.order}}", Timeout: "5s"}
	declared := act
	declared.EffectIdentity = config.IdentityFields{"order"}
	srv := mcp.NewServer(engine.New(&config.Config{Version: 1, Actions: map[string]config.Action{"pay": act, "pay.declared": declared}}, st, id, dir))
	run := func(action string) (isError bool, text string, data map[string]any) {
		t.Helper()
		var out bytes.Buffer
		line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"seigo_run_action","arguments":{"action":"` + action + `","inputs":{"order":"o1"}}}}` + "\n"
		if err := srv.Serve(t.Context(), strings.NewReader(line), &out); err != nil {
			t.Fatal(err)
		}
		var a struct {
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if err := json.Unmarshal(out.Bytes(), &a); err != nil || len(a.Result.Content) == 0 {
			t.Fatalf("%v: %s", err, out.String())
		}
		_ = json.Unmarshal([]byte(a.Result.Content[0].Text), &data)
		return a.Result.IsError, a.Result.Content[0].Text, data
	}
	if bad, text, _ := run("pay"); !bad || !strings.Contains(text, "effect_identity") {
		t.Errorf("no key and nothing declared: %s", text)
	}
	bad, text, first := run("pay.declared")
	if bad || first["duplicate"] != false {
		t.Fatalf("the first: %s", text)
	}
	if bad, text, again := run("pay.declared"); !bad || again["error"] != "duplicate_call" || again["duplicate_of"] != first["run_id"] {
		t.Errorf("the second: %s", text)
	}
}
