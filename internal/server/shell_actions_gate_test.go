package server

// Shell action gate (adversarial review item 2, HIGH).
//
// Configured CLI shell actions run as the server's OS user with no sandbox:
// they can read any file that user can, including file-provider secrets.
// Executing them from HTTP control-plane routes is therefore off by default.
//
// Evidence class: implementation evidence through the real approve and probe
// routes; the "effect" is a marker file the shell command would create.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func shellGateServer(t *testing.T, allow bool) (*Server, *httptest.Server, string, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "shell-ran")
	cfg := &config.Config{Version: 1, Actions: map[string]config.Action{
		"gated_shell": {Command: "touch " + marker, RequireApproval: true},
	}}
	var warnings bytes.Buffer
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir, AllowShellActions: allow, Warnings: &warnings})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return srv, ts, marker, &warnings
}

func TestShellActions_RefusedOverHTTPByDefault(t *testing.T) {
	srv, ts, marker, warnings := shellGateServer(t, false)
	if warnings.Len() != 0 {
		t.Fatalf("no warning expected when shell actions are off: %q", warnings.String())
	}
	res, err := srv.engine.Run(context.Background(), engine.RunRequest{ActionName: "gated_shell", IdempotencyKey: "k1", Inputs: map[string]string{}, Actor: "cli"})
	if err != nil || !res.AwaitingApproval {
		t.Fatalf("submit: %+v %v", res, err)
	}
	for _, route := range []string{"/approve", "/probe"} {
		resp, err := http.Post(ts.URL+"/v1/runs/"+res.Run.ID+route, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || body["type"] != problemTypeShellActionsDisabled {
			t.Fatalf("%s: expected 403 shell-actions-disabled, got %d %v", route, resp.StatusCode, body)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("shell command executed despite the gate (stat err=%v)", err)
	}
	run, err := srv.engine.GetRunReadOnly(context.Background(), res.Run.ID)
	if err != nil || run.State != engine.StateAwaitingApproval {
		t.Fatalf("refused approval must leave the run awaiting approval: %+v %v", run, err)
	}
}

func TestShellActions_OptInRunsAndWarnsLoudly(t *testing.T) {
	srv, ts, marker, warnings := shellGateServer(t, true)
	out := warnings.String()
	for _, want := range []string{"WARNING", "--allow-shell-actions", "NOT SANDBOXED", "NO credential isolation"} {
		if !strings.Contains(out, want) {
			t.Fatalf("startup warning missing %q: %q", want, out)
		}
	}
	res, err := srv.engine.Run(context.Background(), engine.RunRequest{ActionName: "gated_shell", IdempotencyKey: "k1", Inputs: map[string]string{}, Actor: "cli"})
	if err != nil || !res.AwaitingApproval {
		t.Fatalf("submit: %+v %v", res, err)
	}
	resp, err := http.Post(ts.URL+"/v1/runs/"+res.Run.ID+"/approve", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("opted-in approve: %d", resp.StatusCode)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("opted-in shell action did not run: %v", err)
	}
}
