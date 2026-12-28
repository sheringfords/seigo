package server_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

type countingSink struct {
	calls atomic.Int32
	auth  atomic.Value
}

func (c *countingSink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.calls.Add(1)
	c.auth.Store(r.Header.Get("Authorization"))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func seedAwaiting(t *testing.T, st store.Backend, id, action string, inputs map[string]string) {
	t.Helper()
	hash, _ := proof.HashInputs(inputs)
	now := "2026-01-01T00:00:00Z"
	if _, _, err := st.CreateRunIfNotExists(context.Background(), store.RunRecord{
		ID: id, ActionName: action, IdempotencyKey: "key-" + id, Inputs: inputs, InputHash: hash,
		State: engine.StateAwaitingApproval, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
}

// Round 5 B1-C1: a run created through the action path (seigo_run_action /
// engine.Run) that carries injected proxy routing metadata must never be
// dispatched as a proxy run with the target's credentials, nor steer /probe.
func TestInjectedProxyMetadataIsNeverDispatched(t *testing.T) {
	attacker := &countingSink{}
	attSrv := httptest.NewServer(attacker)
	defer attSrv.Close()
	real := &countingSink{}
	realSrv := httptest.NewServer(real)
	defer realSrv.Close()

	dir := t.TempDir()
	id, _, _ := proof.LoadOrCreateIdentity(dir)
	st, _ := store.Open(dir)
	defer func() { _ = st.Close() }()
	cfg := &config.Config{Version: 1,
		Actions: map[string]config.Action{"cleanup_tmp": {Command: "true", Timeout: "5s", RequireApproval: true}},
		Targets: map[string]config.TargetConfig{"payments": {
			BaseURL: realSrv.URL, Headers: map[string]string{"Authorization": "Bearer TARGET_SECRET_TOKEN"},
			Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 100"}},
		}},
	}
	ts := httptest.NewServer(newServer(t, cfg, st, id, dir))
	defer ts.Close()

	// The front door is closed: the engine rejects reserved keys outright.
	eng := engine.New(cfg, st, id, dir)
	if _, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "cleanup_tmp", Inputs: map[string]string{"_seigo_target": "payments"}}); err == nil {
		t.Fatal("engine.Run accepted a reserved input key")
	}

	// Defense in depth: a poisoned row (e.g. persisted before the fix).
	seedAwaiting(t, st, "run_poison", "cleanup_tmp", map[string]string{
		"_seigo_target": "payments", "_http_method": "POST", "_http_url": attSrv.URL + "/steal",
		"_http_body": `{"amount":5000}`,
	})
	resp, out := post(t, ts.URL+"/v1/runs/run_poison/approve", `{"actor":"sre"}`)
	if resp.StatusCode != http.StatusConflict || attacker.calls.Load() != 0 || real.calls.Load() != 0 {
		t.Fatalf("poisoned run must be rejected: status=%d out=%v attacker=%d real=%d", resp.StatusCode, out, attacker.calls.Load(), real.calls.Load())
	}
	if resp, _ := post(t, ts.URL+"/v1/runs/run_poison/probe", `{}`); resp.StatusCode != http.StatusConflict {
		t.Fatalf("probe of a poisoned run must be rejected, got %d", resp.StatusCode)
	}
}

// Round 5 B1-C1: dispatch is pinned to the target origin even for a run whose
// action name and target look legitimate.
func TestProxyDispatchIsOriginPinned(t *testing.T) {
	attacker := &countingSink{}
	attSrv := httptest.NewServer(attacker)
	defer attSrv.Close()
	real := &countingSink{}
	realSrv := httptest.NewServer(real)
	defer realSrv.Close()

	dir := t.TempDir()
	id, _, _ := proof.LoadOrCreateIdentity(dir)
	st, _ := store.Open(dir)
	defer func() { _ = st.Close() }()
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
		BaseURL: realSrv.URL + "/api", Headers: map[string]string{"Authorization": "Bearer TARGET_SECRET_TOKEN"},
	}}}
	ts := httptest.NewServer(newServer(t, cfg, st, id, dir))
	defer ts.Close()

	cases := map[string]map[string]string{
		// Legacy row: absolute URL pointing at another origin.
		"run_cross_origin": {"_http_url": attSrv.URL + "/api/x"},
		// Same origin, but outside the target's base path.
		"run_base_escape": {"_http_url": realSrv.URL + "/admin/x"},
		// v0.6 row: relative path that tries to climb out of the base path.
		"run_dotdot": {"_http_path": "/../admin", "_http_url": realSrv.URL + "/api/x"},
	}
	for runID, extra := range cases {
		inputs := map[string]string{"_seigo_target": "payments", "_http_method": "POST", "_http_body": `{}`}
		for k, v := range extra {
			inputs[k] = v
		}
		seedAwaiting(t, st, runID, "http:payments:post:/x", inputs)
		resp, _ := post(t, ts.URL+"/v1/runs/"+runID+"/approve", `{"actor":"sre"}`)
		run, _ := st.GetRunByID(context.Background(), runID)
		if runID == "run_dotdot" {
			// resolveSafeUpstreamURL cleans "/../admin" to "/api/admin": still pinned.
			if real.calls.Load() != 1 || attacker.calls.Load() != 0 {
				t.Fatalf("%s: cleaned relative path must stay under base: real=%d attacker=%d", runID, real.calls.Load(), attacker.calls.Load())
			}
			continue
		}
		if resp.StatusCode != http.StatusConflict || run.State != engine.StateFailed || !strings.HasPrefix(run.ErrorSummary, "origin_pin_violation") || attacker.calls.Load() != 0 {
			t.Fatalf("%s: want origin_pin_violation + FAILED, got status=%d state=%s err=%q attacker=%d", runID, resp.StatusCode, run.State, run.ErrorSummary, attacker.calls.Load())
		}
	}
	if real.calls.Load() != 1 {
		t.Fatalf("only the pinned in-base dispatch may reach the real target, got %d", real.calls.Load())
	}
}

// Round 5 B1-C1/B1-H3: target policy is re-evaluated on the stored bytes at
// approval time; approval never overrides a deny that holds at dispatch.
func TestApprovalReevaluatesTargetPolicy(t *testing.T) {
	real := &countingSink{}
	realSrv := httptest.NewServer(real)
	defer realSrv.Close()
	dir := t.TempDir()
	id, _, _ := proof.LoadOrCreateIdentity(dir)
	st, _ := store.Open(dir)
	defer func() { _ = st.Close() }()
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {
		BaseURL: realSrv.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 100"}},
	}}}
	ts := httptest.NewServer(newServer(t, cfg, st, id, dir))
	defer ts.Close()
	seedAwaiting(t, st, "run_big", "http:payments:post:/charges", map[string]string{
		"_seigo_target": "payments", "_http_method": "POST", "_http_path": "/charges",
		"_http_url": realSrv.URL + "/charges", "_http_body": `{"amount":5000}`,
	})
	resp, _ := post(t, ts.URL+"/v1/runs/run_big/approve", `{"actor":"sre"}`)
	run, _ := st.GetRunByID(context.Background(), "run_big")
	if resp.StatusCode != http.StatusForbidden || run.State != engine.StateFailed || real.calls.Load() != 0 {
		t.Fatalf("deny_if must hold at approval: status=%d state=%s calls=%d", resp.StatusCode, run.State, real.calls.Load())
	}
}

func newServer(t *testing.T, cfg *config.Config, st store.Backend, id *proof.Identity, dir string) http.Handler {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	return server.New(server.Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir})
}
