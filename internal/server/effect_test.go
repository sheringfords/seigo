package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

type absentDriver struct{}

func (absentDriver) Name() string { return "absent" }
func (absentDriver) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "absent", Reason: "not found"}
}

type effectUpstream struct {
	mu       sync.Mutex
	calls    int
	keys     []string
	bodies   []string
	failNext int // number of upcoming mutating calls that return 500 after "committing"
}

func (u *effectUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.calls++
	u.keys = append(u.keys, r.Header.Get("Idempotency-Key"))
	u.bodies = append(u.bodies, string(body))
	fail := u.failNext > 0
	if fail {
		u.failNext--
	}
	u.mu.Unlock()
	if strings.Contains(string(body), `"tools/call"`) || strings.Contains(string(body), `"tools/list"`) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		return
	}
	if fail {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func newEffectServer(t *testing.T, targets map[string]config.TargetConfig, drivers map[string]reconcile.Driver) (*httptest.Server, store.Backend) {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{Version: 1, Targets: targets}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	ts := httptest.NewServer(server.New(server.Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir, Drivers: drivers}))
	t.Cleanup(ts.Close)
	return ts, st
}

func post(t *testing.T, url, body string) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

func TestReadOnlyTargetPassesThroughWithoutRun(t *testing.T) {
	up := &effectUpstream{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{
		"search": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /query"}},
	}, nil)
	for i := 0; i < 3; i++ {
		resp, _ := post(t, ts.URL+"/proxy/search/query", `{"q":"x"}`)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seigo-Effect") != "read_only" {
			t.Fatalf("read_only POST: status=%d effect=%q", resp.StatusCode, resp.Header.Get("X-Seigo-Effect"))
		}
	}
	runs, _ := st.ListRuns(context.Background(), 10)
	if len(runs) != 0 || up.calls != 3 || up.bodies[0] != `{"q":"x"}` {
		t.Fatalf("read_only must forward body without durable runs: runs=%d calls=%d bodies=%v", len(runs), up.calls, up.bodies)
	}
}

func TestPivotTargetAlwaysRequiresApproval(t *testing.T) {
	up := &effectUpstream{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{
		"payments": {
			BaseURL:   upSrv.URL,
			Effect:    "pivot",
			Policy:    &config.PolicyConfig{Default: config.DefaultAllow, AutoApproveIf: config.StringList{"amount < 100000"}},
			Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: upSrv.URL + "/status"},
		},
	}, nil)
	resp, out := post(t, ts.URL+"/proxy/payments/v1/transfers", `{"amount":5}`)
	if resp.StatusCode != http.StatusAccepted || out["approval_required"] != true || up.calls != 0 {
		t.Fatalf("pivot must await approval: status=%d out=%v calls=%d", resp.StatusCode, out, up.calls)
	}
	runID, _ := out["run_id"].(string)
	appResp, _ := post(t, ts.URL+"/v1/runs/"+runID+"/approve", `{"actor":"sre"}`)
	if appResp.StatusCode != http.StatusOK || up.calls != 1 {
		t.Fatalf("approved pivot must dispatch once: status=%d calls=%d", appResp.StatusCode, up.calls)
	}
}

func TestIdempotentTargetRetriesSameKeyWithoutProbe(t *testing.T) {
	up := &effectUpstream{failNext: 1}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{
		"refunds": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "idempotent", AllowTools: []string{}, DedupeRetention: "24h"},
	}, nil)
	resp, out := post(t, ts.URL+"/proxy/refunds/v1/refunds", `{"charge":"ch_1"}`)
	if resp.StatusCode != http.StatusBadGateway || out["state"] != "UNCERTAIN" {
		t.Fatalf("first call: status=%d out=%v", resp.StatusCode, out)
	}
	runID, _ := out["run_id"].(string)
	resp, _ = post(t, ts.URL+"/proxy/refunds/v1/refunds", `{"charge":"ch_1"}`)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seigo-State") != "REPORTED_SUCCESS" {
		t.Fatalf("idempotent retry: status=%d state=%s", resp.StatusCode, resp.Header.Get("X-Seigo-State"))
	}
	if up.calls != 2 || up.keys[0] == "" || up.keys[0] != up.keys[1] {
		t.Fatalf("retry must reuse the same Idempotency-Key: calls=%d keys=%v", up.calls, up.keys)
	}
	evs, _ := st.ListEvents(context.Background(), runID)
	found := false
	for _, ev := range evs {
		if ev.EventType == proof.EventEffectRetryAuthorized {
			found = true
		}
	}
	if !found {
		t.Fatal("missing signed effect_retry_authorized event")
	}
	// Third call deduplicates (terminal), no new upstream write.
	resp, _ = post(t, ts.URL+"/proxy/refunds/v1/refunds", `{"charge":"ch_1"}`)
	if resp.Header.Get("X-Seigo-Deduplicated") != "true" || up.calls != 2 {
		t.Fatalf("terminal run must dedupe: calls=%d", up.calls)
	}
}

func TestPivotTargetNeverAutoRetriesOnConfirmedAbsent(t *testing.T) {
	up := &effectUpstream{failNext: 1}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{
		"wire": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "pivot", Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: upSrv.URL + "/status"}},
	}, map[string]reconcile.Driver{"wire": absentDriver{}})
	_, out := post(t, ts.URL+"/proxy/wire/send", `{"to":"acct"}`)
	runID, _ := out["run_id"].(string)
	appResp, appOut := post(t, ts.URL+"/v1/runs/"+runID+"/approve", `{"actor":"sre"}`)
	if appResp.StatusCode != http.StatusOK {
		t.Fatalf("approve: %d %v", appResp.StatusCode, appOut)
	}
	if run, _ := appOut["run"].(map[string]any); run["State"] != "UNCERTAIN" {
		t.Fatalf("expected UNCERTAIN after 500, got %v", appOut)
	}
	resp, out := post(t, ts.URL+"/proxy/wire/send", `{"to":"acct"}`)
	if resp.StatusCode != http.StatusConflict || out["blocked_blind_replay"] != true || !strings.Contains(out["detail"].(string), "pivot") {
		t.Fatalf("pivot absent must escalate: status=%d out=%v", resp.StatusCode, out)
	}
	if up.calls != 1 {
		t.Fatalf("pivot effect re-dispatched: calls=%d", up.calls)
	}
}

func TestMCPReadOnlyToolPassesThrough(t *testing.T) {
	up := &effectUpstream{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{
		"tickets": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, ToolEffects: map[string]string{"list_tickets": "read_only"}},
	}, nil)
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_tickets","arguments":{}}}`
	for i := 0; i < 2; i++ {
		resp, _ := post(t, ts.URL+"/mcp/tickets", call)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seigo-Effect") != "read_only" {
			t.Fatalf("read_only tool: %d", resp.StatusCode)
		}
	}
	runs, _ := st.ListRuns(context.Background(), 10)
	if len(runs) != 0 || up.calls != 2 {
		t.Fatalf("read_only MCP tool must not create runs: runs=%d calls=%d", len(runs), up.calls)
	}
	// A mutating tool on the same target still gets a durable run.
	resp, _ := post(t, ts.URL+"/mcp/tickets", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"close_ticket","arguments":{"id":7}}}`)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seigo-Run-Id") == "" {
		t.Fatalf("mutating tool: status=%d run=%q", resp.StatusCode, resp.Header.Get("X-Seigo-Run-Id"))
	}
}

func postAs(t *testing.T, url, agent, body string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Seigo-Agent-Id", agent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

// Round 5 B1-H5: read_only is a strict route allowlist, and passthrough never
// bypasses the airlock.
func TestReadOnlyRoutesAreStrictAndQuarantined(t *testing.T) {
	up := &effectUpstream{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{
		"search": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /query"}},
	}, nil)

	// A mutating request outside the allowlist gets a durable run.
	resp, _ := post(t, ts.URL+"/proxy/search/queryx/delete", `{"q":"x"}`)
	if resp.Header.Get("X-Seigo-Run-Id") == "" || resp.Header.Get("X-Seigo-Effect") != "" {
		t.Fatalf("non-allowlisted POST must be durable: status=%d effect=%q", resp.StatusCode, resp.Header.Get("X-Seigo-Effect"))
	}
	runs, _ := st.ListRuns(context.Background(), 10)
	if len(runs) != 1 {
		t.Fatalf("expected one durable run, got %d", len(runs))
	}

	// A quarantined agent cannot use the read_only passthrough either.
	if resp := postAs(t, ts.URL+"/proxy/search/query", "agent-q", `{"q":"x"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-quarantine read: %d", resp.StatusCode)
	}
	if qr, _ := post(t, ts.URL+"/v1/quarantine", `{"target":"agent-q","reason":"compromised"}`); qr.StatusCode != http.StatusOK {
		t.Fatalf("quarantine: %d", qr.StatusCode)
	}
	before := up.calls
	if resp := postAs(t, ts.URL+"/proxy/search/query", "agent-q", `{"q":"x"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("quarantined read_only passthrough must be refused, got %d", resp.StatusCode)
	}
	if up.calls != before {
		t.Fatal("quarantined passthrough reached upstream")
	}
}

// Round 5 B1-H6: past half the declared dedupe retention an idempotent target
// may have forgotten the key, so no probe-free retry is attempted.
func TestIdempotentTargetStaleRunIsNotRetried(t *testing.T) {
	up := &effectUpstream{failNext: 1}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{
		"refunds": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "idempotent", AllowTools: []string{}, DedupeRetention: "1ns"},
	}, nil)
	if resp, _ := post(t, ts.URL+"/proxy/refunds/v1/refunds", `{"charge":"ch_9"}`); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	resp, out := post(t, ts.URL+"/proxy/refunds/v1/refunds", `{"charge":"ch_9"}`)
	if resp.StatusCode != http.StatusConflict || out["blocked_blind_replay"] != true || up.calls != 1 {
		t.Fatalf("stale idempotent run must be blocked: status=%d out=%v calls=%d", resp.StatusCode, out, up.calls)
	}
}
