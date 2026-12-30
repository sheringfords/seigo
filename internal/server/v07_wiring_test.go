package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

func v07Server(t *testing.T, opts Options) *Server {
	t.Helper()
	return v07ServerOn(t, opts, store.OpenTestCopy)
}

// v07DurableServer is v07Server for tests of what is left after a crash.
func v07DurableServer(t *testing.T, opts Options) *Server {
	t.Helper()
	return v07ServerOn(t, opts, store.Open)
}

// v07ServerOn is v07Server on opts.Store, or on a new database from open.
func v07ServerOn(t *testing.T, opts Options, open func(string) (*store.Store, error)) *Server {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Store == nil {
		st, err := open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		opts.Store = st
	}
	if opts.Config != nil {
		if err := opts.Config.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	opts.Identity = id
	opts.StateDir = dir
	opts.WorkDir = dir
	if !opts.Auth.Enabled() {
		opts.Auth = AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor", "other-test-token": "other"}}
	}
	return New(opts)
}
func v07Request(t *testing.T, client *http.Client, base, method, path, token string, body any, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, base+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := testintent.Do(client, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, data
}
func v07Status(t *testing.T, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("status %d, want %d", got, want)
	}
}
func v07TLS(t *testing.T, s *Server) (*httptest.Server, func(string, []string, ...string) *http.Client) {
	t.Helper()
	ca, key, pool := meshCA(t)
	cfg, err := TLSConfig(meshCert(t, ca, key, "server", []string{"localhost"}), pool)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.TLS = cfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	client := func(cn string, dns []string, uris ...string) *http.Client {
		cert := meshCert(t, ca, key, cn, dns, uris...)
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}
	}
	return ts, client
}
func TestV07LiveMTLSAndCNSpoof(t *testing.T) {
	s := v07Server(t, Options{Auth: AuthConfig{MTLS: true, MTLSOperators: map[string]bool{"spiffe://prod/admin": true}}})
	ts, client := v07TLS(t, s)
	status, _, body := v07Request(t, client("legacy", nil, "spiffe://prod/admin"), ts.URL, "POST", "/v1/ifc/sessions", "", nil, nil)
	v07Status(t, status, 200)
	var issued struct {
		Principal string `json:"principal"`
	}
	if json.Unmarshal(body, &issued) != nil || issued.Principal != "spiffe://prod/admin" {
		t.Fatal("SPIFFE identity not preserved")
	}
	status, _, _ = v07Request(t, client("spiffe://prod/admin", nil), ts.URL, "POST", "/v1/ifc/sessions", "", nil, nil)
	v07Status(t, status, 401)
	status, _, body = v07Request(t, client("legacy", []string{"worker.test"}), ts.URL, "POST", "/v1/ifc/sessions", "", nil, nil)
	v07Status(t, status, 200)
	if json.Unmarshal(body, &issued) != nil || issued.Principal != "dns:worker.test" {
		t.Fatal("DNS namespace not preserved")
	}
	status, _, _ = v07Request(t, client("legacy", []string{"worker.test"}), ts.URL, "POST", "/v1/epochs/start", "", map[string]any{"session_id": "denied"}, nil)
	v07Status(t, status, 403)
}
func TestV07LiveDPoPBindVerifyReplayAndRotation(t *testing.T) {
	s := v07Server(t, Options{RequireDPoP: true, Auth: AuthConfig{MTLS: true, OperatorTokens: map[string]string{"bootstrap-operator-test": "bootstrap"}, MTLSOperators: map[string]bool{"spiffe://prod/supervisor": true}}})
	ts, client := v07TLS(t, s)
	s.publicURL = ts.URL
	supervisor := client("", nil, "spiffe://prod/supervisor")
	worker := client("", nil, "spiffe://prod/worker")
	key, err := lease.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	bind := map[string]any{"workload_id": "spiffe://prod/worker", "boot_id": "boot-one", "jkt": key.Thumbprint(), "expected_epoch": 0}
	status, _, _ := v07Request(t, worker, ts.URL, "POST", "/v1/devices/bind", "", bind, nil)
	v07Status(t, status, 403)
	status, _, _ = v07Request(t, worker, ts.URL, "POST", "/v1/devices/bind", "bootstrap-operator-test", bind, nil)
	v07Status(t, status, 403)
	status, _, body := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", bind, nil)
	v07Status(t, status, 201)
	var issued struct {
		Token   string              `json:"access_token"`
		Binding lease.DeviceBinding `json:"binding"`
	}
	if json.Unmarshal(body, &issued) != nil || issued.Token == "" {
		t.Fatal("missing issued token")
	}
	path := "/v1/ifc/sessions"
	proof, err := key.Proof("POST", ts.URL+path, issued.Token, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": proof})
	v07Status(t, status, 200)
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": proof})
	v07Status(t, status, 401)
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, nil)
	v07Status(t, status, 401)
	wrong, _ := lease.NewDeviceKey()
	badProof, _ := wrong.Proof("POST", ts.URL+path, issued.Token, "", time.Now())
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": badProof})
	v07Status(t, status, 401)
	// A proof for a different origin is rejected even if Host/forwarded headers claim it.
	badProof, _ = key.Proof("POST", "https://untrusted.invalid"+path, issued.Token, "", time.Now())
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": badProof, "X-Forwarded-Host": "untrusted.invalid"})
	v07Status(t, status, 401)
	bind["jkt"] = wrong.Thumbprint()
	bind["boot_id"] = "boot-two"
	bind["expected_epoch"] = 1
	status, _, _ = v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", bind, nil)
	v07Status(t, status, 201)
	proof, _ = key.Proof("POST", ts.URL+path, issued.Token, "", time.Now())
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, issued.Token, nil, map[string]string{"DPoP": proof})
	v07Status(t, status, 401)
}
func TestV07LiveMemoryIsolationTaintAndAutomaticRollbacks(t *testing.T) {
	s := v07Server(t, Options{})
	ts := httptest.NewServer(s)
	defer ts.Close()
	client := ts.Client()
	call := func(method, path, token string, body any) (int, []byte) {
		status, _, data := v07Request(t, client, ts.URL, method, path, token, body, nil)
		return status, data
	}
	status, _ := call("POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "memory-session"})
	v07Status(t, status, 201)
	status, _ = call("POST", "/v1/epochs/advance", "operator-test-token", map[string]any{"session_id": "memory-session"})
	v07Status(t, status, 200)
	entry := memory.Entry{ID: "epoch-entry", Content: "trusted fact", Provenance: memory.TrustedUser, SessionID: "memory-session", Epoch: 2, BranchID: "main", EntryKind: memory.Fact}
	status, _ = call("POST", "/v1/memory", "operator-test-token", entry)
	v07Status(t, status, 201)
	status, body := call("GET", "/v1/memory/query", "operator-test-token", nil)
	v07Status(t, status, 200)
	var entries []memory.Entry
	if json.Unmarshal(body, &entries) != nil || len(entries) != 1 {
		t.Fatal("live trusted memory was not readable")
	}
	status, body = call("GET", "/v1/memory/query", "other-test-token", nil)
	v07Status(t, status, 200)
	if json.Unmarshal(body, &entries) != nil || len(entries) != 0 {
		t.Fatal("cross-principal memory leaked")
	}
	status, _ = call("GET", "/v1/memory/query?principal=supervisor", "other-test-token", nil)
	v07Status(t, status, 403)
	status, _ = call("POST", "/v1/epochs/rollback", "operator-test-token", map[string]any{"session_id": "memory-session", "to_epoch": 1, "new_branch": "clean"})
	v07Status(t, status, 200)
	_, body = call("GET", "/v1/memory/query", "operator-test-token", nil)
	if json.Unmarshal(body, &entries) != nil || len(entries) != 0 {
		t.Fatal("epoch memory survived rollback")
	}
	entry.ID = "late-epoch"
	status, _ = call("POST", "/v1/memory", "operator-test-token", entry)
	v07Status(t, status, 409)
	status, _ = call("POST", "/v1/tx", "operator-test-token", map[string]any{"tx_id": "memory-tx"})
	v07Status(t, status, 201)
	status, _ = call("POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "other-session"})
	v07Status(t, status, 201)
	entry.ID = "tx-entry"
	entry.SessionID = "other-session"
	entry.Epoch = 1
	entry.BranchID = "main"
	entry.TxID = "memory-tx"
	status, _ = call("POST", "/v1/memory", "operator-test-token", entry)
	v07Status(t, status, 201)
	status, _ = call("POST", "/v1/tx/memory-tx/compensate", "operator-test-token", map[string]any{})
	v07Status(t, status, 200)
	_, body = call("GET", "/v1/memory/query", "operator-test-token", nil)
	if json.Unmarshal(body, &entries) != nil || len(entries) != 0 {
		t.Fatal("saga memory survived compensation")
	}
	status, _ = call("POST", "/v1/tx/memory-tx/compensate", "operator-test-token", map[string]any{})
	v07Status(t, status, 200)
	// Principal taint must be joined into writes even without an IFC session header.
	_, err := s.ifcTracker.TaintPrincipal(context.Background(), "supervisor", "tool", ifc.MustLabelSet(ifc.LabelUntrustedToolOutput))
	if err != nil {
		t.Fatal(err)
	}
	entry.ID = "tainted"
	entry.TxID = ""
	status, _ = call("POST", "/v1/memory", "operator-test-token", entry)
	v07Status(t, status, 201)
	_, body = call("GET", "/v1/memory/query", "operator-test-token", nil)
	if json.Unmarshal(body, &entries) != nil || len(entries) != 1 || !entries[0].TaintLabels.HasUntrusted() {
		t.Fatal("write taint was lost")
	}
}
func TestV07LiveSignedWebhookApproval(t *testing.T) {
	var writes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writes.Add(1); _, _ = io.WriteString(w, `{"ok":true}`) }))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"approval": {BaseURL: upstream.URL, RequireApproval: true}}}})
	inbound := []byte(strings.Repeat("i", 32))
	webhook, err := notify.NewWebhook(s.store, []byte(strings.Repeat("o", 32)), inbound)
	if err != nil {
		t.Fatal(err)
	}
	s.notifyWebhook = webhook
	s.webhookURL = "https://127.0.0.1:1/unavailable"
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, headers, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/approval/write", "agent-test-token", map[string]any{"amount": 1}, nil)
	v07Status(t, status, 202)
	if headers.Get("X-Seigo-Notify-Status") != "queued" || writes.Load() != 0 {
		t.Fatal("approval notification hook missing or effect dispatched")
	}
	var pending struct {
		RunID string `json:"run_id"`
	}
	if json.Unmarshal(body, &pending) != nil || pending.RunID == "" {
		t.Fatal("missing pending run")
	}
	unauthorizedEvent, err := webhook.Prepare(context.Background(), pending.RunID, notify.ApprovalPending, "approval.pending", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	unauthorized := notify.Callback{Kind: notify.ApprovalPending, EventID: pending.RunID, Nonce: unauthorizedEvent.Nonce, Decision: "approve", Approver: "worker"}
	unauthorizedBody, _ := json.Marshal(unauthorized)
	unauthorizedSignature, _ := notify.SignWebhook(inbound, unauthorizedBody, time.Now())
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", unauthorized, map[string]string{"X-Seigo-Signature": unauthorizedSignature})
	v07Status(t, status, 403)
	if writes.Load() != 0 {
		t.Fatal("bridge signature bypassed operator authorization")
	}
	event, err := webhook.Prepare(context.Background(), pending.RunID, notify.ApprovalPending, "approval.pending", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	callback := notify.Callback{Kind: notify.ApprovalPending, EventID: pending.RunID, Nonce: event.Nonce, Decision: "approve", Approver: "supervisor"}
	raw, _ := json.Marshal(callback)
	signature, _ := notify.SignWebhook(inbound, raw, time.Now())
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", callback, map[string]string{"X-Seigo-Signature": "invalid"})
	v07Status(t, status, 401)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", callback, map[string]string{"X-Seigo-Signature": signature})
	v07Status(t, status, 200)
	run, err := s.store.GetRunByID(context.Background(), pending.RunID)
	if err != nil || run.State != store.StateReported || writes.Load() != 1 {
		t.Fatal("callback did not execute real approval")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/webhooks/callback", "", callback, map[string]string{"X-Seigo-Signature": signature})
	v07Status(t, status, 401)
	if writes.Load() != 1 {
		t.Fatal("callback replay dispatched twice")
	}
	status, headers, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/quarantine", "operator-test-token", map[string]any{"target": "worker", "reason": "operator review"}, nil)
	v07Status(t, status, 200)
	if headers.Get("X-Seigo-Notify-Status") == "" {
		t.Fatal("quarantine notification hook missing")
	}
}
func TestV07LiveReadOnlyCacheEpochInvalidationAndWaitClass(t *testing.T) {
	var reads atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"read":`+strconv.Itoa(int(reads.Add(1)))+`}`)
	}))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"read": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, Effect: "read_only", ReadOnlyRoutes: []string{"POST /search"}}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "cache-session"}, nil)
	v07Status(t, status, 201)
	hdr := map[string]string{"X-Seigo-Session-Id": "cache-session", "X-Seigo-Epoch": "1", "X-Seigo-Branch-Id": "main"}
	for i := 0; i < 2; i++ {
		status, h, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"query": "same"}, hdr)
		v07Status(t, status, 200)
		if h.Get("X-Seigo-Wait-Class") != "fast_fenced" {
			t.Fatal("read-only wait class was not resolved")
		}
		if i == 1 && h.Get("X-Seigo-Speculation-Cache") != "hit" {
			t.Fatal("cache miss")
		}
	}
	if reads.Load() != 1 {
		t.Fatal("read-only response was not cached")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/read/search", "other-test-token", map[string]any{"query": "same"}, hdr)
	v07Status(t, status, 200)
	if reads.Load() != 2 {
		t.Fatal("cache crossed principals")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/advance", "operator-test-token", map[string]any{"session_id": "cache-session"}, nil)
	v07Status(t, status, 200)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"query": "same"}, hdr)
	v07Status(t, status, 409)
	hdr["X-Seigo-Epoch"] = "2"
	status, h, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"query": "same"}, hdr)
	v07Status(t, status, 200)
	if h.Get("X-Seigo-Speculation-Cache") == "hit" || reads.Load() != 3 {
		t.Fatal("epoch cache was not invalidated")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/rollback", "operator-test-token", map[string]any{"session_id": "cache-session", "to_epoch": 1, "new_branch": "fresh"}, nil)
	v07Status(t, status, 200)
	hdr["X-Seigo-Epoch"] = "3"
	hdr["X-Seigo-Branch-Id"] = "fresh"
	status, h, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/read/search", "agent-test-token", map[string]any{"query": "same"}, hdr)
	v07Status(t, status, 200)
	if h.Get("X-Seigo-Speculation-Cache") == "hit" || reads.Load() != 4 {
		t.Fatal("rollback cache survived")
	}
}
func TestV07LiveGitFenceConflictOwnershipAndProxyEnforcement(t *testing.T) {
	var writes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writes.Add(1); w.WriteHeader(200) }))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"git": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/acquire", "agent-test-token", map[string]any{"scopes": []string{"repo:project/pkg:api"}, "run_id": "edit-one"}, nil)
	v07Status(t, status, 201)
	var acquired struct {
		ID string `json:"lease_id"`
	}
	if json.Unmarshal(body, &acquired) != nil || acquired.ID == "" {
		t.Fatal("missing lease ID")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/acquire", "other-test-token", map[string]any{"scopes": []string{"repo:project/pkg:api/sym:Update"}, "run_id": "edit-two"}, nil)
	v07Status(t, status, 409)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/git/update", "other-test-token", map[string]any{}, map[string]string{"X-Seigo-Git-Intent": "repo:project/pkg:api/sym:Update"})
	v07Status(t, status, 409)
	if writes.Load() != 0 {
		t.Fatal("conflicting git intent reached upstream")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/release", "other-test-token", map[string]any{"lease_id": acquired.ID}, nil)
	v07Status(t, status, 403)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/release", "agent-test-token", map[string]any{"lease_id": acquired.ID}, nil)
	v07Status(t, status, 204)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/git/update", "other-test-token", map[string]any{}, map[string]string{"X-Seigo-Git-Intent": "repo:project/pkg:api/sym:Update"})
	v07Status(t, status, 200)
	if writes.Load() != 1 {
		t.Fatal("released intent did not allow dispatch")
	}
}

func TestV07LeaderSweepRecoversInterruptedMemoryAndExpiredRuns(t *testing.T) {
	s := v07DurableServer(t, Options{})
	ctx := context.Background()
	if _, err := s.epochs.StartSession(ctx, "interrupted"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.epochs.Advance(ctx, "interrupted"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.memory.Write(ctx, memory.Entry{ID: "before-crash", Content: "pending rollback", Principal: "supervisor", Provenance: memory.TrustedUser, SessionID: "interrupted", BranchID: "main", Epoch: 2, EntryKind: memory.Fact}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.prepareMemoryRollback(ctx, "interrupted", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.epochs.RollbackAndFork(ctx, "interrupted", 1, "recovered"); err != nil {
		t.Fatal(err)
	}
	old := s.now().Add(-10 * time.Minute).Format(time.RFC3339Nano)
	for _, id := range []string{"stale-pending", "expired-dispatch"} {
		run := store.RunRecord{ID: id, ActionName: "http:test:post:/write", IdempotencyKey: id, InputHash: "test-hash", Inputs: map[string]string{}, State: store.StatePending, CreatedAt: old, UpdatedAt: old}
		if err := s.store.CreateRun(ctx, run); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, err := s.store.ClaimDispatchLease(ctx, "expired-dispatch", store.StatePending, "crashed-worker", old, old); err != nil || !ok {
		t.Fatal("failed to seed expired dispatch")
	}
	leader, err := store.NewLeader(s.store, "serve-maintenance", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	token, ok, err := leader.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatal("could not acquire sweeper leadership")
	}
	defer func() { _ = leader.Release(ctx) }()
	if err = s.Sweep(ctx, token); err != nil {
		t.Fatal(err)
	}
	entries, err := s.memory.Query(ctx, memory.QueryOptions{Principal: "supervisor", AllowedTaint: ifc.MustLabelSet(ifc.LabelTrustedUser), MaxResults: 32, ExcludeQuarantined: true})
	if err != nil || len(entries) != 0 {
		t.Fatal("interrupted rollback was not recovered")
	}
	for id, want := range map[string]string{"stale-pending": store.StateRetryableConflict, "expired-dispatch": store.StateFailed} {
		run, err := s.store.GetRunByID(ctx, id)
		if err != nil || run.State != want {
			t.Fatalf("%s recovery state mismatch", id)
		}
	}
	if err = s.Sweep(ctx, token); err != nil {
		t.Fatal("sweep was not idempotent", err)
	}
}

func TestV07LiveMCPReadCacheAndAcquiredGitLease(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"tools": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, ToolEffects: map[string]string{"search": "read_only"}}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/epochs/start", "operator-test-token", map[string]any{"session_id": "mcp-cache"}, nil)
	v07Status(t, status, 201)
	status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/acquire", "agent-test-token", map[string]any{"scopes": []string{"repo:workspace/pkg:tools"}, "run_id": "read-tools"}, nil)
	v07Status(t, status, 201)
	var acquired struct {
		ID string `json:"lease_id"`
	}
	if json.Unmarshal(body, &acquired) != nil {
		t.Fatal("invalid lease response")
	}
	headers := map[string]string{"X-Seigo-Session-Id": "mcp-cache", "X-Seigo-Epoch": "1", "X-Seigo-Branch-Id": "main", "X-Seigo-Git-Intent": "repo:workspace/pkg:tools/sym:Search", "X-Seigo-Git-Lease-Id": acquired.ID}
	rpc := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "search", "arguments": map[string]any{"query": "test"}}}
	for i := 0; i < 2; i++ {
		status, h, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/mcp/tools", "agent-test-token", rpc, headers)
		v07Status(t, status, 200)
		if h.Get("X-Seigo-Wait-Class") != "fast_fenced" {
			t.Fatal("MCP read wait hint missing")
		}
		if i == 1 && h.Get("X-Seigo-Speculation-Cache") != "hit" {
			t.Fatal("MCP read cache miss")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("MCP read was not cached")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/mcp/tools", "other-test-token", rpc, headers)
	v07Status(t, status, 403)
}

func TestV07GitApprovalRechecksPersistedIntent(t *testing.T) {
	var writes atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { writes.Add(1); w.WriteHeader(200) }))
	defer upstream.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"git": {BaseURL: upstream.URL, RequireApproval: true}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/git/write", "agent-test-token", map[string]any{}, map[string]string{"X-Seigo-Git-Intent": "repo:source/pkg:api"})
	v07Status(t, status, 202)
	var pending struct {
		RunID string `json:"run_id"`
	}
	if json.Unmarshal(body, &pending) != nil {
		t.Fatal("invalid pending run")
	}
	status, _, body = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/acquire", "other-test-token", map[string]any{"scopes": []string{"repo:source"}, "run_id": "competing-edit"}, nil)
	v07Status(t, status, 201)
	var acquired struct {
		ID string `json:"lease_id"`
	}
	if json.Unmarshal(body, &acquired) != nil {
		t.Fatal("invalid acquired lease")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+pending.RunID+"/approve", "operator-test-token", nil, nil)
	v07Status(t, status, 409)
	if writes.Load() != 0 {
		t.Fatal("approval bypassed semantic intent")
	}
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/gitfence/release", "other-test-token", map[string]any{"lease_id": acquired.ID}, nil)
	v07Status(t, status, 204)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+pending.RunID+"/approve", "operator-test-token", nil, nil)
	v07Status(t, status, 200)
	if writes.Load() != 1 {
		t.Fatal("approval failed after conflict released")
	}
}
