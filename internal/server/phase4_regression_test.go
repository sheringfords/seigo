package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

func TestPhase4_C2_ProductionDispatchGuards(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	stateDir := t.TempDir()
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"api": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
			"mcp": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL},
		},
	}
	srv := New(Options{
		Config:   cfg,
		Store:    st,
		Identity: id,
		WorkDir:  stateDir,
		StateDir: stateDir,
		Auth: AuthConfig{
			AgentTokens:    map[string]string{"agent-tok": "healthy-agent", "rogue-tok": "rogue-agent"},
			OperatorTokens: map[string]string{"op-tok": "ops-1"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	doReq := func(method, path, token string, headers map[string]string, body string) *http.Response {
		req, err := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do %s %s: %v", method, path, err)
		}
		return resp
	}

	// 1. Airlock Quarantine: quarantine rogue-agent; rogue-agent is blocked (403, 0 upstream calls), healthy agent succeeds.
	qResp := doReq(http.MethodPost, "/v1/quarantine", "op-tok", nil, `{"target":"rogue-agent","reason":"prompt injection"}`)
	_ = qResp.Body.Close()
	if qResp.StatusCode != http.StatusOK {
		t.Fatalf("quarantine status = %d, want 200", qResp.StatusCode)
	}

	blocked := doReq(http.MethodPost, "/proxy/api/orders", "rogue-tok", nil, `{"order":"ord-1"}`)
	_ = blocked.Body.Close()
	if blocked.StatusCode != http.StatusForbidden {
		t.Fatalf("quarantined REST call status = %d, want 403", blocked.StatusCode)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called %d times for quarantined agent, want 0", upstreamCalls.Load())
	}

	// Healthy agent succeeds.
	okResp := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Agent-Id": "healthy-agent",
	}, `{"order":"ord-1"}`)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("healthy agent status = %d, want 200", okResp.StatusCode)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream calls = %d, want 1", upstreamCalls.Load())
	}

	// 2. Checkpoint Epoch Continuity: start session -> rollback to epoch 2 -> epoch 1 & future epoch 99 blocked, epoch 2 succeeds.
	eStart := doReq(http.MethodPost, "/v1/epochs/start", "op-tok", nil, `{"session_id":"sess-1","branch_id":"main"}`)
	_ = eStart.Body.Close()
	if eStart.StatusCode != http.StatusCreated {
		t.Fatalf("epoch start status = %d, want 201", eStart.StatusCode)
	}
	eRoll := doReq(http.MethodPost, "/v1/epochs/rollback", "op-tok", nil, `{"session_id":"sess-1","new_branch":"retry-b","reason":"rewind"}`)
	_ = eRoll.Body.Close()
	if eRoll.StatusCode != http.StatusOK {
		t.Fatalf("epoch rollback status = %d, want 200", eRoll.StatusCode)
	}

	stale := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Session-Id": "sess-1",
		"X-Seigo-Epoch":      "1",
		"X-Seigo-Branch-Id":  "main",
	}, `{"order":"ord-stale"}`)
	_ = stale.Body.Close()
	if stale.StatusCode != http.StatusConflict {
		t.Fatalf("stale epoch status = %d, want 409", stale.StatusCode)
	}
	future := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Session-Id": "sess-1",
		"X-Seigo-Epoch":      "99",
		"X-Seigo-Branch-Id":  "retry-b",
	}, `{"order":"ord-future"}`)
	_ = future.Body.Close()
	if future.StatusCode != http.StatusConflict {
		t.Fatalf("future epoch status = %d, want 409", future.StatusCode)
	}
	if upstreamCalls.Load() != 1 {
		t.Fatalf("upstream called on stale/future epoch: %d", upstreamCalls.Load())
	}
	validEpoch := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Session-Id": "sess-1",
		"X-Seigo-Epoch":      "2",
		"X-Seigo-Branch-Id":  "retry-b",
	}, `{"order":"ord-epoch2"}`)
	_ = validEpoch.Body.Close()
	if validEpoch.StatusCode != http.StatusOK {
		t.Fatalf("active epoch status = %d, want 200", validEpoch.StatusCode)
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("upstream calls = %d, want 2", upstreamCalls.Load())
	}

	// 3. Monotonic Capability Lease: issue root (max 2 calls, max_amount 100), attenuate child (max 1 call, max_amount 50).
	rootResp := doReq(http.MethodPost, "/v1/leases", "op-tok", nil, `{
		"allowed_actions": ["http:api:post:/orders", "mcp-http:mcp:deploy"],
		"resource_prefix": "/orders",
		"max_calls": 2,
		"max_amount": 100,
		"ttl_seconds": 60
	}`)
	var rootLease lease.Lease
	if err := json.NewDecoder(rootResp.Body).Decode(&rootLease); err != nil {
		t.Fatalf("decode root lease: %v", err)
	}
	_ = rootResp.Body.Close()

	childBody, _ := json.Marshal(map[string]any{
		"parent_lease":    rootLease,
		"allowed_actions": []string{"http:api:post:/orders"},
		"resource_prefix": "/orders",
		"max_calls":       1,
		"max_amount":      50,
		"ttl_seconds":     30,
	})
	childResp := doReq(http.MethodPost, "/v1/leases", "op-tok", nil, string(childBody))
	var childLease lease.Lease
	if err := json.NewDecoder(childResp.Body).Decode(&childLease); err != nil {
		t.Fatalf("decode child lease: %v", err)
	}
	_ = childResp.Body.Close()
	childJSON, _ := json.Marshal(childLease)

	// Amount > 50 denied (403, 0 new upstream calls).
	overAmt := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Lease": string(childJSON),
	}, `{"order":"ord-over","amount":75}`)
	_ = overAmt.Body.Close()
	if overAmt.StatusCode != http.StatusForbidden {
		t.Fatalf("over-amount lease status = %d, want 403", overAmt.StatusCode)
	}
	if upstreamCalls.Load() != 2 {
		t.Fatalf("upstream called on over-amount lease: %d", upstreamCalls.Load())
	}

	// Amount 25 succeeds (consumes 1/1 on child and 1/2 on root).
	goodLease := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Lease": string(childJSON),
	}, `{"order":"ord-lease-ok","amount":25}`)
	_ = goodLease.Body.Close()
	if goodLease.StatusCode != http.StatusOK {
		t.Fatalf("valid lease status = %d, want 200", goodLease.StatusCode)
	}
	if upstreamCalls.Load() != 3 {
		t.Fatalf("upstream calls = %d, want 3", upstreamCalls.Load())
	}

	// Second call with exhausted child lease is denied (403).
	exhausted := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Lease": string(childJSON),
	}, `{"order":"ord-lease-exhausted","amount":10}`)
	_ = exhausted.Body.Close()
	if exhausted.StatusCode != http.StatusForbidden {
		t.Fatalf("exhausted lease status = %d, want 403", exhausted.StatusCode)
	}
	if upstreamCalls.Load() != 3 {
		t.Fatalf("upstream called on exhausted lease: %d", upstreamCalls.Load())
	}

	// 4. Resource-Keyed Concurrency Fencing: write 1 commits v0->v1, write 2 with expected_version 1 commits v1->v2,
	// then stale expected_version 1 is rejected (409).
	res1 := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Resource-Key": "acct:42",
	}, `{"order":"ord-res-1"}`)
	_ = res1.Body.Close()
	if res1.StatusCode != http.StatusOK {
		t.Fatalf("fenced write v0->v1 status = %d, want 200", res1.StatusCode)
	}
	res2 := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Resource-Key":     "acct:42",
		"X-Seigo-Expected-Version": "1",
	}, `{"order":"ord-res-2"}`)
	_ = res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("fenced write v1->v2 status = %d, want 200", res2.StatusCode)
	}
	resStale := doReq(http.MethodPost, "/proxy/api/orders", "agent-tok", map[string]string{
		"X-Seigo-Resource-Key":     "acct:42",
		"X-Seigo-Expected-Version": "1",
	}, `{"order":"ord-res-stale"}`)
	_ = resStale.Body.Close()
	if resStale.StatusCode != http.StatusConflict {
		t.Fatalf("stale expected_version status = %d, want 409", resStale.StatusCode)
	}
	if upstreamCalls.Load() != 5 {
		t.Fatalf("upstream calls = %d, want 5", upstreamCalls.Load())
	}

	// 5. HTTP MCP also enforces Airlock quarantine.
	mcpBlocked := doReq(http.MethodPost, "/mcp/mcp", "rogue-tok", nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod"}}}`)
	_ = mcpBlocked.Body.Close()
	if mcpBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("quarantined MCP call status = %d, want 403", mcpBlocked.StatusCode)
	}
	if upstreamCalls.Load() != 5 {
		t.Fatalf("upstream called on quarantined MCP: %d", upstreamCalls.Load())
	}
}

func TestPhase4_H1_H2_H6_M2_DurablePersistenceAcrossReopen(t *testing.T) {
	stateDir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}

	// Open store #1 and populate all 5 primitives.
	st1, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("open store 1: %v", err)
	}

	// H6: 3-level lease chain (root -> mid -> leaf).
	lm1 := lease.NewManagerWithBackend(id, st1)
	exp := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	root, err := lm1.Issue(t.Context(), lease.Lease{
		AllowedActions: []string{"deploy"},
		ResourcePrefix: "k8s/",
		MaxCalls:       2,
		MaxAmount:      model.MustDecimal("100"),
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatalf("issue root: %v", err)
	}
	mid, err := lm1.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"deploy"},
		ResourcePrefix: "k8s/prod",
		MaxCalls:       2,
		MaxAmount:      model.MustDecimal("80"),
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatalf("attenuate mid: %v", err)
	}
	leaf, err := lm1.Attenuate(t.Context(), mid, lease.Lease{
		AllowedActions: []string{"deploy"},
		ResourcePrefix: "k8s/prod/api",
		MaxCalls:       2,
		MaxAmount:      model.MustDecimal("50"),
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatalf("attenuate leaf: %v", err)
	}
	// Consume 1 call via leaf (charges leaf=1, mid=1, root=1).
	if err := lm1.AuthorizeAndConsume(t.Context(), leaf, "deploy", "k8s/prod/api", model.MustDecimal("20")); err != nil {
		t.Fatalf("leaf call 1: %v", err)
	}

	// M2: Fencing expiration & Epoch overwrite rejection.
	cc1 := concurrency.NewControllerWithBackend(st1)
	tok, err := cc1.Acquire(t.Context(), "res:1", "run-1", "worker-1", 0, 15*time.Millisecond)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := cc1.Commit(t.Context(), tok); err == nil {
		t.Fatalf("expected expired fencing token commit to fail")
	}
	tok2, err := cc1.Acquire(t.Context(), "res:1", "run-2", "worker-2", 0, time.Minute)
	if err != nil {
		t.Fatalf("re-acquire after expiry: %v", err)
	}
	if _, err := cc1.Commit(t.Context(), tok2); err != nil {
		t.Fatalf("commit valid token: %v", err)
	}

	ep1 := epoch.NewTrackerWithBackend(st1)
	if _, err := ep1.StartSession(t.Context(), "s-persist"); err != nil {
		t.Fatalf("start session: %v", err)
	}
	if _, err := ep1.StartSession(t.Context(), "s-persist"); err == nil {
		t.Fatalf("expected duplicate StartSession to fail")
	}
	if _, err := ep1.RollbackAndFork(t.Context(), "s-persist", 1, "b2"); err != nil {
		t.Fatalf("rollback: %v", err)
	}

	// H1/H2: Saga persisted + duplicate CommitStep rejected + timeout -> COMPENSATION_UNCERTAIN.
	tx1 := tx.NewCoordinatorWithBackend(id, st1)
	if _, err := tx1.Begin(t.Context(), "tx-persist"); err != nil {
		t.Fatalf("tx begin: %v", err)
	}
	if err := tx1.AddStep(t.Context(), "tx-persist", tx.Step{ID: "s1", Action: "a1", CompensateAction: "undo-a1"}); err != nil {
		t.Fatalf("add step: %v", err)
	}
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	if err := st1.CreateRun(context.Background(), store.RunRecord{
		ID: "run_tx_s1", ActionName: "a1", IdempotencyKey: "k_tx_s1",
		State: "REPORTED_SUCCESS", CreatedAt: nowStr, UpdatedAt: nowStr,
	}); err != nil {
		t.Fatalf("create step run: %v", err)
	}
	if err := tx1.CommitStep(t.Context(), "tx-persist", "s1", "run_tx_s1"); err != nil {
		t.Fatalf("commit step: %v", err)
	}
	if err := tx1.CommitStep(t.Context(), "tx-persist", "s1", "run_tx_s1"); err == nil {
		t.Fatalf("expected duplicate CommitStep to fail")
	}
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	timeoutRep, err := tx1.FailStepAndCompensate(timeoutCtx, "tx-persist", "s2", "boom", func(ctx context.Context, st tx.Step) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatalf("unexpected hard error on compensation timeout: %v", err)
	}
	if timeoutRep.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("timeout final state = %s, want COMPENSATION_UNCERTAIN", timeoutRep.FinalState)
	}

	_ = st1.Close()

	// Reopen store #2 from disk and verify ALL durable state survived!
	st2, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("open store 2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	// Lease: root had max 2, 1 already consumed before restart -> 1 more succeeds, 3rd fails!
	lm2 := lease.NewManagerWithBackend(id, st2)
	if err := lm2.AuthorizeAndConsume(t.Context(), leaf, "deploy", "k8s/prod/api", model.MustDecimal("10")); err != nil {
		t.Fatalf("leaf call 2 after reopen: %v", err)
	}
	if err := lm2.AuthorizeAndConsume(t.Context(), root, "deploy", "k8s/prod/api", model.MustDecimal("10")); err == nil {
		t.Fatalf("expected root lease to be exhausted after 2 leaf calls across reopen")
	}

	// Concurrency: version 1 persisted across reopen.
	cc2 := concurrency.NewControllerWithBackend(st2)
	if v := cc2.Version(t.Context(), "res:1"); v != 1 {
		t.Fatalf("persisted resource version = %d, want 1", v)
	}

	// Epoch: active epoch 2 persisted across reopen; epoch 1 still rejected.
	ep2 := epoch.NewTrackerWithBackend(st2)
	if err := ep2.ValidateCall(t.Context(), "s-persist", 1, "main", ""); err == nil {
		t.Fatalf("expected stale epoch 1 to remain rejected after reopen")
	}
	if err := ep2.ValidateCall(t.Context(), "s-persist", 2, "b2", ""); err != nil {
		t.Fatalf("expected active epoch 2 to succeed after reopen: %v", err)
	}

	// Saga: COMPENSATION_UNCERTAIN persisted across reopen and can be cleanly resumed!
	tx2 := tx.NewCoordinatorWithBackend(id, st2)
	sRec, err := tx2.Get(t.Context(), "tx-persist")
	if err != nil {
		t.Fatalf("get persisted saga: %v", err)
	}
	if sRec.State != tx.StateCompensationUncertain {
		t.Fatalf("persisted saga state = %s, want COMPENSATION_UNCERTAIN", sRec.State)
	}
	// A non-idempotent executor is not called again for the uncertain step.
	held, err := tx2.FailStepAndCompensate(context.Background(), "tx-persist", "s2", "resume", func(ctx context.Context, st tx.Step) error {
		t.Error("inverse repeated for a step whose earlier attempt has no known outcome")
		return nil
	})
	if err != nil || held.FinalState != tx.StateCompensationUncertain {
		t.Fatalf("non-idempotent resume: %v %+v", err, held)
	}
	rep, err := tx2.FailStepAndCompensate(context.Background(), "tx-persist", "s2", "resume", func(ctx context.Context, st tx.Step) error {
		return nil
	}, tx.WithIdempotentCompensate())
	if err != nil {
		t.Fatalf("resume uncertain saga: %v", err)
	}
	if rep.FinalState != tx.StateCompensated {
		t.Fatalf("resumed saga final state = %s, want COMPENSATED", rep.FinalState)
	}
}
