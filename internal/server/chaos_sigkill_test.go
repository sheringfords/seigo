package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// TestChaosHelperSubprocess is invoked as a real OS subprocess by
// TestStage2_T02_RealOSSIGKILLMidCommitAndRestart.
func TestChaosHelperSubprocess(t *testing.T) {
	if os.Getenv("SEIGO_CHAOS_HELPER") != "1" {
		return
	}
	stateDir := os.Getenv("SEIGO_CHAOS_STATE_DIR")
	upstreamURL := os.Getenv("SEIGO_CHAOS_UPSTREAM_URL")
	addrFile := os.Getenv("SEIGO_CHAOS_ADDR_FILE")

	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstreamURL, Timeout: "2s"},
		},
	}
	srv := New(Options{
		Config:   cfg,
		Store:    st,
		Identity: id,
		StateDir: stateDir,
		WorkDir:  stateDir,
		Auth:     AuthConfig{AgentTokens: map[string]string{"agent-tok": "agent"}, OperatorTokens: map[string]string{"op-tok": "op"}},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(addrFile, []byte(ln.Addr().String()), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = http.Serve(ln, srv)
}

// T02: Spawn a real OS subprocess running Seigo against a persistent SQLite WAL
// store, send SIGKILL (kill -9) mid-dispatch, restart a fresh server against
// the exact same DB, and assert zero corruption, intact signed receipts, no
// blind replay, and clean recovery.
func TestStage2_T02_RealOSSIGKILLMidCommitAndRestart(t *testing.T) {
	stateDir := t.TempDir()
	addrFile := filepath.Join(stateDir, "child.addr")

	// Upstream holds the request open once received so parent can SIGKILL child mid-dispatch.
	dispatched := make(chan struct{})
	releaseUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			select {
			case <-dispatched:
			default:
				close(dispatched)
			}
			<-releaseUpstream
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer func() {
		close(releaseUpstream)
		upstream.Close()
	}()

	cmd := exec.Command(os.Args[0], "-test.run=^TestChaosHelperSubprocess$")
	cmd.Env = append(os.Environ(),
		"SEIGO_CHAOS_HELPER=1",
		"SEIGO_CHAOS_STATE_DIR="+stateDir,
		"SEIGO_CHAOS_UPSTREAM_URL="+upstream.URL,
		"SEIGO_CHAOS_ADDR_FILE="+addrFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start chaos subprocess: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()

	// Wait for child HTTP listener address.
	var childAddr string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(addrFile); err == nil && len(b) > 0 {
			childAddr = strings.TrimSpace(string(b))
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if childAddr == "" {
		t.Fatal("chaos subprocess did not publish listen address")
	}

	// Send mutating request to child that will hang mid-dispatch at upstream.
	go func() {
		req, _ := http.NewRequest("POST", "http://"+childAddr+"/proxy/pay/hang", bytes.NewReader([]byte(`{"amount":42}`)))
		req.Header.Set("Authorization", "Bearer agent-tok")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Seigo-Key", "sigkill-k1")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}()

	select {
	case <-dispatched:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for child subprocess to dispatch upstream")
	}

	// Hard SIGKILL (kill -9) mid-dispatch!
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL child: %v", err)
	}
	_, _ = cmd.Process.Wait()

	// Restart a fresh Seigo server against the EXACT same persistent SQLite DB.
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("reopen store after SIGKILL: %v", err)
	}
	defer func() { _ = st.Close() }()
	health, err := st.CheckHealth(context.Background())
	if err != nil || !strings.EqualFold(health.QuickCheck, "ok") {
		t.Fatalf("SQLite integrity failed after SIGKILL: health=%+v err=%v", health, err)
	}
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// Advance clock past lease expiry so leader Sweep transitions expired DISPATCHED -> UNCERTAIN.
	future := time.Now().UTC().Add(5 * time.Minute)
	restarted := New(Options{
		Config:   &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL}}},
		Store:    st,
		Identity: id,
		StateDir: stateDir,
		WorkDir:  stateDir,
		Now:      func() time.Time { return future },
		Auth:     AuthConfig{AgentTokens: map[string]string{"agent-tok": "agent"}, OperatorTokens: map[string]string{"op-tok": "op"}},
	})
	leader, err := store.NewLeader(st, "chaos-recovery", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tok, ok, err := leader.TryAcquire(context.Background())
	if err != nil || !ok {
		t.Fatalf("acquire leader after SIGKILL: ok=%v err=%v", ok, err)
	}
	tok.ExpiresAt = future.Add(time.Minute)
	if err := restarted.Sweep(context.Background(), tok); err != nil {
		t.Fatalf("recovery Sweep after SIGKILL: %v", err)
	}

	runs, err := st.ListRuns(context.Background(), 10)
	if err != nil || len(runs) == 0 {
		t.Fatalf("run missing after SIGKILL: len=%d err=%v", len(runs), err)
	}
	run := &runs[0]
	if run.State != store.StateUncertain {
		t.Fatalf("expected SIGKILLed in-flight run to recover as UNCERTAIN, got %s", run.State)
	}
	events, err := st.ListEvents(context.Background(), run.ID)
	if err != nil || len(events) == 0 {
		t.Fatalf("events missing after SIGKILL: len=%d err=%v", len(events), err)
	}
	if _, err := proof.VerifyBundleWithKeys(proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		Run:           proof.RunSummary{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey},
		KeyID:         id.KeyID,
		RootHash:      events[len(events)-1].EventHash,
		Events:        events,
	}, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err != nil {
		t.Fatalf("Ed25519 hash chain corrupted after SIGKILL: %v", err)
	}

	// Subsequent distinct operation commits cleanly after restart.
	ts := httptest.NewServer(restarted)
	defer ts.Close()
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/pay/ok", "agent-tok", map[string]any{"amount": 7}, map[string]string{"X-Seigo-Key": "post-restart-k2"})
	v07Status(t, status, 200)
}

// T03 + T05: Paused-owner delayed-delivery & HA leader failover fencing against
// the PgBouncer-safe relational leader_leases table.
func TestStage2_T03_T05_PausedOwnerDelayedDeliveryFencing(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	// 1. Leader A acquires epoch 1, pauses past TTL; Leader B acquires epoch 2.
	leaderA, _ := store.NewLeader(st, "ha-fencing", 60*time.Millisecond)
	leaderB, _ := store.NewLeader(st, "ha-fencing", 60*time.Millisecond)

	tokA, ok, err := leaderA.TryAcquire(ctx)
	if err != nil || !ok || tokA.Epoch != 1 {
		t.Fatalf("leaderA acquire: tok=%+v ok=%v err=%v", tokA, ok, err)
	}
	time.Sleep(100 * time.Millisecond) // leaderA paused past TTL

	tokB, ok, err := leaderB.TryAcquire(ctx)
	if err != nil || !ok || tokB.Epoch != 2 {
		t.Fatalf("leaderB failover acquire: tok=%+v ok=%v err=%v", tokB, ok, err)
	}

	// Delayed renewal & release from paused leaderA MUST fail closed.
	if _, err := leaderA.Renew(ctx); !errors.Is(err, store.ErrLeadershipLost) {
		t.Fatalf("paused leaderA renew should fail with ErrLeadershipLost, got %v", err)
	}
	if err := leaderA.Release(ctx); err != nil {
		// Release after failed Renew is a no-op because held was cleared.
		t.Fatalf("unexpected release err: %v", err)
	}

	// 2. Delayed-delivery write rejection via dispatch generation fencing:
	// Worker A claims generation 1, pauses; Worker B claims generation 2 (after retryable recovery);
	// Worker A's delayed CompleteDispatchedRun(gen=1) MUST be rejected with ErrLeaseLost!
	now := time.Now().UTC().Format(time.RFC3339Nano)
	run := store.RunRecord{
		ID: "fenced-run-1", ActionName: "http:pay:post:/charge", IdempotencyKey: "fence-k1",
		Inputs: map[string]string{}, InputHash: "h1", State: store.StatePending, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	genA, ok, err := st.ClaimDispatchLease(ctx, run.ID, store.StatePending, "worker-A", now, now)
	if err != nil || !ok || genA != 1 {
		t.Fatalf("claim genA: gen=%d ok=%v err=%v", genA, ok, err)
	}
	// Lease expires -> transitioned DISPATCHED -> UNCERTAIN -> recovered to DISPATCHED by worker-B (gen 2).
	if _, err := st.TransitionRunState(ctx, run.ID, store.StateDispatched, store.StateUncertain, "lease expired", now); err != nil {
		t.Fatal(err)
	}
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	probeEv := proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: now, Actor: "reconciler", Summary: "confirmed absent",
	}
	retry, ok, err := st.ClaimAbsentRetryLease(ctx, id, store.ClaimRequest{RunID: run.ID, Owner: "worker-B", Lasts: time.Minute, Clock: time.Now(), UpdatedAt: now}, 3, probeEv)
	genB := retry.Generation
	if err != nil || !ok || genB != 2 {
		t.Fatalf("claim genB: gen=%d ok=%v err=%v", genB, ok, err)
	}

	// Stale worker-A tries to commit with gen 1 -> MUST fail with ErrLeaseLost!
	staleDone := run
	staleDone.State = store.StateReported
	staleDone.TargetOutput = `{"from":"stale-A"}`
	if err := st.CompleteDispatchedRun(ctx, "worker-A", genA, staleDone); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("expected ErrLeaseLost for stale worker-A gen 1, got %v", err)
	}

	// Active worker-B commits cleanly with gen 2!
	goodDone := run
	goodDone.State = store.StateReported
	goodDone.TargetOutput = `{"from":"active-B"}`
	if err := st.CompleteDispatchedRun(ctx, "worker-B", genB, goodDone); err != nil {
		t.Fatalf("active worker-B gen 2 commit failed: %v", err)
	}
	finalRun, err := st.GetRunByID(ctx, run.ID)
	if err != nil || finalRun.TargetOutput != `{"from":"active-B"}` {
		t.Fatalf("unexpected final run output: %+v err=%v", finalRun, err)
	}
}
