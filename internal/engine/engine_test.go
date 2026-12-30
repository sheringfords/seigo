package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func newTestEngine(t *testing.T, actions map[string]config.Action) (*engine.Engine, string) {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity: %v", err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := &config.Config{Version: 1, Actions: actions}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	return engine.New(cfg, st, id, dir), dir
}

func TestIdempotentDedupeAndConflict(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count.txt")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:   "echo x >> " + counterFile + " && echo deployed {{.service}}",
			VerifyCmd: "test -f " + counterFile,
			Timeout:   "5s",
		},
	})

	ctx := context.Background()
	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.staging",
		IdempotencyKey: "deploy-api-1",
		Inputs:         map[string]string{"service": "api"},
	})
	if err != nil {
		t.Fatalf("first run failed: %v", err)
	}
	if res1.Run.State != engine.StateVerified || res1.Deduplicated {
		t.Fatalf("expected VERIFIED new run, got state=%s dedup=%v", res1.Run.State, res1.Deduplicated)
	}

	// Second submission with same key must deduplicate without re-executing.
	res2, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.staging",
		IdempotencyKey: "deploy-api-1",
		Inputs:         map[string]string{"service": "api"},
	})
	if err != nil {
		t.Fatalf("second run failed: %v", err)
	}
	if !res2.Deduplicated || res2.Run.ID != res1.Run.ID {
		t.Fatalf("expected deduplicated run %s, got id=%s dedup=%v", res1.Run.ID, res2.Run.ID, res2.Deduplicated)
	}

	data, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("read counter: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected command to run exactly once, ran %d times", len(lines))
	}

	// Same key with different input must fail closed.
	_, err = eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.staging",
		IdempotencyKey: "deploy-api-1",
		Inputs:         map[string]string{"service": "worker"},
	})
	if !errors.Is(err, engine.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}
}

func TestApprovalGate(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.production": {
			Command:         "echo prod-ok",
			Timeout:         "5s",
			RequireApproval: true,
		},
	})
	ctx := context.Background()

	// Without --approve: enters AWAITING_APPROVAL and does not execute.
	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.production",
		IdempotencyKey: "prod-rel-9",
	})
	if err != nil {
		t.Fatalf("unapproved run failed: %v", err)
	}
	if res1.Run.State != engine.StateAwaitingApproval || !res1.AwaitingApproval {
		t.Fatalf("expected AWAITING_APPROVAL, got %s", res1.Run.State)
	}
	if res1.Run.TargetOutput != "" {
		t.Fatalf("expected no execution output before approval, got %q", res1.Run.TargetOutput)
	}

	original := eng.Config.Actions["deploy.production"]
	eng.Config.Actions["deploy.production"] = config.Action{Command: "echo changed", RequireApproval: true}
	if _, err := eng.Run(ctx, engine.RunRequest{ActionName: "deploy.production", IdempotencyKey: "prod-rel-9", Approve: true}); err == nil {
		t.Fatal("approved a changed command")
	}
	eng.Config.Actions["deploy.production"] = original
	res2, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.production",
		IdempotencyKey: "prod-rel-9",
		Approve:        true,
		Actor:          "alice",
	})
	if err != nil {
		t.Fatalf("approved run failed: %v", err)
	}
	if res2.Run.ID != res1.Run.ID || res2.Run.State != engine.StateReported {
		t.Fatalf("expected same run %s in REPORTED_SUCCESS, got %s %s", res1.Run.ID, res2.Run.ID, res2.Run.State)
	}
	if res2.Run.TargetOutput != "prod-ok" {
		t.Fatalf("unexpected output: %q", res2.Run.TargetOutput)
	}
}

// The same invoice under another key waits for a person, who may be the one that starts
// the action.
func TestNearDuplicateActionIsHeld(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{"pay": {
		Command: "echo paid {{.invoice}}", Timeout: "5s", Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"invoice"}}})
	run := func(key, note string, approve bool) *engine.RunResult {
		t.Helper()
		res, err := eng.Run(t.Context(), engine.RunRequest{ActionName: "pay", IdempotencyKey: key, Inputs: map[string]string{"invoice": "42", "note": note}, Approve: approve})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := run("one", "a", false); res.AwaitingApproval {
		t.Fatalf("the first call: %s", res.Run.State)
	}
	if res := run("two", "b", false); !res.AwaitingApproval || res.Run.TargetOutput != "" {
		t.Fatalf("the second call: %s %q", res.Run.State, res.Run.TargetOutput)
	}
	if res := run("three", "c", true); res.AwaitingApproval || res.Run.TargetOutput == "" {
		t.Fatalf("with an approval: %s", res.Run.State)
	}
}

func TestTimeoutEntersUncertainBlocksBlindReplayAndReconciles(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"migrate.database": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "echo 'applying DDL...' && sleep 5",
			Timeout: "150ms",
		},
	})
	ctx := context.Background()

	// 1. Timeout -> UNCERTAIN.
	res, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "migrate.database",
		IdempotencyKey: "mig-0042",
	})
	if err != nil {
		t.Fatalf("timeout run returned unexpected error: %v", err)
	}
	if res.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN on timeout, got %s", res.Run.State)
	}

	// 2. Blind retry with same key MUST be blocked.
	retryRes, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "migrate.database",
		IdempotencyKey: "mig-0042",
	})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) {
		t.Fatalf("expected ErrBlindReplayBlocked, got %v", err)
	}
	if retryRes == nil || !retryRes.BlockedBlindReplay {
		t.Fatalf("expected BlockedBlindReplay=true")
	}

	// 3. Explicit human reconciliation -> RECONCILED.
	reconciled, err := eng.Reconcile(ctx, engine.ReconcileRequest{
		RunID:       res.Run.ID,
		Disposition: engine.DispositionSucceeded,
		Reason:      "Verified schema_migrations contains 0042 on primary DB",
		Actor:       "oncall-sre",
	})
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if reconciled.State != engine.StateReconciled {
		t.Fatalf("expected RECONCILED, got %s", reconciled.State)
	}

	// 4. Proof bundle verifies offline and contains reconciled event.
	bundle, err := eng.BuildProof(ctx, res.Run.ID)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	vr, err := proof.VerifyBundle(*bundle)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyBundle failed: %v", err)
	}
	if vr.EventsVerified != 6 {
		// admitted, authorized, dispatched, target_reported, uncertain, reconciled
		t.Fatalf("expected 6 signed events, got %d", vr.EventsVerified)
	}
	if bundle.Events[0].EventType != proof.EventAdmitted {
		t.Fatalf("first signed event must be %q, got %q", proof.EventAdmitted, bundle.Events[0].EventType)
	}
}

func TestVerifyCmdFailureMovesRunToUncertain(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:   "echo 'target says ok'",
			VerifyCmd: "echo 'health check 503' && exit 1",
			Timeout:   "5s",
		},
	})
	res, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName:     "deploy.staging",
		IdempotencyKey: "deploy-verify-fail-1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN when target exits 0 but verify_cmd fails, got %s", res.Run.State)
	}
}

func TestNonZeroExitNeedsReconciliation(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"publish.package": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "echo 'invalid token' && exit 2",
			Timeout: "5s",
		},
	})
	res, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName:     "publish.package",
		IdempotencyKey: "pub-fail-1",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN on exit 2, got %s", res.Run.State)
	}
}

func TestCrashWhileDispatchedTransitionsToUncertainAndBlocksReplay(t *testing.T) {
	dir := t.TempDir()
	execMarker := filepath.Join(dir, "should-not-run")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"migrate.database": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "touch " + execMarker + " && echo should-never-replay",
			Timeout: "5s",
		},
	})
	ctx := context.Background()

	// Simulate an seigo process that persisted DISPATCHED (with a dead PID)
	// and crashed before recording target_reported or a terminal state.
	inputs := map[string]string{"migration": "0099"}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		t.Fatalf("HashInputs: %v", err)
	}
	crashedRun := store.RunRecord{
		ID:              "run_crashed_0099",
		ActionName:      "migrate.database",
		IdempotencyKey:  "mig-crashed-0099",
		Inputs:          inputs,
		InputHash:       inputHash,
		State:           engine.StateDispatched,
		DispatchPID:     999999, // dead PID
		CommandRendered: "touch " + execMarker,
		CreatedAt:       "2026-12-19T00:00:00.000000Z",
		UpdatedAt:       "2026-12-19T00:00:01.000000Z",
	}
	if err := eng.Store.CreateRun(ctx, crashedRun); err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	for _, ev := range []proof.Event{
		{
			RunID:          crashedRun.ID,
			ActionName:     crashedRun.ActionName,
			IdempotencyKey: crashedRun.IdempotencyKey,
			EventType:      proof.EventAuthorized,
			TimestampUTC:   "2026-12-19T00:00:00.000000Z",
			Actor:          "agent",
			Summary:        "Authorized migrate.database",
		},
		{
			RunID:          crashedRun.ID,
			ActionName:     crashedRun.ActionName,
			IdempotencyKey: crashedRun.IdempotencyKey,
			EventType:      proof.EventDispatched,
			TimestampUTC:   "2026-12-19T00:00:01.000000Z",
			Actor:          "agent",
			Summary:        "Dispatched command",
		},
	} {
		if _, err := eng.Store.AppendEvent(ctx, eng.Identity, ev); err != nil {
			t.Fatalf("AppendEvent: %v", err)
		}
	}

	// Re-submitting the same key MUST transition stale DISPATCHED -> UNCERTAIN
	// and block blind replay without executing the command.
	res, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "migrate.database",
		IdempotencyKey: "mig-crashed-0099",
		Inputs:         inputs,
	})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) {
		t.Fatalf("expected ErrBlindReplayBlocked, got %v", err)
	}
	if res == nil || !res.BlockedBlindReplay || res.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN + BlockedBlindReplay, got %+v", res)
	}
	if _, statErr := os.Stat(execMarker); statErr == nil {
		t.Fatal("command was replayed after crash-while-dispatched!")
	}

	// The request of the dead process may still arrive, so its absence is not
	// a fact yet.
	early := engine.ReconcileRequest{RunID: crashedRun.ID, Disposition: engine.DispositionRolledBack, Reason: "too early"}
	var wait *engine.NotQuiescentError
	if _, err := eng.Reconcile(ctx, early); !errors.Is(err, engine.ErrNotQuiescent) || !errors.As(err, &wait) || wait.Wait <= 0 {
		t.Fatalf("reconciled as rolled back at once: %v", err)
	}
	eng.Now = func() time.Time { return time.Now().Add(wait.Wait) }

	// What somebody found out about another attempt, or before a change, is not about
	// this run as it is now.
	for _, seen := range []engine.ReconcileRequest{{Generation: res.Run.DispatchGeneration + 1}, {UpdatedAt: "2026-01-01T00:00:00Z"}} {
		seen.RunID, seen.Disposition, seen.Reason = crashedRun.ID, engine.DispositionRolledBack, "seen before"
		if _, err := eng.Reconcile(ctx, seen); !errors.Is(err, store.ErrRunChanged) {
			t.Fatalf("a stale decision settled the run: %v", err)
		}
	}

	// Human can now reconcile the recovered UNCERTAIN run and verify Proof offline.
	rec, err := eng.Reconcile(ctx, engine.ReconcileRequest{
		RunID:       crashedRun.ID,
		Disposition: engine.DispositionRolledBack,
		Reason:      "Verified migration did not commit; rolled back lock cleanly",
		Actor:       "sre",
		Generation:  res.Run.DispatchGeneration,
		UpdatedAt:   res.Run.UpdatedAt,
	})
	if err != nil || rec.State != engine.StateReconciled {
		t.Fatalf("Reconcile failed: rec=%+v err=%v", rec, err)
	}
	bundle, err := eng.BuildProof(ctx, crashedRun.ID)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	vr, err := proof.VerifyBundle(*bundle)
	if err != nil || !vr.Valid || vr.EventsVerified != 4 {
		t.Fatalf("VerifyBundle failed: vr=%+v err=%v", vr, err)
	}
}

func TestConcurrentDuplicateSubmissionDispatchesExactlyOnce(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "concurrent_count.txt")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "sleep 0.05 && echo 1 >> " + counterFile + " && echo ok",
			Timeout: "5s",
		},
	})

	const workers = 10
	var wg sync.WaitGroup
	results := make([]*engine.RunResult, workers)
	errs := make([]error, workers)

	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = eng.Run(context.Background(), engine.RunRequest{
				ActionName:     "deploy.staging",
				IdempotencyKey: "concurrent-deploy-key-1",
			})
		}(i)
	}
	close(start)
	wg.Wait()

	var runID string
	dispatchedCount := 0
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d returned unexpected error: %v", i, errs[i])
		}
		if results[i] == nil {
			t.Fatalf("worker %d returned nil result", i)
		}
		if runID == "" {
			runID = results[i].Run.ID
		} else if results[i].Run.ID != runID {
			t.Fatalf("worker %d got different run ID %s vs %s", i, results[i].Run.ID, runID)
		}
		if !results[i].Deduplicated {
			dispatchedCount++
		}
	}
	if dispatchedCount != 1 {
		t.Fatalf("expected exactly 1 non-deduplicated dispatch, got %d", dispatchedCount)
	}

	data, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("read counter: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected command to execute exactly once under concurrency, executed %d times", len(lines))
	}
}

func TestShellInjectionBlockedEndToEnd(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "injected")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: `echo "Deploying {{.service}}"`,
			Timeout: "5s",
		},
	})

	malicious := `; touch ` + canary + ` ; $(touch ` + canary + `)`
	res, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName:     "deploy.staging",
		IdempotencyKey: "inject-test-1",
		Inputs:         map[string]string{"service": malicious},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.Run.State != engine.StateReported {
		t.Fatalf("expected REPORTED_SUCCESS, got %s", res.Run.State)
	}
	if _, statErr := os.Stat(canary); statErr == nil {
		t.Fatal("SHELL INJECTION EXECUTED through Engine.Run!")
	}
	if !strings.Contains(res.Run.TargetOutput, malicious) {
		t.Fatalf("expected literal output containing %q, got %q", malicious, res.Run.TargetOutput)
	}
}

// TestShellOutputIsBounded: a command with much output ends normally, and only
// the start of its output is kept.
func TestShellOutputIsBounded(t *testing.T) {
	eng, _ := newTestEngine(t, map[string]config.Action{
		"noisy": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Timeout: "30s",
			Command: "echo first; head -c 50000000 /dev/zero | tr '\\0' x"},
	})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "noisy", IdempotencyKey: "noisy-1"})
	if err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	out := res.Run.TargetOutput
	if !strings.HasPrefix(out, "first\nxxx") || !strings.HasSuffix(out, "x...[truncated]") || len(out) > 8300 {
		t.Fatalf("state %s, %d bytes of output", res.Run.State, len(out))
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 25<<20 {
		t.Fatalf("50 MB of output took %d bytes of memory", used)
	}
}
