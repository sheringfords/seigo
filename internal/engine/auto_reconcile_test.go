package engine_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/proof"
	_ "modernc.org/sqlite"
)

func TestAutoDerivedOperationIdentityDeduplicatesWithoutExplicitKey(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "auto_count.txt")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.staging": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "echo 1 >> " + counterFile + " && echo ok {{.service}} {{.tag}}",
			Timeout: "5s", EffectIdentity: config.IdentityFields{"service", "tag"},
		},
	})
	ctx := context.Background()

	// Omit IdempotencyKey completely; Seigo derives canonical op:<sha256>.
	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName: "deploy.staging",
		Inputs:     map[string]string{"service": "api", "tag": "v1"},
	})
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !strings.HasPrefix(res1.Run.IdempotencyKey, identity.Prefix) {
		t.Fatalf("expected auto-derived key with %q prefix, got %q", identity.Prefix, res1.Run.IdempotencyKey)
	}
	if res1.Deduplicated {
		t.Fatal("first run should not be deduplicated")
	}

	// Second call with omitted key and same inputs deduplicates to the exact same run.
	res2, err := eng.Run(ctx, engine.RunRequest{
		ActionName: "deploy.staging",
		Inputs:     map[string]string{"tag": "v1", "service": "api"},
	})
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if !res2.Deduplicated || !res2.Duplicate || res2.Run.ID != res1.Run.ID {
		t.Fatalf("expected deduplication to %s, got id=%s dedup=%v", res1.Run.ID, res2.Run.ID, res2.Deduplicated)
	}

	data, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("read counter: %v", err)
	}
	if got := len(strings.Split(strings.TrimSpace(string(data)), "\n")); got != 1 {
		t.Fatalf("expected 1 execution, got %d", got)
	}
}

func TestAutoReconcileCommittedOnRetryHTTPDriver(t *testing.T) {
	var writes atomic.Int32
	var committed atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			writes.Add(1)
			committed.Store(true)
			// Simulate crash/500 AFTER commit so Seigo marks UNCERTAIN.
			w.WriteHeader(http.StatusInternalServerError)
		case http.MethodGet:
			if committed.Load() {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"status":"committed"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	eng, _ := newTestEngine(t, map[string]config.Action{
		"charge.create": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: `curl -fsS -X POST ` + srv.URL + `/charges/{{.id}}`,
			Timeout: "5s",
			Reconcile: &config.ReconcileConfig{
				Driver:       "http",
				AbsentStatus: []int{404},
				URL:          srv.URL + "/charges/{{.id}}",
				ProbeInputs:  []string{"id"},
				JSONField:    "status",
				JSONEquals:   "committed",
			},
		},
	})
	ctx := context.Background()

	// 1. First attempt writes to target, then gets 500 -> UNCERTAIN.
	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "charge.create",
		IdempotencyKey: "chg-100",
		Inputs:         map[string]string{"id": "100"},
	})
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if res1.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN, got %s", res1.Run.State)
	}
	// Advance past delivery quiescence window before probing for absent-retry.
	res1.Run.UpdatedAt = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
	if err := eng.Store.UpdateRun(ctx, res1.Run); err != nil {
		t.Fatalf("backdate run for quiescence: %v", err)
	}

	// 2. Retry automatically probes HTTP driver -> CONFIRMED_COMMITTED -> RECONCILED without re-posting.
	res2, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "charge.create",
		IdempotencyKey: "chg-100",
		Inputs:         map[string]string{"id": "100"},
	})
	if err != nil {
		t.Fatalf("retry with auto-reconcile failed: %v", err)
	}
	if !res2.AutoReconciled || res2.Run.State != engine.StateReconciled {
		t.Fatalf("expected AutoReconciled RECONCILED, got %+v", res2)
	}
	if res2.Run.ReconciliationActor != "seigo-auto:http" || res2.Run.ReconciliationDisposition != engine.DispositionSucceeded {
		t.Fatalf("unexpected reconciliation metadata: actor=%q disp=%q", res2.Run.ReconciliationActor, res2.Run.ReconciliationDisposition)
	}
	if got := writes.Load(); got != 1 {
		t.Fatalf("duplicate write occurred! writes=%d", got)
	}

	// 3. Proof bundle verifies offline and contains probe_confirmed_committed + reconciled.
	bundle, err := eng.BuildProof(ctx, res1.Run.ID)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	vr, err := proof.VerifyBundle(*bundle)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyBundle failed: %v", err)
	}
}

func TestAutoReconcileAbsentAllowsSingleControlledRetrySQLDriver(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "app.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`CREATE TABLE applied (id TEXT PRIMARY KEY);`); err != nil {
		t.Fatalf("create table: %v", err)
	}
	_ = db.Close()

	failOnceMarker := filepath.Join(dir, "failed_once")
	// First invocation crashes BEFORE writing to SQLite; second invocation inserts the row.
	scriptPath := filepath.Join(dir, "apply.sh")
	script := `#!/bin/sh
if [ ! -f "` + failOnceMarker + `" ]; then
  touch "` + failOnceMarker + `"
  exit 1
fi
exit 0
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	eng, _ := newTestEngine(t, map[string]config.Action{
		"migrate.apply": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			AllowTimedAbsentRetry: true,

			Command: scriptPath,
			Timeout: "10s",
			Reconcile: &config.ReconcileConfig{
				Driver:      "sql",
				DSN:         dbPath,
				Query:       "SELECT EXISTS(SELECT 1 FROM applied WHERE id = ?)",
				Args:        []string{"{{.mig}}"},
				ProbeInputs: []string{"mig"},
			},
		},
	})
	ctx := context.Background()

	// 1. First attempt fails before write -> UNCERTAIN.
	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "migrate.apply",
		IdempotencyKey: "mig-absent-1",
		Inputs:         map[string]string{"mig": "0055"},
	})
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if res1.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN, got %s", res1.Run.State)
	}
	// Advance past delivery quiescence window before probing for absent-retry.
	res1.Run.UpdatedAt = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
	if err := eng.Store.UpdateRun(ctx, res1.Run); err != nil {
		t.Fatalf("backdate run for quiescence: %v", err)
	}

	// 2. Retry probes SQLite -> CONFIRMED_ABSENT -> records probe_confirmed_absent -> single controlled retry succeeds!
	res2, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "migrate.apply",
		IdempotencyKey: "mig-absent-1",
		Inputs:         map[string]string{"mig": "0055"},
	})
	if err != nil {
		t.Fatalf("controlled retry failed: %v", err)
	}
	if !res2.RetriedAfterAbsent || res2.Run.State != engine.StateReported {
		t.Fatalf("expected RetriedAfterAbsent + REPORTED_SUCCESS, got %+v", res2)
	}

	// Verify signed event log contains probe_confirmed_absent and verifies offline.
	bundle, err := eng.BuildProof(ctx, res1.Run.ID)
	if err != nil {
		t.Fatalf("BuildProof: %v", err)
	}
	vr, err := proof.VerifyBundle(*bundle)
	if err != nil || !vr.Valid {
		t.Fatalf("VerifyBundle: %v", err)
	}
	foundAbsentEv := false
	for _, ev := range bundle.Events {
		if ev.EventType == proof.EventProbeConfirmedAbsent {
			foundAbsentEv = true
		}
	}
	if !foundAbsentEv {
		t.Fatal("expected signed probe_confirmed_absent event in proof bundle")
	}
}

func TestAutoReconcileInconclusiveFailsClosed(t *testing.T) {
	absentCode := 44
	eng, _ := newTestEngine(t, map[string]config.Action{
		"deploy.edge": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: "exit 1",
			Timeout: "5s",
			Reconcile: &config.ReconcileConfig{
				Driver:         "cmd",
				ProbeCmd:       "exit 2", // neither 0 nor absentCode (44) -> INCONCLUSIVE
				AbsentExitCode: &absentCode,
			},
		},
	})
	ctx := context.Background()

	res1, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.edge",
		IdempotencyKey: "edge-inc-1",
	})
	if err != nil || res1.Run.State != engine.StateUncertain {
		t.Fatalf("expected UNCERTAIN, got res=%+v err=%v", res1, err)
	}

	// Explicit AutoReconcile must fail closed with ErrProbeInconclusive and keep UNCERTAIN.
	autoRes, err := eng.AutoReconcile(ctx, res1.Run.ID)
	if !errors.Is(err, engine.ErrProbeInconclusive) {
		t.Fatalf("expected ErrProbeInconclusive, got %v", err)
	}
	if autoRes == nil || autoRes.Run.State != engine.StateUncertain {
		t.Fatalf("expected run to remain UNCERTAIN, got %+v", autoRes)
	}

	// Retry must also fail closed with ErrBlindReplayBlocked.
	retryRes, err := eng.Run(ctx, engine.RunRequest{
		ActionName:     "deploy.edge",
		IdempotencyKey: "edge-inc-1",
	})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) {
		t.Fatalf("expected ErrBlindReplayBlocked, got %v", err)
	}
	if retryRes == nil || !retryRes.BlockedBlindReplay || retryRes.Run.State != engine.StateUncertain {
		t.Fatalf("expected BlockedBlindReplay + UNCERTAIN, got %+v", retryRes)
	}
}
