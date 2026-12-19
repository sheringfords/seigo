package reconcile_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/reconcile"
	_ "modernc.org/sqlite"
)

func TestHTTPDriverVerdictsAndDispatchHeader(t *testing.T) {
	var seenHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeader = r.Header.Get("Idempotency-Key")
		switch r.URL.Path {
		case "/jobs/committed":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"job": map[string]any{"state": "applied"}})
		case "/jobs/pending":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"job": map[string]any{"state": "not_started"}})
		case "/jobs/absent":
			w.WriteHeader(http.StatusNotFound)
		case "/jobs/error":
			w.WriteHeader(http.StatusInternalServerError)
		case "/jobs/slow":
			time.Sleep(250 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	drv := &reconcile.HTTPDriver{
		URL:              srv.URL + "/jobs/{{.job}}",
		JSONField:        "job.state",
		JSONEquals:       "applied",
		JSONAbsentEquals: "not_started",
		Timeout:          100 * time.Millisecond,
	}

	// Verify dispatch helper injects Idempotency-Key.
	dispReq, err := drv.NewDispatchRequest(context.Background(), http.MethodPost, srv.URL+"/jobs", nil, "idem-key-123", nil)
	if err != nil {
		t.Fatalf("NewDispatchRequest: %v", err)
	}
	if got := dispReq.Header.Get("Idempotency-Key"); got != "idem-key-123" {
		t.Fatalf("expected Idempotency-Key header %q, got %q", "idem-key-123", got)
	}

	ctx := context.Background()

	// 1. CONFIRMED_COMMITTED via 200 + nested JSON field match.
	res := drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          "run_1",
		IdempotencyKey: "k-committed",
		Inputs:         map[string]string{"job": "committed"},
	})
	if res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED, got %+v", res)
	}
	if seenHeader != "k-committed" {
		t.Fatalf("expected probe to send Idempotency-Key header, got %q", seenHeader)
	}

	// 2. CONFIRMED_ABSENT via 404.
	res = drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          "run_2",
		IdempotencyKey: "k-absent",
		Inputs:         map[string]string{"job": "absent"},
	})
	if res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT on 404, got %+v", res)
	}

	// 3. CONFIRMED_ABSENT via JSONAbsentEquals.
	res = drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          "run_3",
		IdempotencyKey: "k-pending",
		Inputs:         map[string]string{"job": "pending"},
	})
	if res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT on json_absent_equals, got %+v", res)
	}

	// 4. INCONCLUSIVE via 500.
	res = drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          "run_4",
		IdempotencyKey: "k-err",
		Inputs:         map[string]string{"job": "error"},
	})
	if res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE on 500, got %+v", res)
	}

	// 5. INCONCLUSIVE via timeout.
	res = drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          "run_5",
		IdempotencyKey: "k-slow",
		Inputs:         map[string]string{"job": "slow"},
	})
	if res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE on timeout, got %+v", res)
	}
}

func TestSQLDriverVerdictsAndReadOnlyGuard(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "target.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Exec(`CREATE TABLE migrations (id TEXT PRIMARY KEY); INSERT INTO migrations(id) VALUES ('0042');`); err != nil {
		t.Fatalf("seed db: %v", err)
	}

	drv := &reconcile.SQLDriver{
		DriverName: "sqlite",
		DSN:        dbPath,
		Query:      "SELECT EXISTS(SELECT 1 FROM migrations WHERE id = ?)",
		Args:       []string{"{{.migration}}"},
	}
	ctx := context.Background()

	// 1. Committed row exists.
	res := drv.Probe(ctx, reconcile.ProbeRequest{
		Inputs: map[string]string{"migration": "0042"},
	})
	if res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED, got %+v", res)
	}

	// 2. Absent row.
	res = drv.Probe(ctx, reconcile.ProbeRequest{
		Inputs: map[string]string{"migration": "0099"},
	})
	if res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT, got %+v", res)
	}

	// 3. Reject mutating / multi-statement SQL.
	badDrv := &reconcile.SQLDriver{
		DriverName: "sqlite",
		DSN:        dbPath,
		Query:      "SELECT 1; DROP TABLE migrations",
	}
	res = badDrv.Probe(ctx, reconcile.ProbeRequest{})
	if res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE for multi-statement SQL, got %+v", res)
	}
}

func TestCmdDriverVerdicts(t *testing.T) {
	absentCode := 44
	ctx := context.Background()

	// 1. Exit 0 -> CONFIRMED_COMMITTED.
	drv := &reconcile.CmdDriver{
		Command:        "exit 0",
		AbsentExitCode: &absentCode,
	}
	if res := drv.Probe(ctx, reconcile.ProbeRequest{}); res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED, got %+v", res)
	}

	// 2. Exit == AbsentExitCode -> CONFIRMED_ABSENT.
	drv.Command = "exit 44"
	if res := drv.Probe(ctx, reconcile.ProbeRequest{}); res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT, got %+v", res)
	}

	// 3. Other exit code -> INCONCLUSIVE.
	drv.Command = "exit 2"
	if res := drv.Probe(ctx, reconcile.ProbeRequest{}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE on exit 2, got %+v", res)
	}

	// 4. Timeout -> INCONCLUSIVE.
	drv.Command = "sleep 2"
	drv.Timeout = 50 * time.Millisecond
	if res := drv.Probe(ctx, reconcile.ProbeRequest{}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE on timeout, got %+v", res)
	}
}
