package sim

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	_ "modernc.org/sqlite"
)

const DefaultSeed int64 = 20260301

// Fault kinds injected deterministically across schedules.
const (
	FaultCrashBeforeWrite           = "crash_before_write"
	FaultCrashAfterWriteBeforeAck   = "crash_after_write_before_ack"
	FaultDroppedTCPEOF              = "dropped_tcp_eof"
	FaultConcurrentDuplicate        = "concurrent_duplicate_callers"
	FaultRetryMissingOrReorderedKey = "retry_changed_or_missing_key"
	FaultProbeTimeoutInconclusive   = "probe_timeout_inconclusive"
	FaultProofOneByteTamper         = "proof_1byte_tamper"
)

const (
	SubsystemHTTP     = "http"
	SubsystemSQL      = "sql"
	SubsystemMCPProxy = "mcp_proxy"
)

var allFaults = []string{
	FaultCrashBeforeWrite,
	FaultCrashAfterWriteBeforeAck,
	FaultDroppedTCPEOF,
	FaultConcurrentDuplicate,
	FaultRetryMissingOrReorderedKey,
	FaultProbeTimeoutInconclusive,
	FaultProofOneByteTamper,
}

var allSubsystems = []string{
	SubsystemHTTP,
	SubsystemSQL,
	SubsystemMCPProxy,
}

// Options configures a deterministic simulation run.
type Options struct {
	Seed      int64
	Schedules int
}

// Report summarizes all injected schedules, outcomes, and hard invariant checks.
type Report struct {
	Seed      int64
	Schedules int
	Duration  time.Duration

	BySubsystem map[string]int
	ByFault     map[string]int

	// Hard zero-violation invariants.
	DuplicateWrites         int
	SilentFalseSuccess      int
	UnreconciledBlindReplay int
	TamperEscapes           int

	// Honest reconciliation and verification telemetry.
	AutoReconciledCommitted   int
	AutoReconciledAbsentRetry int
	EscalatedInconclusive     int
	DeduplicatedClean         int
	TamperDetected            int
	ProofsVerified            int

	Violations []string
}

// OK reports whether all hard safety invariants held with zero violations.
func (r *Report) OK() bool {
	return r.DuplicateWrites == 0 &&
		r.SilentFalseSuccess == 0 &&
		r.UnreconciledBlindReplay == 0 &&
		r.TamperEscapes == 0 &&
		len(r.Violations) == 0
}

// FormatTable renders a crisp terminal summary table for `make sim`.
func (r *Report) FormatTable() string {
	var sb strings.Builder
	status := "PASS"
	if !r.OK() {
		status = "FAIL"
	}
	fmt.Fprintf(&sb, "SEIGO DETERMINISTIC CRASH & FAULT SIMULATION [%s]\n", status)
	fmt.Fprintf(&sb, "====================================================================\n")
	fmt.Fprintf(&sb, "Seed:        %d\n", r.Seed)
	fmt.Fprintf(&sb, "Schedules:   %d\n", r.Schedules)
	fmt.Fprintf(&sb, "Duration:    %s\n", r.Duration.Round(time.Millisecond))
	fmt.Fprintf(&sb, "\nSubsystems Exercised:\n")
	for _, s := range allSubsystems {
		fmt.Fprintf(&sb, "  %-28s %d\n", s, r.BySubsystem[s])
	}
	fmt.Fprintf(&sb, "\nFaults Injected:\n")
	for _, f := range allFaults {
		fmt.Fprintf(&sb, "  %-28s %d\n", f, r.ByFault[f])
	}
	fmt.Fprintf(&sb, "\nHard Safety Invariants (must be 0):\n")
	fmt.Fprintf(&sb, "  %-28s %d\n", "duplicate_writes", r.DuplicateWrites)
	fmt.Fprintf(&sb, "  %-28s %d\n", "silent_false_success", r.SilentFalseSuccess)
	fmt.Fprintf(&sb, "  %-28s %d\n", "unreconciled_blind_replay", r.UnreconciledBlindReplay)
	fmt.Fprintf(&sb, "  %-28s %d\n", "tamper_escapes", r.TamperEscapes)
	fmt.Fprintf(&sb, "\nReconciliation & Proof Telemetry:\n")
	fmt.Fprintf(&sb, "  %-28s %d\n", "auto_reconciled_committed", r.AutoReconciledCommitted)
	fmt.Fprintf(&sb, "  %-28s %d\n", "auto_reconciled_absent_retry", r.AutoReconciledAbsentRetry)
	fmt.Fprintf(&sb, "  %-28s %d\n", "escalated_inconclusive", r.EscalatedInconclusive)
	fmt.Fprintf(&sb, "  %-28s %d\n", "deduplicated_clean", r.DeduplicatedClean)
	fmt.Fprintf(&sb, "  %-28s %d\n", "tamper_detected", r.TamperDetected)
	fmt.Fprintf(&sb, "  %-28s %d\n", "proofs_verified", r.ProofsVerified)
	if len(r.Violations) > 0 {
		fmt.Fprintf(&sb, "\nViolations (%d):\n", len(r.Violations))
		limit := len(r.Violations)
		if limit > 10 {
			limit = 10
		}
		for i := 0; i < limit; i++ {
			fmt.Fprintf(&sb, "  - %s\n", r.Violations[i])
		}
	}
	fmt.Fprintf(&sb, "====================================================================\n")
	return sb.String()
}

// Run executes opts.Schedules deterministic fault-injection schedules across the
// HTTP driver, SQL driver, and MCP proxy, asserting zero invariant violations.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.Seed == 0 {
		opts.Seed = DefaultSeed
	}
	if opts.Schedules <= 0 {
		opts.Schedules = 1000
	}

	start := time.Now()
	tmpDir, err := os.MkdirTemp("", "seigo-sim-*")
	if err != nil {
		return nil, fmt.Errorf("create temp sim dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	stateDir := filepath.Join(tmpDir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(stateDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()

	// Target SQLite DB for real SQL driver schedules.
	targetDBPath := filepath.Join(tmpDir, "target.db")
	targetDB, err := sql.Open("sqlite", targetDBPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = targetDB.Close() }()
	targetDB.SetMaxOpenConns(1)
	if _, err := targetDB.Exec(`
		PRAGMA journal_mode=WAL;
		PRAGMA busy_timeout=5000;
		CREATE TABLE IF NOT EXISTS effects (
			op_id TEXT PRIMARY KEY,
			write_count INTEGER NOT NULL DEFAULT 0
		);
	`); err != nil {
		return nil, err
	}

	// Target loopback HTTP server with fault injection and TCP hijacking.
	httpTarget := newSimHTTPTarget()
	httpSrv := httptest.NewServer(httpTarget)
	defer httpSrv.Close()

	eng := engine.New(&config.Config{Version: 1, Actions: map[string]config.Action{}}, st, id, tmpDir)
	rng := rand.New(rand.NewSource(opts.Seed))

	rep := &Report{
		Seed:        opts.Seed,
		Schedules:   opts.Schedules,
		BySubsystem: make(map[string]int),
		ByFault:     make(map[string]int),
	}

	for i := 0; i < opts.Schedules; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		subsystem := allSubsystems[i%len(allSubsystems)]
		fault := allFaults[rng.Intn(len(allFaults))]
		rep.BySubsystem[subsystem]++
		rep.ByFault[fault]++

		opID := fmt.Sprintf("s%d_%04d", opts.Seed, i)
		switch subsystem {
		case SubsystemHTTP:
			runHTTPSchedule(ctx, eng, st, id, httpSrv.URL, httpTarget, opID, fault, rng, rep)
		case SubsystemSQL:
			runSQLSchedule(ctx, eng, st, id, targetDB, targetDBPath, opID, fault, rng, rep)
		case SubsystemMCPProxy:
			runMCPProxySchedule(ctx, eng, st, id, tmpDir, httpSrv.URL, httpTarget, opID, fault, rng, rep)
		}
	}

	rep.Duration = time.Since(start)
	return rep, nil
}

// --- HTTP target with deterministic per-op fault controls ---

type httpOpBehavior struct {
	dropTCPAfterWrite bool
	fail500AfterWrite bool
	probeFail500      bool
	probeSlow         bool
}

type simHTTPTarget struct {
	mu        sync.Mutex
	writes    map[string]int
	committed map[string]bool
	behaviors map[string]httpOpBehavior
}

func newSimHTTPTarget() *simHTTPTarget {
	return &simHTTPTarget{
		writes:    make(map[string]int),
		committed: make(map[string]bool),
		behaviors: make(map[string]httpOpBehavior),
	}
}

func (t *simHTTPTarget) setBehavior(opID string, b httpOpBehavior) {
	t.mu.Lock()
	t.behaviors[opID] = b
	t.mu.Unlock()
}

func (t *simHTTPTarget) writeCount(opID string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writes[opID]
}

func (t *simHTTPTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	opID := strings.TrimPrefix(r.URL.Path, "/ops/")
	t.mu.Lock()
	beh := t.behaviors[opID]
	t.mu.Unlock()

	switch r.Method {
	case http.MethodPost:
		t.mu.Lock()
		t.writes[opID]++
		t.committed[opID] = true
		t.mu.Unlock()

		if beh.dropTCPAfterWrite {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if beh.fail500AfterWrite {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"committed"}`))

	case http.MethodGet:
		if beh.probeSlow {
			time.Sleep(120 * time.Millisecond)
		}
		if beh.probeFail500 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		t.mu.Lock()
		ok := t.committed[opID]
		t.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"committed"}`))
	}
}

// --- Subsystem 1: HTTP Driver schedules ---

func runHTTPSchedule(
	ctx context.Context,
	eng *engine.Engine,
	st *store.Store,
	id *proof.Identity,
	baseURL string,
	target *simHTTPTarget,
	opID string,
	fault string,
	rng *rand.Rand,
	rep *Report,
) {
	probeTimeout := 500 * time.Millisecond
	if fault == FaultProbeTimeoutInconclusive {
		probeTimeout = 40 * time.Millisecond
	}
	drv := &reconcile.HTTPDriver{
		URL:        baseURL + "/ops/{{.op_id}}",
		JSONField:  "status",
		JSONEquals: "committed",
		Timeout:    probeTimeout,
	}
	eng.Drivers = map[string]reconcile.Driver{"http.write": drv}

	inputs := map[string]string{"op_id": opID, "amount": fmt.Sprintf("%d", 10+rng.Intn(90))}
	opKey, err := identity.ForAction("http.write", inputs)
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("http %s: identity err: %v", opID, err))
		return
	}
	inputHash, _ := proof.HashInputs(inputs)
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")

	dispatchClient := &http.Client{
		Timeout:   500 * time.Millisecond,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	dispatchHTTP := func(key string) error {
		req, err := drv.NewDispatchRequest(ctx, http.MethodPost, baseURL+"/ops/"+opID, nil, key, nil)
		if err != nil {
			return err
		}
		resp, err := dispatchClient.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode >= 400 {
			return fmt.Errorf("http status %d", resp.StatusCode)
		}
		return nil
	}

	switch fault {
	case FaultCrashBeforeWrite:
		// Persist DISPATCHED (dead PID), crash BEFORE sending HTTP POST.
		run := createCrashedDispatchedRun(ctx, st, id, "http.write", opKey, inputs, inputHash, now)
		// Recover via GetRun -> UNCERTAIN.
		got, err := eng.GetRun(ctx, run.ID)
		if err != nil || got.State != engine.StateUncertain {
			rep.SilentFalseSuccess++
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s crash_before_write: expected UNCERTAIN, got %v %v", opID, got, err))
			return
		}
		// Probe confirms absent -> claim single controlled retry -> POST once.
		probeRes := drv.Probe(ctx, reconcile.ProbeRequest{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, Inputs: inputs})
		if probeRes.Verdict != reconcile.VerdictConfirmedAbsent {
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s crash_before_write: expected CONFIRMED_ABSENT, got %s", opID, probeRes.Verdict))
			return
		}
		claimed, err := st.ClaimAbsentRetry(ctx, id, run.ID, os.Getpid(), now, 1, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: now, Actor: "seigo-auto:http", Summary: probeRes.Reason,
		})
		if err != nil || !claimed {
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s crash_before_write: claim retry failed: %v", opID, err))
			return
		}
		if err := dispatchHTTP(opKey); err != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s retry dispatch failed: %v", opID, err))
			return
		}
		finishRunReported(ctx, st, id, run)
		rep.AutoReconciledAbsentRetry++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultCrashAfterWriteBeforeAck, FaultDroppedTCPEOF:
		if fault == FaultDroppedTCPEOF {
			target.setBehavior(opID, httpOpBehavior{dropTCPAfterWrite: true})
		} else {
			target.setBehavior(opID, httpOpBehavior{fail500AfterWrite: true})
		}
		run := createPendingAndClaim(ctx, st, id, "http.write", opKey, inputs, inputHash, now)
		err := dispatchHTTP(opKey)
		if err == nil {
			rep.SilentFalseSuccess++
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s %s: expected transport/500 failure", opID, fault))
			return
		}
		markRunUncertain(ctx, st, id, run, err.Error())
		// Auto-reconcile probes HTTP GET -> CONFIRMED_COMMITTED -> RECONCILED without re-writing.
		res, err := eng.AutoReconcile(ctx, run.ID)
		if err != nil || res.Run.State != engine.StateReconciled || res.Run.ReconciliationActor != "seigo-auto:http" {
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s %s: auto-reconcile failed: %+v %v", opID, fault, res, err))
			return
		}
		rep.AutoReconciledCommitted++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultConcurrentDuplicate:
		const workers = 6
		var wg sync.WaitGroup
		startCh := make(chan struct{})
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				rec, created, err := st.CreateRunIfNotExists(ctx, store.RunRecord{
					ID: newSimRunID(), ActionName: "http.write", IdempotencyKey: opKey,
					Inputs: inputs, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
				})
				if err != nil || !created {
					return
				}
				_, _ = st.AppendEvent(ctx, id, proof.Event{
					RunID: rec.ID, ActionName: rec.ActionName, IdempotencyKey: rec.IdempotencyKey,
					EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized",
				})
				claimed, _ := st.ClaimTransition(ctx, rec.ID, engine.StatePending, engine.StateDispatched, os.Getpid(), "", now)
				if !claimed {
					return
				}
				_ = dispatchHTTP(opKey)
				finishRunReported(ctx, st, id, rec)
			}()
		}
		close(startCh)
		wg.Wait()
		rep.DeduplicatedClean++

	case FaultRetryMissingOrReorderedKey:
		// First call uses canonical identity with inputs; retry omits key and uses reordered map.
		run := createPendingAndClaim(ctx, st, id, "http.write", opKey, inputs, inputHash, now)
		_ = dispatchHTTP(opKey)
		finishRunReported(ctx, st, id, run)
		reordered := map[string]string{"amount": inputs["amount"], "op_id": opID}
		retryKey, _ := identity.ForAction("http.write", reordered)
		if retryKey != opKey {
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s canonical key mismatch", opID))
			return
		}
		_, created, _ := st.CreateRunIfNotExists(ctx, store.RunRecord{
			ID: newSimRunID(), ActionName: "http.write", IdempotencyKey: retryKey,
			Inputs: reordered, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
		})
		if created {
			rep.DuplicateWrites++
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s canonical retry created duplicate run", opID))
			return
		}
		rep.DeduplicatedClean++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultProbeTimeoutInconclusive:
		target.setBehavior(opID, httpOpBehavior{fail500AfterWrite: true, probeFail500: rng.Intn(2) == 0, probeSlow: true})
		run := createPendingAndClaim(ctx, st, id, "http.write", opKey, inputs, inputHash, now)
		_ = dispatchHTTP(opKey)
		markRunUncertain(ctx, st, id, run, "http 500 after write")
		autoRes, err := eng.AutoReconcile(ctx, run.ID)
		if !errors.Is(err, engine.ErrProbeInconclusive) || autoRes == nil || autoRes.Run.State != engine.StateUncertain {
			rep.SilentFalseSuccess++
			rep.Violations = append(rep.Violations, fmt.Sprintf("http %s probe_inconclusive: failed to stay UNCERTAIN (%v)", opID, err))
			return
		}
		// Must not allow replay while UNCERTAIN.
		got, _ := eng.GetRun(ctx, run.ID)
		if got.State != engine.StateUncertain {
			rep.UnreconciledBlindReplay++
		}
		rep.EscalatedInconclusive++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultProofOneByteTamper:
		run := createPendingAndClaim(ctx, st, id, "http.write", opKey, inputs, inputHash, now)
		_ = dispatchHTTP(opKey)
		finishRunReported(ctx, st, id, run)
		checkOneByteTamper(ctx, eng, run.ID, rep)
	}

	if wc := target.writeCount(opID); wc > 1 {
		rep.DuplicateWrites += wc - 1
		rep.Violations = append(rep.Violations, fmt.Sprintf("http %s (%s): duplicate writes=%d", opID, fault, wc))
	}
}

// --- Subsystem 2: SQL Driver schedules ---

func runSQLSchedule(
	ctx context.Context,
	eng *engine.Engine,
	st *store.Store,
	id *proof.Identity,
	targetDB *sql.DB,
	targetDBPath string,
	opID string,
	fault string,
	rng *rand.Rand,
	rep *Report,
) {
	drv := &reconcile.SQLDriver{
		DriverName: "sqlite",
		DSN:        targetDBPath,
		Query:      "SELECT EXISTS(SELECT 1 FROM effects WHERE op_id = ?)",
		Args:       []string{"{{.op_id}}"},
		Timeout:    2 * time.Second,
	}
	eng.Drivers = map[string]reconcile.Driver{"sql.migrate": drv}

	inputs := map[string]string{"op_id": opID, "shard": fmt.Sprintf("s%d", rng.Intn(4))}
	opKey, _ := identity.ForAction("sql.migrate", inputs)
	inputHash, _ := proof.HashInputs(inputs)
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")

	applySQLWrite := func() error {
		_, err := targetDB.ExecContext(ctx, `
			INSERT INTO effects(op_id, write_count) VALUES (?, 1)
			ON CONFLICT(op_id) DO UPDATE SET write_count = write_count + 1
		`, opID)
		return err
	}

	switch fault {
	case FaultCrashBeforeWrite:
		run := createCrashedDispatchedRun(ctx, st, id, "sql.migrate", opKey, inputs, inputHash, now)
		got, err := eng.GetRun(ctx, run.ID)
		if err != nil || got.State != engine.StateUncertain {
			rep.SilentFalseSuccess++
			return
		}
		probeRes := drv.Probe(ctx, reconcile.ProbeRequest{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, Inputs: inputs})
		if probeRes.Verdict != reconcile.VerdictConfirmedAbsent {
			rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s crash_before_write: got %s", opID, probeRes.Verdict))
			return
		}
		claimed, err := st.ClaimAbsentRetry(ctx, id, run.ID, os.Getpid(), now, 1, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: now, Actor: "seigo-auto:sql", Summary: probeRes.Reason,
		})
		if err != nil || !claimed {
			rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s claim absent retry failed: %v", opID, err))
			return
		}
		_ = applySQLWrite()
		finishRunReported(ctx, st, id, run)
		rep.AutoReconciledAbsentRetry++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultCrashAfterWriteBeforeAck, FaultDroppedTCPEOF:
		run := createPendingAndClaim(ctx, st, id, "sql.migrate", opKey, inputs, inputHash, now)
		_ = applySQLWrite()
		// Crash / drop before recording success.
		markRunUncertain(ctx, st, id, run, "connection dropped after commit")
		res, err := eng.AutoReconcile(ctx, run.ID)
		if err != nil || res.Run.State != engine.StateReconciled || res.Run.ReconciliationActor != "seigo-auto:sql" {
			rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s %s: auto-reconcile failed: %+v %v", opID, fault, res, err))
			return
		}
		rep.AutoReconciledCommitted++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultConcurrentDuplicate:
		const workers = 6
		var wg sync.WaitGroup
		startCh := make(chan struct{})
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				rec, created, err := st.CreateRunIfNotExists(ctx, store.RunRecord{
					ID: newSimRunID(), ActionName: "sql.migrate", IdempotencyKey: opKey,
					Inputs: inputs, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
				})
				if err != nil || !created {
					return
				}
				_, _ = st.AppendEvent(ctx, id, proof.Event{
					RunID: rec.ID, ActionName: rec.ActionName, IdempotencyKey: rec.IdempotencyKey,
					EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized",
				})
				claimed, _ := st.ClaimTransition(ctx, rec.ID, engine.StatePending, engine.StateDispatched, os.Getpid(), "", now)
				if !claimed {
					return
				}
				_ = applySQLWrite()
				finishRunReported(ctx, st, id, rec)
			}()
		}
		close(startCh)
		wg.Wait()
		rep.DeduplicatedClean++

	case FaultRetryMissingOrReorderedKey:
		run := createPendingAndClaim(ctx, st, id, "sql.migrate", opKey, inputs, inputHash, now)
		_ = applySQLWrite()
		finishRunReported(ctx, st, id, run)
		retryKey, _ := identity.ForAction("sql.migrate", map[string]string{"shard": inputs["shard"], "op_id": opID})
		_, created, _ := st.CreateRunIfNotExists(ctx, store.RunRecord{
			ID: newSimRunID(), ActionName: "sql.migrate", IdempotencyKey: retryKey,
			Inputs: inputs, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
		})
		if created {
			rep.DuplicateWrites++
		}
		rep.DeduplicatedClean++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultProbeTimeoutInconclusive:
		// Configure SQL driver against non-existent table -> INCONCLUSIVE -> fail closed.
		eng.Drivers["sql.migrate"] = &reconcile.SQLDriver{
			DriverName: "sqlite",
			DSN:        targetDBPath,
			Query:      "SELECT EXISTS(SELECT 1 FROM missing_table WHERE op_id = ?)",
			Args:       []string{"{{.op_id}}"},
		}
		run := createPendingAndClaim(ctx, st, id, "sql.migrate", opKey, inputs, inputHash, now)
		_ = applySQLWrite()
		markRunUncertain(ctx, st, id, run, "timeout waiting for DDL")
		autoRes, err := eng.AutoReconcile(ctx, run.ID)
		if !errors.Is(err, engine.ErrProbeInconclusive) || autoRes == nil || autoRes.Run.State != engine.StateUncertain {
			rep.SilentFalseSuccess++
			rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s inconclusive failed to stay UNCERTAIN", opID))
			return
		}
		rep.EscalatedInconclusive++
		verifyProofOrRecord(ctx, eng, run.ID, rep)

	case FaultProofOneByteTamper:
		run := createPendingAndClaim(ctx, st, id, "sql.migrate", opKey, inputs, inputHash, now)
		_ = applySQLWrite()
		finishRunReported(ctx, st, id, run)
		checkOneByteTamper(ctx, eng, run.ID, rep)
	}

	var wc int
	_ = targetDB.QueryRowContext(ctx, `SELECT COALESCE(write_count, 0) FROM effects WHERE op_id = ?`, opID).Scan(&wc)
	if wc > 1 {
		rep.DuplicateWrites += wc - 1
		rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s (%s): duplicate writes=%d", opID, fault, wc))
	}
}

// --- Subsystem 3: Transparent MCP Proxy schedules ---

func runMCPProxySchedule(
	ctx context.Context,
	eng *engine.Engine,
	st *store.Store,
	id *proof.Identity,
	workDir string,
	baseURL string,
	target *simHTTPTarget,
	opID string,
	fault string,
	rng *rand.Rand,
	rep *Report,
) {
	var writes atomic.Int32
	amount := 10 + rng.Intn(90)

	// Attach a real HTTP reconciliation driver for the proxied MCP tool when testing auto-reconciliation.
	mcpProbeTimeout := 500 * time.Millisecond
	if fault == FaultProbeTimeoutInconclusive {
		mcpProbeTimeout = 40 * time.Millisecond
	}
	httpDrv := &reconcile.HTTPDriver{
		URL:        baseURL + "/ops/" + opID,
		JSONField:  "status",
		JSONEquals: "committed",
		Timeout:    mcpProbeTimeout,
	}

	serveDown := func(in io.Reader, out io.WriteCloser, crashBefore, crashAfter bool) {
		defer func() { _ = out.Close() }()
		sc := bufio.NewScanner(in)
		enc := json.NewEncoder(out)
		for sc.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
			}
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			if req.Method != "tools/call" {
				_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
				continue
			}
			if crashBefore {
				// Crash before mutating target.
				return
			}
			writes.Add(1)
			// Mirror commit into HTTP target so HTTPDriver can probe authoritatively.
			target.mu.Lock()
			target.writes["mcp_"+opID]++
			target.committed[opID] = true
			target.mu.Unlock()
			if crashAfter {
				// Crash/drop stdout AFTER write committed.
				return
			}
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": "ok"}}, "isError": false},
			})
		}
	}

	runSession := func(p *proxy.Proxy, reqLines []string, crashBefore, crashAfter bool) []string {
		downInR, downInW := io.Pipe()
		downOutR, downOutW := io.Pipe()
		go serveDown(downInR, downOutW, crashBefore, crashAfter)
		var out bytes.Buffer
		_ = p.Serve(ctx, strings.NewReader(strings.Join(reqLines, "\n")+"\n"), &out, downOutR, downInW)
		_ = downInW.Close()
		trimmed := strings.TrimSpace(out.String())
		if trimmed == "" {
			return nil
		}
		return strings.Split(trimmed, "\n")
	}

	call1 := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"apply_effect","arguments":{"op_id":%q,"amount":%d}}}`, opID, amount)
	// Reordered JSON keys — tests canonical operation identity!
	call2Reordered := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apply_effect","arguments":{"amount":%d,"op_id":%q}}}`, amount, opID)

	switch fault {
	case FaultCrashBeforeWrite:
		p1, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
		lines1 := runSession(p1, []string{call1}, true, false)
		if len(lines1) != 1 || !strings.Contains(lines1[0], "UNCERTAIN") {
			rep.SilentFalseSuccess++
			return
		}
		// Restart proxy WITH HTTP driver -> probe sees 404 (CONFIRMED_ABSENT) -> single controlled retry succeeds!
		p2, _ := proxy.New(proxy.Options{
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], `"ok"`) {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s crash_before_write retry failed: %v", opID, lines2))
			return
		}
		rep.AutoReconciledAbsentRetry++

	case FaultCrashAfterWriteBeforeAck, FaultDroppedTCPEOF:
		p1, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
		lines1 := runSession(p1, []string{call1}, false, true)
		if len(lines1) != 1 || !strings.Contains(lines1[0], "UNCERTAIN") {
			rep.SilentFalseSuccess++
			return
		}
		// Restart proxy WITH HTTP driver -> probe sees 200 committed -> auto-reconciled without second write!
		p2, _ := proxy.New(proxy.Options{
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], `auto_reconciled`) || !strings.Contains(lines2[0], `RECONCILED`) {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s %s auto-reconcile failed: %v", opID, fault, lines2))
			return
		}
		rep.AutoReconciledCommitted++

	case FaultConcurrentDuplicate:
		const workers = 4
		var wg sync.WaitGroup
		startCh := make(chan struct{})
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startCh
				p, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
				_ = runSession(p, []string{call1}, false, false)
			}()
		}
		close(startCh)
		wg.Wait()
		rep.DeduplicatedClean++

	case FaultRetryMissingOrReorderedKey:
		p, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
		lines := runSession(p, []string{call1, call2Reordered}, false, false)
		if len(lines) != 2 {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s reordered retry: expected 2 responses", opID))
			return
		}
		rep.DeduplicatedClean++

	case FaultProbeTimeoutInconclusive:
		target.setBehavior(opID, httpOpBehavior{probeFail500: true})
		p1, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
		_ = runSession(p1, []string{call1}, false, true)
		p2, _ := proxy.New(proxy.Options{
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], "blocked_blind_replay") {
			rep.UnreconciledBlindReplay++
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s inconclusive failed to block replay: %v", opID, lines2))
			return
		}
		rep.EscalatedInconclusive++

	case FaultProofOneByteTamper:
		p, _ := proxy.New(proxy.Options{Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond})
		_ = runSession(p, []string{call1}, false, false)
		opKey, _ := identity.ForMCPTool("sim-mcp", "apply_effect", json.RawMessage(fmt.Sprintf(`{"op_id":%q,"amount":%d}`, opID, amount)))
		run, err := st.GetRunByIdempotencyKey(ctx, opKey)
		if err != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s lookup run for tamper test: %v", opID, err))
			return
		}
		checkOneByteTamper(ctx, eng, run.ID, rep)
	}

	if got := int(writes.Load()); got > 1 {
		rep.DuplicateWrites += got - 1
		rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s (%s): duplicate writes=%d", opID, fault, got))
	}
}

// --- Helpers ---

var simRunSeq atomic.Uint64

func newSimRunID() string {
	return fmt.Sprintf("run_sim_%08x", simRunSeq.Add(1))
}

func createPendingAndClaim(ctx context.Context, st *store.Store, id *proof.Identity, action, key string, inputs map[string]string, inputHash, now string) store.RunRecord {
	run := store.RunRecord{
		ID: newSimRunID(), ActionName: action, IdempotencyKey: key,
		Inputs: inputs, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
	}
	_ = st.CreateRun(ctx, run)
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized " + action,
	})
	_, _ = st.ClaimTransition(ctx, run.ID, engine.StatePending, engine.StateDispatched, os.Getpid(), "", now)
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventDispatched, TimestampUTC: now, Actor: "sim", Summary: "Dispatched " + action,
	})
	run.State = engine.StateDispatched
	return run
}

func createCrashedDispatchedRun(ctx context.Context, st *store.Store, id *proof.Identity, action, key string, inputs map[string]string, inputHash, now string) store.RunRecord {
	run := store.RunRecord{
		ID: newSimRunID(), ActionName: action, IdempotencyKey: key,
		Inputs: inputs, InputHash: inputHash, State: engine.StateDispatched,
		DispatchPID: 999998, // dead PID
		CreatedAt:   now, UpdatedAt: now,
	}
	_ = st.CreateRun(ctx, run)
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized " + action,
	})
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventDispatched, TimestampUTC: now, Actor: "sim", Summary: "Dispatched " + action,
	})
	return run
}

func finishRunReported(ctx context.Context, st *store.Store, id *proof.Identity, run store.RunRecord) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	run.State = engine.StateReported
	run.DispatchPID = 0
	run.UpdatedAt = now
	_ = st.UpdateRun(ctx, run)
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventTargetReported, TimestampUTC: now, Actor: "target", Summary: "Target reported success",
	})
}

func markRunUncertain(ctx context.Context, st *store.Store, id *proof.Identity, run store.RunRecord, reason string) {
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	run.State = engine.StateUncertain
	run.DispatchPID = 0
	run.ErrorSummary = reason
	run.UpdatedAt = now
	_ = st.UpdateRun(ctx, run)
	_, _ = st.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventUncertain, TimestampUTC: now, Actor: "seigo", Summary: reason,
	})
}

func verifyProofOrRecord(ctx context.Context, eng *engine.Engine, runID string, rep *Report) {
	bundle, err := eng.BuildProof(ctx, runID)
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("BuildProof %s: %v", runID, err))
		return
	}
	if _, err := proof.VerifyBundle(*bundle); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("VerifyBundle %s: %v", runID, err))
		return
	}
	rep.ProofsVerified++
}

func checkOneByteTamper(ctx context.Context, eng *engine.Engine, runID string, rep *Report) {
	bundle, err := eng.BuildProof(ctx, runID)
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("BuildProof tamper %s: %v", runID, err))
		return
	}
	if _, err := proof.VerifyBundle(*bundle); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("untampered VerifyBundle %s failed: %v", runID, err))
		return
	}
	rep.ProofsVerified++

	// Flip 1 byte in the first event's summary.
	tampered := *bundle
	tampered.Events = append([]proof.Event(nil), bundle.Events...)
	b := []byte(tampered.Events[0].Summary)
	if len(b) == 0 {
		b = []byte("X")
	} else {
		b[0] ^= 0x01
	}
	tampered.Events[0].Summary = string(b)

	if _, err := proof.VerifyBundle(tampered); err == nil {
		rep.TamperEscapes++
		rep.Violations = append(rep.Violations, fmt.Sprintf("1-byte tamper escaped detection for %s", runID))
		return
	}
	rep.TamperDetected++
}
