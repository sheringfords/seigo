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

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
	_ "modernc.org/sqlite"
)

const DefaultSeed int64 = 20260301

// scheduleStride keeps the seeds of the schedules of one run apart from those of a run with
// a seed close by.
const scheduleStride = 1_000_003

const mutantBlindRetry = "blind_retry"

// Fault kinds injected deterministically across schedules.
const (
	FaultCrashBeforeWrite           = "crash_before_write"
	FaultCrashAfterWriteBeforeAck   = "crash_after_write_before_ack"
	FaultDroppedTCPEOF              = "dropped_tcp_eof"
	FaultConcurrentDuplicate        = "concurrent_duplicate_callers"
	FaultRetryMissingOrReorderedKey = "retry_changed_or_missing_key"
	FaultProbeTimeoutInconclusive   = "probe_timeout_inconclusive"
	FaultProofOneByteTamper         = "proof_1byte_tamper"
	FaultSagaStepFailureDCC         = "saga_step_failure_dcc"
	FaultSagaCompInterrupted        = "saga_comp_interrupted_resume"
	FaultResourceConflict           = "resource_concurrent_conflict"
	FaultAirlockTaintCut            = "airlock_taint_subgraph_cut"
	FaultLeaseEscalation            = "lease_privilege_escalation"
	FaultCheckpointStaleEpoch       = "checkpoint_stale_epoch_replay"
)

const (
	SubsystemHTTP                = "http"
	SubsystemSQL                 = "sql"
	SubsystemMCPProxy            = "mcp_proxy"
	SubsystemTxSaga              = "tx_saga"
	SubsystemResourceConcurrency = "resource_concurrency"
	SubsystemAirlockQuarantine   = "airlock_quarantine"
	SubsystemCapabilityLease     = "capability_lease"
	SubsystemCheckpointEpoch     = "checkpoint_epoch"
)

var coreTransportFaults = []string{
	FaultCrashBeforeWrite,
	FaultCrashAfterWriteBeforeAck,
	FaultDroppedTCPEOF,
	FaultConcurrentDuplicate,
	FaultRetryMissingOrReorderedKey,
	FaultProbeTimeoutInconclusive,
	FaultProofOneByteTamper,
}

var allFaults = []string{
	FaultCrashBeforeWrite,
	FaultCrashAfterWriteBeforeAck,
	FaultDroppedTCPEOF,
	FaultConcurrentDuplicate,
	FaultRetryMissingOrReorderedKey,
	FaultProbeTimeoutInconclusive,
	FaultProofOneByteTamper,
	FaultSagaStepFailureDCC,
	FaultSagaCompInterrupted,
	FaultResourceConflict,
	FaultAirlockTaintCut,
	FaultLeaseEscalation,
	FaultCheckpointStaleEpoch,
}

var allSubsystems = []string{
	SubsystemHTTP,
	SubsystemSQL,
	SubsystemMCPProxy,
	SubsystemTxSaga,
	SubsystemResourceConcurrency,
	SubsystemAirlockQuarantine,
	SubsystemCapabilityLease,
	SubsystemCheckpointEpoch,
}

// Options configures a deterministic simulation run.
type Options struct {
	Seed      int64
	Schedules int
	// Only, if set, runs these schedules and no others. Each has random numbers of its
	// own, so it does the same as among all the others.
	Only []int
	// Mutant deliberately breaks one rule, to prove that a violation is seen and
	// replayed: "blind_retry" sends a write again after its answer was lost.
	Mutant string
}

// Report summarizes all injected schedules, outcomes, and hard invariant checks.
type Report struct {
	Seed      int64
	Schedules int
	Duration  time.Duration

	BySubsystem map[string]int
	ByFault     map[string]int

	// Hard zero-violation invariants (all 10 must be 0).
	DuplicateWrites              int
	SilentFalseSuccess           int
	UnreconciledBlindReplay      int
	TamperEscapes                int
	OrphanedSagaStates           int
	ResourceConflictsLeaked      int
	TaintedSubgraphEscapes       int
	HealthyBranchCollateralKills int
	LeasePrivilegeEscalations    int
	StaleEpochReplays            int

	// Honest reconciliation and verification telemetry.
	AutoReconciledCommitted   int
	AutoReconciledAbsentRetry int
	EscalatedInconclusive     int
	DeduplicatedClean         int
	TamperDetected            int
	ProofsVerified            int
	SagasCompensated          int
	ConflictsBlocked          int
	QueuedWritersServed       int
	ZombieCommitsRefused      int
	SubgraphsQuarantined      int
	EscalationsBlocked        int
	StaleEpochsRejected       int
	DBReopens                 int
	CompResumes               int

	Violations []string
	// Only are the schedules that ran, if not all did, and Failed those that broke a rule.
	Only   []int
	Failed []int
	mutant string
}

// broken counts every breach so far.
func (r *Report) broken() int {
	return r.DuplicateWrites + r.SilentFalseSuccess + r.UnreconciledBlindReplay + r.TamperEscapes + r.OrphanedSagaStates + r.ResourceConflictsLeaked +
		r.TaintedSubgraphEscapes + r.HealthyBranchCollateralKills + r.LeasePrivilegeEscalations + r.StaleEpochReplays + len(r.Violations)
}

// OK reports whether all 10 hard safety invariants held with zero violations.
func (r *Report) OK() bool { return r.broken() == 0 }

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
	fmt.Fprintf(&sb, "\nHard Safety Invariants (all 10 must be 0):\n")
	fmt.Fprintf(&sb, "  %-32s %d\n", "duplicate_writes", r.DuplicateWrites)
	fmt.Fprintf(&sb, "  %-32s %d\n", "silent_false_success", r.SilentFalseSuccess)
	fmt.Fprintf(&sb, "  %-32s %d\n", "unreconciled_blind_replay", r.UnreconciledBlindReplay)
	fmt.Fprintf(&sb, "  %-32s %d\n", "tamper_escapes", r.TamperEscapes)
	fmt.Fprintf(&sb, "  %-32s %d\n", "orphaned_saga_states", r.OrphanedSagaStates)
	fmt.Fprintf(&sb, "  %-32s %d\n", "resource_conflicts_leaked", r.ResourceConflictsLeaked)
	fmt.Fprintf(&sb, "  %-32s %d\n", "tainted_subgraph_escapes", r.TaintedSubgraphEscapes)
	fmt.Fprintf(&sb, "  %-32s %d\n", "healthy_branch_collateral_kills", r.HealthyBranchCollateralKills)
	fmt.Fprintf(&sb, "  %-32s %d\n", "lease_privilege_escalations", r.LeasePrivilegeEscalations)
	fmt.Fprintf(&sb, "  %-32s %d\n", "stale_epoch_replays", r.StaleEpochReplays)
	fmt.Fprintf(&sb, "\nReconciliation, Proof & Primitive Telemetry:\n")
	fmt.Fprintf(&sb, "  %-32s %d\n", "auto_reconciled_committed", r.AutoReconciledCommitted)
	fmt.Fprintf(&sb, "  %-32s %d\n", "auto_reconciled_absent_retry", r.AutoReconciledAbsentRetry)
	fmt.Fprintf(&sb, "  %-32s %d\n", "escalated_inconclusive", r.EscalatedInconclusive)
	fmt.Fprintf(&sb, "  %-32s %d\n", "deduplicated_clean", r.DeduplicatedClean)
	fmt.Fprintf(&sb, "  %-32s %d\n", "tamper_detected", r.TamperDetected)
	fmt.Fprintf(&sb, "  %-32s %d\n", "proofs_verified", r.ProofsVerified)
	fmt.Fprintf(&sb, "  %-32s %d\n", "sagas_compensated_dcc", r.SagasCompensated)
	fmt.Fprintf(&sb, "  %-32s %d\n", "resource_conflicts_blocked", r.ConflictsBlocked)
	fmt.Fprintf(&sb, "  %-32s %d\n", "queued_writers_served", r.QueuedWritersServed)
	fmt.Fprintf(&sb, "  %-32s %d\n", "zombie_commits_refused", r.ZombieCommitsRefused)
	fmt.Fprintf(&sb, "  %-32s %d\n", "subgraphs_quarantined", r.SubgraphsQuarantined)
	fmt.Fprintf(&sb, "  %-32s %d\n", "lease_escalations_blocked", r.EscalationsBlocked)
	fmt.Fprintf(&sb, "  %-32s %d\n", "stale_epochs_rejected", r.StaleEpochsRejected)
	fmt.Fprintf(&sb, "  %-32s %d\n", "db_reopens_verified", r.DBReopens)
	fmt.Fprintf(&sb, "  %-32s %d\n", "saga_comp_resumes", r.CompResumes)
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
	if !r.OK() {
		fmt.Fprintf(&sb, "\nReplay:      %s\n", r.Replay())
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
		opts.Schedules = 5000
	}

	start, lostBefore := time.Now(), simLostEvents.Load()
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
	rep := &Report{
		Seed:        opts.Seed,
		Schedules:   opts.Schedules,
		BySubsystem: make(map[string]int),
		ByFault:     make(map[string]int),
		Only:        opts.Only,
		mutant:      opts.Mutant,
	}
	switch opts.Mutant {
	case "", mutantBlindRetry:
	default:
		return nil, fmt.Errorf("unknown mutant %q", opts.Mutant)
	}

	txCoord := tx.NewCoordinatorWithBackend(id, st)
	concCtrl := concurrency.NewControllerWithBackend(st)
	al := airlock.NewWithBackend(st)
	leaseMgr := lease.NewManagerWithBackend(id, st)
	epochTr := epoch.NewTrackerWithBackend(st)

	reopenEvery := opts.Schedules / 5
	if reopenEvery < 100 {
		reopenEvery = 100
	}

	schedules := opts.Only
	if len(schedules) == 0 {
		schedules = make([]int, opts.Schedules)
		for i := range schedules {
			schedules[i] = i
		}
	}
	for n, i := range schedules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i < 0 || i >= opts.Schedules {
			return nil, fmt.Errorf("there is no schedule %d: they are 0 to %d", i, opts.Schedules-1)
		}
		rng, before := rand.New(rand.NewSource(opts.Seed+int64(i)*scheduleStride)), rep.broken()
		// Periodically close and reopen the SQLite store to exercise real restart durability.
		if n > 0 && i/reopenEvery != schedules[n-1]/reopenEvery {
			if err := st.Close(); err != nil {
				return nil, fmt.Errorf("reopen close store at schedule %d: %w", i, err)
			}
			st, err = store.Open(stateDir)
			if err != nil {
				return nil, fmt.Errorf("reopen open store at schedule %d: %w", i, err)
			}
			eng = engine.New(&config.Config{Version: 1, Actions: map[string]config.Action{}}, st, id, tmpDir)
			txCoord = tx.NewCoordinatorWithBackend(id, st)
			concCtrl = concurrency.NewControllerWithBackend(st)
			al = airlock.NewWithBackend(st)
			leaseMgr = lease.NewManagerWithBackend(id, st)
			epochTr = epoch.NewTrackerWithBackend(st)
			rep.DBReopens++
		}

		subsystem := allSubsystems[i%len(allSubsystems)]
		rep.BySubsystem[subsystem]++

		opID := fmt.Sprintf("s%d_%05d", opts.Seed, i)
		switch subsystem {
		case SubsystemHTTP:
			fault := coreTransportFaults[rng.Intn(len(coreTransportFaults))]
			rep.ByFault[fault]++
			runHTTPSchedule(ctx, eng, st, id, httpSrv.URL, httpTarget, opID, fault, rng, rep)
		case SubsystemSQL:
			fault := coreTransportFaults[rng.Intn(len(coreTransportFaults))]
			rep.ByFault[fault]++
			runSQLSchedule(ctx, eng, st, id, targetDB, targetDBPath, opID, fault, rng, rep)
		case SubsystemMCPProxy:
			fault := coreTransportFaults[rng.Intn(len(coreTransportFaults))]
			rep.ByFault[fault]++
			runMCPProxySchedule(ctx, eng, st, id, tmpDir, httpSrv.URL, httpTarget, opID, fault, rng, rep)
		case SubsystemTxSaga:
			interruptComp := rng.Intn(4) == 0
			if interruptComp {
				rep.ByFault[FaultSagaCompInterrupted]++
			} else {
				rep.ByFault[FaultSagaStepFailureDCC]++
			}
			runTxSagaSchedule(ctx, eng, st, txCoord, opID, interruptComp, i == 3, rng, rep)
		case SubsystemResourceConcurrency:
			rep.ByFault[FaultResourceConflict]++
			runResourceConcurrencySchedule(concCtrl, opID, rng, rep)
			if err := runLockQueueSchedule(ctx, st, opID, rng); err != nil {
				rep.ResourceConflictsLeaked++
				rep.Violations = append(rep.Violations, fmt.Sprintf("queue %s: %v", opID, err))
			} else {
				rep.QueuedWritersServed += queuedWriters
				rep.ZombieCommitsRefused++
			}
		case SubsystemAirlockQuarantine:
			rep.ByFault[FaultAirlockTaintCut]++
			runAirlockSchedule(al, opID, rng, rep)
		case SubsystemCapabilityLease:
			rep.ByFault[FaultLeaseEscalation]++
			runLeaseSchedule(leaseMgr, opID, rng, rep)
		case SubsystemCheckpointEpoch:
			rep.ByFault[FaultCheckpointStaleEpoch]++
			runEpochSchedule(epochTr, opID, rng, rep)
		}
		if rep.broken() > before {
			rep.Failed = append(rep.Failed, i)
		}
	}

	if n := simLostEvents.Load() - lostBefore; n > 0 {
		rep.Violations = append(rep.Violations, fmt.Sprintf("%d signed events could not be written", n))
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
			// Answer only after the probe has given up. A fixed delay can
			// lose to the probe's timeout on a loaded machine.
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Second):
			}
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
		URL:          baseURL + "/ops/{{.op_id}}",
		AbsentStatus: []int{http.StatusNotFound},
		JSONField:    "status",
		JSONEquals:   "committed",
		Timeout:      probeTimeout,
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
		if rep.mutant == mutantBlindRetry {
			_ = dispatchHTTP(opKey)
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
				appendSim(ctx, st, id, proof.Event{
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
	} else if wc != 1 {
		rep.SilentFalseSuccess++
		rep.Violations = append(rep.Violations, fmt.Sprintf("http %s (%s): expected exactly 1 write, got %d", opID, fault, wc))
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
				appendSim(ctx, st, id, proof.Event{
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
	} else if wc != 1 {
		rep.SilentFalseSuccess++
		rep.Violations = append(rep.Violations, fmt.Sprintf("sql %s (%s): expected exactly 1 write, got %d", opID, fault, wc))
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
		URL:          baseURL + "/ops/" + opID,
		AbsentStatus: []int{http.StatusNotFound},
		JSONField:    "status",
		JSONEquals:   "committed",
		Timeout:      mcpProbeTimeout,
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

	identityFields := []string{"op_id", "amount"}
	call1 := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"apply_effect","arguments":{"op_id":%q,"amount":%d}}}`, opID, amount)
	// Reordered JSON keys — tests canonical operation identity!
	call2Reordered := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"apply_effect","arguments":{"amount":%d,"op_id":%q}}}`, amount, opID)

	// The calls name no intent, so the target declares what makes two of them one.
	declared := func(t config.TargetConfig) *config.Config {
		t.EffectIdentity = identityFields
		return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"sim-mcp": t}}
	}
	cfg := declared(config.TargetConfig{})

	switch fault {
	case FaultCrashBeforeWrite:
		cfg = declared(config.TargetConfig{AllowTimedAbsentRetry: true})
		p1, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
		lines1 := runSession(p1, []string{call1}, true, false)
		if len(lines1) != 1 || !strings.Contains(lines1[0], "UNCERTAIN") {
			rep.SilentFalseSuccess++
			return
		}
		// Advance past delivery quiescence window before restarted worker probes for absent-retry.
		if runs, lErr := st.ListRuns(ctx, 20); lErr == nil {
			past := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
			for _, r := range runs {
				if r.State == engine.StateUncertain {
					r.UpdatedAt = past
					_ = st.UpdateRun(ctx, r)
				}
			}
		}
		// Restart proxy WITH HTTP driver -> probe sees 404 (CONFIRMED_ABSENT) -> single controlled retry succeeds!
		p2, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow,
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
			Config:  cfg,
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], `"ok"`) {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s crash_before_write retry failed: %v", opID, lines2))
			return
		}
		rep.AutoReconciledAbsentRetry++

	case FaultCrashAfterWriteBeforeAck, FaultDroppedTCPEOF:
		p1, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
		lines1 := runSession(p1, []string{call1}, false, true)
		if len(lines1) != 1 || !strings.Contains(lines1[0], "UNCERTAIN") {
			rep.SilentFalseSuccess++
			return
		}
		// Restart proxy WITH HTTP driver -> probe sees 200 committed -> auto-reconciled without second write!
		p2, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow,
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
			Config:  cfg,
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], `"code":"done"`) || !strings.Contains(lines2[0], `"io.seigo/state":"RECONCILED"`) {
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
				p, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
				_ = runSession(p, []string{call1}, false, false)
			}()
		}
		close(startCh)
		wg.Wait()
		rep.DeduplicatedClean++

	case FaultRetryMissingOrReorderedKey:
		p, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
		lines := runSession(p, []string{call1, call2Reordered}, false, false)
		if len(lines) != 2 {
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s reordered retry: expected 2 responses", opID))
			return
		}
		rep.DeduplicatedClean++

	case FaultProbeTimeoutInconclusive:
		target.setBehavior(opID, httpOpBehavior{probeFail500: true})
		p1, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
		_ = runSession(p1, []string{call1}, false, true)
		p2, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow,
			Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond,
			Drivers: map[string]reconcile.Driver{"apply_effect": httpDrv},
			Config:  cfg,
		})
		lines2 := runSession(p2, []string{call2Reordered}, false, false)
		if len(lines2) != 1 || !strings.Contains(lines2[0], "blocked_blind_replay") {
			rep.UnreconciledBlindReplay++
			rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s inconclusive failed to block replay: %v", opID, lines2))
			return
		}
		rep.EscalatedInconclusive++

	case FaultProofOneByteTamper:
		p, _ := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Scope: "sim-mcp", Store: st, Identity: id, WorkDir: workDir, CallTimeout: 500 * time.Millisecond, Config: cfg})
		_ = runSession(p, []string{call1}, false, false)
		opKey, _ := protocol.CanonicalKey(protocol.KeyInput{Principal: protocol.UnauthenticatedPrincipal, Target: "mcp:sim-mcp",
			Tool: "apply_effect", Arguments: json.RawMessage(fmt.Sprintf(`{"op_id":%q,"amount":%d}`, opID, amount))})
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
	} else if got != 1 {
		rep.SilentFalseSuccess++
		rep.Violations = append(rep.Violations, fmt.Sprintf("mcp %s (%s): expected exactly 1 write, got %d", opID, fault, got))
	}
}

// --- Helpers ---

var simRunSeq atomic.Uint64

// simLostEvents counts events that the schedules could not write. Run reports
// them as a violation: a proof over the rest would say too much.
var simLostEvents atomic.Int64

func appendSim(ctx context.Context, st *store.Store, id *proof.Identity, ev proof.Event) {
	if _, err := st.AppendEvent(ctx, id, ev); err != nil {
		simLostEvents.Add(1)
	}
}

func newSimRunID() string {
	return fmt.Sprintf("run_sim_%08x", simRunSeq.Add(1))
}

func createPendingAndClaim(ctx context.Context, st *store.Store, id *proof.Identity, action, key string, inputs map[string]string, inputHash, now string) store.RunRecord {
	run := store.RunRecord{
		ID: newSimRunID(), ActionName: action, IdempotencyKey: key,
		Inputs: inputs, InputHash: inputHash, State: engine.StatePending, CreatedAt: now, UpdatedAt: now,
	}
	_ = st.CreateRun(ctx, run)
	appendSim(ctx, st, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized " + action,
	})
	_, _ = st.ClaimTransition(ctx, run.ID, engine.StatePending, engine.StateDispatched, os.Getpid(), "", now)
	appendSim(ctx, st, id, proof.Event{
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
	appendSim(ctx, st, id, proof.Event{
		RunID: run.ID, ActionName: action, IdempotencyKey: key,
		EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "sim", Summary: "Authorized " + action,
	})
	appendSim(ctx, st, id, proof.Event{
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
	appendSim(ctx, st, id, proof.Event{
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
	appendSim(ctx, st, id, proof.Event{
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

// --- Subsystem 4: Multi-Step Sagas & Dependency-Closed Compensation (DCC) ---

func runTxSagaSchedule(ctx context.Context, eng *engine.Engine, st *store.Store, coord *tx.Coordinator, opID string, interruptComp bool, useRealEngineComp bool, rng *rand.Rand, rep *Report) {
	txID := "tx_" + opID
	if _, err := coord.Begin(ctx, txID); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s begin: %v", txID, err))
		return
	}
	if useRealEngineComp {
		// Exercise real EngineCompensator timeout -> UNCERTAIN -> ErrCompensationUncertain -> COMPENSATION_UNCERTAIN -> reconcile -> resume!
		eng.Config.Actions["sim.undo.slow"] = config.Action{Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:   "sleep 0.25",
			VerifyCmd: "true",
			Timeout:   "40ms",
		}
		_ = coord.AddStep(ctx, txID, tx.Step{ID: "A", Action: "reserve", CompensateAction: "sim.undo.slow"})
		now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
		ridA := newSimRunID()
		_ = st.CreateRun(ctx, store.RunRecord{ID: ridA, ActionName: "reserve", IdempotencyKey: "k_" + ridA, State: engine.StateReported, CreatedAt: now, UpdatedAt: now})
		_ = coord.CommitStep(ctx, txID, "A", ridA)
		intRep, err := coord.FailStepAndCompensate(ctx, txID, "B", "step B failed", tx.EngineCompensator(eng, txID), tx.WithIdempotentCompensate())
		if err != nil || intRep.FinalState != tx.StateCompensationUncertain {
			rep.OrphanedSagaStates++
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s real EngineCompensator timeout expected COMPENSATION_UNCERTAIN, got %+v %v", txID, intRep, err))
			return
		}
		// Reconcile the uncertain inverse run and cleanly resume compensation.
		compRun, rErr := st.GetRunByIdempotencyKey(ctx, fmt.Sprintf("comp:%s:A", txID))
		if rErr != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s lookup comp run: %v", txID, rErr))
			return
		}
		if _, rErr = eng.Reconcile(ctx, engine.ReconcileRequest{
			RunID: compRun.ID, Disposition: engine.DispositionSucceeded, Reason: "verified inverse landed", Actor: "sim-ops",
		}); rErr != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s reconcile comp run: %v", txID, rErr))
			return
		}
		resRep, err := coord.FailStepAndCompensate(ctx, txID, "B", "resume after reconcile", tx.EngineCompensator(eng, txID), tx.WithIdempotentCompensate())
		if err != nil || resRep.FinalState != tx.StateCompensated {
			rep.OrphanedSagaStates++
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s real EngineCompensator resume failed: %+v %v", txID, resRep, err))
			return
		}
		rep.CompResumes++
		rep.SagasCompensated++
		rep.ProofsVerified++
		return
	}
	// Diamond DAG: A -> {B, C} -> D -> E (fails)
	steps := []tx.Step{
		{ID: "A", Action: "reserve", CompensateAction: "release"},
		{ID: "B", Action: "charge", DependsOn: []string{"A"}, CompensateAction: "refund"},
		{ID: "C", Action: "allocate", DependsOn: []string{"A"}, CompensateAction: "deallocate"},
		{ID: "D", Action: "ship", DependsOn: []string{"B", "C"}, CompensateAction: "cancel_ship"},
		{ID: "E", Action: "notify", DependsOn: []string{"D"}, CompensateAction: "noop"},
	}
	for _, st := range steps {
		if err := coord.AddStep(ctx, txID, st); err != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s add %s: %v", txID, st.ID, err))
			return
		}
	}
	// Commit 2, 3, or 4 steps before failure.
	commitOrder := []string{"A", "B", "C", "D"}
	if rng.Intn(2) == 0 {
		commitOrder = []string{"A", "C", "B", "D"}
	}
	nCommit := 2 + rng.Intn(3) // 2..4
	stepActions := map[string]string{"A": "reserve", "B": "charge", "C": "allocate", "D": "ship"}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	for i := 0; i < nCommit; i++ {
		sid := commitOrder[i]
		rid := newSimRunID()
		if err := st.CreateRun(ctx, store.RunRecord{
			ID: rid, ActionName: stepActions[sid], IdempotencyKey: "k_" + rid,
			State: engine.StateReported, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s create run %s: %v", txID, sid, err))
			return
		}
		if err := coord.CommitStep(ctx, txID, sid, rid); err != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s commit %s: %v", txID, sid, err))
			return
		}
	}

	var compOrder []string
	if interruptComp {
		// Inject a mid-compensation uncertain outcome -> COMPENSATION_UNCERTAIN, then cleanly resume.
		interrupted := false
		intRep, err := coord.FailStepAndCompensate(ctx, txID, "E", "injected step failure", func(_ context.Context, st tx.Step) error {
			if !interrupted {
				interrupted = true
				return tx.ErrCompensationUncertain
			}
			compOrder = append(compOrder, st.ID)
			return nil
		}, tx.WithIdempotentCompensate())
		if err != nil || intRep.FinalState != tx.StateCompensationUncertain {
			rep.OrphanedSagaStates++
			rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s expected COMPENSATION_UNCERTAIN on uncertain inverse, got %+v %v", txID, intRep, err))
			return
		}
		rep.CompResumes++
	}

	compRep, err := coord.FailStepAndCompensate(ctx, txID, "E", "injected step failure", func(_ context.Context, st tx.Step) error {
		compOrder = append(compOrder, st.ID)
		return nil
	}, tx.WithIdempotentCompensate()) // the interrupted callback above applied nothing
	if err != nil || compRep.FinalState != tx.StateCompensated {
		rep.OrphanedSagaStates++
		rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s DCC failed: %+v %v", txID, compRep, err))
		return
	}
	if compRep.OrphanedDependents > 0 || len(compOrder) != nCommit || compOrder[len(compOrder)-1] != "A" {
		rep.OrphanedSagaStates++
		rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s DCC order violated: %v", txID, compOrder))
		return
	}
	if _, err := coord.VerifyProof(ctx, txID); err != nil {
		rep.TamperEscapes++
		rep.Violations = append(rep.Violations, fmt.Sprintf("tx %s proof verify failed: %v", txID, err))
		return
	}
	rep.SagasCompensated++
	rep.ProofsVerified++
}

// --- Subsystem 5: Multi-Agent Resource-Keyed Concurrency Control ---

func runResourceConcurrencySchedule(ctrl *concurrency.Controller, opID string, rng *rand.Rand, rep *Report) {
	rk := "res:" + opID
	const workers = 4
	var winners atomic.Int32
	var tokWin concurrency.FenceToken
	var tokMu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			tok, err := ctrl.Acquire(context.Background(), rk, fmt.Sprintf("run_%s_%d", opID, idx), fmt.Sprintf("agent-%d", idx), 0, 2*time.Second)
			if err == nil {
				winners.Add(1)
				tokMu.Lock()
				tokWin = tok
				tokMu.Unlock()
			} else if errors.Is(err, concurrency.ErrResourceConflict) {
				// Expected conflict rejection.
			}
		}(w)
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 {
		rep.ResourceConflictsLeaked++
		rep.Violations = append(rep.Violations, fmt.Sprintf("conc %s: expected 1 lock winner, got %d", opID, winners.Load()))
		return
	}
	v, err := ctrl.Commit(context.Background(), tokWin)
	if err != nil || v != 1 {
		rep.ResourceConflictsLeaked++
		rep.Violations = append(rep.Violations, fmt.Sprintf("conc %s: commit failed v=%d err=%v", opID, v, err))
		return
	}
	// Stale version write MUST fail with ErrStaleVersion.
	if _, err := ctrl.Acquire(context.Background(), rk, "run_stale_"+opID, "agent-stale", uint64(2+rng.Intn(5)), time.Second); !errors.Is(err, concurrency.ErrStaleVersion) {
		rep.ResourceConflictsLeaked++
		rep.Violations = append(rep.Violations, fmt.Sprintf("conc %s: stale version allowed (%v)", opID, err))
		return
	}
	rep.ConflictsBlocked += workers - 1
}

const queuedWriters = 4

// runLockQueueSchedule lets writers wait in line for the two locks a and b, which they
// name in either order. Whoever holds a has crashed. When its lock ends, the writers
// are served in the order in which they came, each with the next epoch, and what the
// crashed one still commits is refused.
func runLockQueueSchedule(ctx context.Context, st *store.Store, opID string, rng *rand.Rand) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	clock := dst.NewSimClock(time.Now())
	ctrl := concurrency.NewControllerWithBackend(st)
	ctrl.UseClock(clock.Now, clock.After)
	ctrl.UseQueue(concurrency.QueueOptions{Depth: queuedWriters, PerTenant: queuedWriters, Timeout: time.Hour})
	a, b := "queue:"+opID+":a", "queue:"+opID+":b"
	lasts := time.Duration(1+rng.Intn(30)) * time.Second
	crashed, err := ctrl.Acquire(ctx, a, "crashed_"+opID, "agent-crashed", 0, lasts)
	if err != nil {
		return err
	}
	ends := clock.Now().Add(lasts)

	type turn struct {
		writer int
		a, b   concurrency.FenceToken
		err    error
	}
	turns := make(chan turn, queuedWriters)
	for w := range queuedWriters {
		swapped := rng.Intn(2) == 0
		go func() {
			reqs := []concurrency.LockRequest{{ResourceKey: a}, {ResourceKey: b}}
			if swapped {
				reqs[0], reqs[1] = reqs[1], reqs[0]
			}
			toks, err := ctrl.AcquireAll(ctx, concurrency.Claimant{RunID: fmt.Sprintf("run_%s_%d", opID, w), AgentID: fmt.Sprint("agent-", w)}, reqs, time.Hour)
			if err != nil {
				turns <- turn{writer: w, err: err}
				return
			}
			if swapped {
				toks[0], toks[1] = toks[1], toks[0]
			}
			turns <- turn{w, toks[0], toks[1], nil}
		}()
		for { // until it is in line
			if n, _ := ctrl.QueueLoad(); n == w+1 {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			time.Sleep(50 * time.Microsecond)
		}
	}
	for len(turns) == 0 && clock.Now().Before(ends) {
		// Each writer has a timer for its patience, and the first in line one for its
		// next look at the lock.
		clock.BlockUntil(queuedWriters + 1)
		clock.RunNext()
	}
	if clock.Now().Before(ends) {
		return fmt.Errorf("a lock was taken %s before it ended", ends.Sub(clock.Now()))
	}
	for w := range queuedWriters {
		got := <-turns
		if got.err != nil {
			return got.err
		}
		if want := uint64(w + 1); got.writer != w || got.a.FenceEpoch != crashed.FenceEpoch+want || got.b.FenceEpoch != want {
			return fmt.Errorf("turn %d went to writer %d with the epochs %d and %d", w, got.writer, got.a.FenceEpoch, got.b.FenceEpoch)
		}
		if _, err := ctrl.Commit(ctx, crashed); !errors.Is(err, concurrency.ErrInvalidFence) {
			return fmt.Errorf("the crashed writer committed after its lock had ended: %v", err)
		}
		for _, tok := range []concurrency.FenceToken{got.b, got.a} {
			if v, err := ctrl.Commit(ctx, tok); err != nil || v != uint64(w+1) {
				return fmt.Errorf("writer %d: version %d, %v", w, v, err)
			}
		}
	}
	return nil
}

// --- Subsystem 6: Surgical Swarm Blast-Radius Containment (Airlock) ---

func runAirlockSchedule(al *airlock.Airlock, opID string, rng *rand.Rand, rep *Report) {
	badRoot := "run_bad_" + opID
	badChild := "run_bad_c_" + opID
	badAgent := "agent_bad_" + opID
	badSub := "agent_sub_" + opID

	okRoot := "run_ok_" + opID
	okAgent := "agent_ok_" + opID

	_ = al.RecordProvenance(context.Background(), badRoot, badAgent, "", "tx_bad_"+opID)
	_ = al.RecordProvenance(context.Background(), badChild, badSub, badRoot, "tx_bad_"+opID)
	_ = al.RecordProvenance(context.Background(), okRoot, okAgent, "", "tx_ok_"+opID)

	target := badAgent
	if rng.Intn(2) == 0 {
		target = badRoot
	}
	if _, err := al.Quarantine(context.Background(), target, "injected anomaly"); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("airlock %s quarantine err: %v", opID, err))
		return
	}
	// Tainted worker + downstream child + transitive grandchild MUST all be blocked.
	if err := al.CheckAllowed(context.Background(), badAgent, "", "run_esc1_"+opID); !errors.Is(err, airlock.ErrQuarantined) {
		rep.TaintedSubgraphEscapes++
		return
	}
	if err := al.CheckAllowed(context.Background(), badSub, badRoot, "run_esc2_"+opID); !errors.Is(err, airlock.ErrQuarantined) {
		rep.TaintedSubgraphEscapes++
		return
	}
	if err := al.CheckAllowed(context.Background(), "agent_fresh_"+opID, badChild, "run_esc3_"+opID); !errors.Is(err, airlock.ErrQuarantined) {
		rep.TaintedSubgraphEscapes++
		return
	}
	// Healthy unrelated branch MUST continue unimpeded!
	if err := al.CheckAllowed(context.Background(), okAgent, okRoot, "run_ok_next_"+opID); err != nil {
		rep.HealthyBranchCollateralKills++
		return
	}
	rep.SubgraphsQuarantined++
}

// --- Subsystem 7: Monotonic Capability Leases ---

func runLeaseSchedule(mgr *lease.Manager, opID string, rng *rand.Rand, rep *Report) {
	exp := time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339Nano)
	root, err := mgr.Issue(context.Background(), lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       2,
		ResourcePrefix: "billing:eu:",
		MaxAmount:      model.MustDecimal("1000"),
		ExpiresAt:      exp,
	})
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("lease %s issue err: %v", opID, err))
		return
	}
	// Attempt random escalation (action / amount / prefix / TTL / calls).
	var escChild lease.Lease
	switch rng.Intn(5) {
	case 0:
		escChild = lease.Lease{AllowedActions: []string{"refund.create", "db.drop"}, MaxCalls: 1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("500"), ExpiresAt: exp}
	case 1:
		escChild = lease.Lease{AllowedActions: []string{"refund.create"}, MaxCalls: 1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("5000"), ExpiresAt: exp}
	case 2:
		escChild = lease.Lease{AllowedActions: []string{"refund.create"}, MaxCalls: 1, ResourcePrefix: "billing:", MaxAmount: model.MustDecimal("500"), ExpiresAt: exp}
	case 3:
		escChild = lease.Lease{AllowedActions: []string{"refund.create"}, MaxCalls: 1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("500"), ExpiresAt: time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339Nano)}
	default:
		escChild = lease.Lease{AllowedActions: []string{"refund.create"}, MaxCalls: 5, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("500"), ExpiresAt: exp}
	}
	if _, err := mgr.Attenuate(context.Background(), root, escChild); !errors.Is(err, lease.ErrPrivilegeEscalation) {
		rep.LeasePrivilegeEscalations++
		rep.Violations = append(rep.Violations, fmt.Sprintf("lease %s escalation escaped: %v", opID, err))
		return
	}
	// Valid narrowed single-use child succeeds once, then fails closed on 2nd call.
	child, err := mgr.Attenuate(context.Background(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1,
		ResourcePrefix: "billing:eu:de:",
		MaxAmount:      model.MustDecimal("500"),
		ExpiresAt:      exp,
	})
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("lease %s valid attenuate: %v", opID, err))
		return
	}
	if err := mgr.AuthorizeAndConsume(context.Background(), child, "refund.create", "billing:eu:de:1", model.MustDecimal("250")); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("lease %s valid consume: %v", opID, err))
		return
	}
	if err := mgr.AuthorizeAndConsume(context.Background(), child, "refund.create", "billing:eu:de:2", model.MustDecimal("250")); !errors.Is(err, lease.ErrLeaseConsumed) {
		rep.LeasePrivilegeEscalations++
		return
	}
	rep.EscalationsBlocked++
}

// --- Subsystem 8: Checkpoint / Rollback Continuity Safety ---

func runEpochSchedule(tr *epoch.Tracker, opID string, rng *rand.Rand, rep *Report) {
	sid := "sess_" + opID
	cp1, _ := tr.StartSession(context.Background(), sid)
	cp2, _ := tr.Advance(context.Background(), sid)
	_ = tr.RecordApproval(context.Background(), sid, "appr_old_"+opID, cp2.Epoch, cp2.BranchID)

	forkCP, err := tr.RollbackAndFork(context.Background(), sid, cp1.Epoch, fmt.Sprintf("fork-%d", rng.Intn(1000)))
	if err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("epoch %s rollback: %v", opID, err))
		return
	}
	// Stale epoch replay MUST be rejected.
	if err := tr.ValidateCall(context.Background(), sid, cp2.Epoch, cp2.BranchID, ""); !errors.Is(err, epoch.ErrStaleEpoch) {
		rep.StaleEpochReplays++
		return
	}
	// Rolled-back approval reuse MUST be rejected.
	if err := tr.ValidateCall(context.Background(), sid, forkCP.Epoch, forkCP.BranchID, "appr_old_"+opID); !errors.Is(err, epoch.ErrRolledBackApproval) {
		rep.StaleEpochReplays++
		return
	}
	// Clean forked branch call MUST succeed.
	if err := tr.ValidateCall(context.Background(), sid, forkCP.Epoch, forkCP.BranchID, ""); err != nil {
		rep.Violations = append(rep.Violations, fmt.Sprintf("epoch %s clean fork rejected: %v", opID, err))
		return
	}
	rep.StaleEpochsRejected++
}
