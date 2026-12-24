package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	_ "modernc.org/sqlite"
)

const DBFilename = "seigo.db"

var (
	ErrNotFound  = errors.New("run not found")
	ErrLeaseLost = errors.New("dispatch lease lost or run already transitioned")
)

// RunRecord represents a persisted durable Run in SQLite.
type RunRecord struct {
	ID                        string
	TenantID                  string
	PrincipalID               string
	ActionName                string
	IdempotencyKey            string
	Inputs                    map[string]string
	InputHash                 string
	State                     string
	DispatchPID               int
	DispatchOwner             string
	DispatchGeneration        int64
	LeaseExpiresAt            string
	CommandRendered           string
	ExitCode                  *int
	TargetOutput              string
	VerifyOutput              string
	ErrorSummary              string
	ReconciliationDisposition string
	ReconciliationReason      string
	ReconciliationActor       string
	ReconciledAt              string
	RetryCount                int
	CreatedAt                 string
	UpdatedAt                 string
	// SemanticSnapshot is the JSON semantic snapshot pinned at admission
	// (policy revision, tool schema hash, memory epoch watermark; migration
	// v8). Immutable after insert; empty on rows written before v8.
	SemanticSnapshot string
}

// Store manages durable Runs and signed Events in embedded SQLite (WAL mode).
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// Open opens (or creates) `.seigo/seigo.db` in WAL mode and ensures schema exists.
func Open(stateDir string) (*Store, error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	dbPath := filepath.Join(stateDir, DBFilename)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	pragmas := []string{
		// WAL initialization and multi-process swarm writers can contend heavily.
		"PRAGMA busy_timeout=15000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if err := retryBusy(context.Background(), func() error {
			_, err := db.Exec(p)
			return err
		}); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	if err := retryBusy(context.Background(), func() error {
		return migrate(db)
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func migrate(db *sql.DB) error {
	schema := `
CREATE TABLE IF NOT EXISTS runs (
	id TEXT PRIMARY KEY,
	action_name TEXT NOT NULL,
	idempotency_key TEXT NOT NULL UNIQUE,
	input_json TEXT NOT NULL,
	input_hash TEXT NOT NULL,
	state TEXT NOT NULL,
	dispatch_pid INTEGER NOT NULL DEFAULT 0,
	command_rendered TEXT NOT NULL DEFAULT '',
	exit_code INTEGER,
	target_output TEXT NOT NULL DEFAULT '',
	verify_output TEXT NOT NULL DEFAULT '',
	error_summary TEXT NOT NULL DEFAULT '',
	reconciliation_disposition TEXT NOT NULL DEFAULT '',
	reconciliation_reason TEXT NOT NULL DEFAULT '',
	reconciliation_actor TEXT NOT NULL DEFAULT '',
	reconciled_at TEXT NOT NULL DEFAULT '',
	retry_count INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at DESC);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE RESTRICT,
	seq INTEGER NOT NULL,
	schema_version TEXT NOT NULL,
	action_name TEXT NOT NULL,
	idempotency_key TEXT NOT NULL,
	event_type TEXT NOT NULL,
	timestamp_utc TEXT NOT NULL,
	actor TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL,
	details_json TEXT NOT NULL DEFAULT '{}',
	key_id TEXT NOT NULL,
	previous_event_hash TEXT NOT NULL,
	event_hash TEXT NOT NULL,
	signature TEXT NOT NULL,
	UNIQUE(run_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_events_run_seq ON events(run_id, seq ASC);
`
	if _, err := db.Exec(schema); err != nil {
		return err
	}
	// Versioned idempotent migrations for upgrading legacy SQLite databases.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`); err != nil {
		return err
	}
	migrations := []struct {
		version int
		stmts   []string
	}{
		{
			version: 2,
			stmts:   []string{`ALTER TABLE runs ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`},
		},
		{
			version: 3,
			stmts: []string{
				`ALTER TABLE runs ADD COLUMN dispatch_owner TEXT NOT NULL DEFAULT ''`,
				`ALTER TABLE runs ADD COLUMN dispatch_generation INTEGER NOT NULL DEFAULT 0`,
				`ALTER TABLE runs ADD COLUMN lease_expires_at TEXT NOT NULL DEFAULT ''`,
			},
		},
		{
			version: 4,
			stmts: []string{
				`CREATE TABLE IF NOT EXISTS kv_state (
					namespace TEXT NOT NULL,
					key TEXT NOT NULL,
					value_json TEXT NOT NULL,
					updated_at TEXT NOT NULL,
					PRIMARY KEY (namespace, key)
				);`,
			},
		},
		{
			version: 5,
			stmts:   RelationalMigrationsSQL(),
		},
		{
			version: 6,
			stmts:   Stage2SQLiteMigrationsSQL(),
		},
		{
			version: 7,
			stmts:   []string{`ALTER TABLE memory_entries ADD COLUMN meta_json TEXT NOT NULL DEFAULT ''`},
		},
		{
			version: 8,
			stmts:   V8SQLiteMigrationsSQL(),
		},
		{
			version: 9,
			stmts:   V9SQLiteMigrationsSQL(),
		},
		{
			version: 10,
			stmts:   V10MigrationsSQL(),
		},
	}
	for _, m := range migrations {
		var exists int
		if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists); err != nil {
			return fmt.Errorf("sqlite migration check v%d: %w", m.version, err)
		}
		if exists > 0 {
			continue
		}
		for _, stmt := range m.stmts {
			if _, err := db.Exec(stmt); err != nil {
				// Ignore duplicate column error if already present on fresh CREATE TABLE.
				if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
					return fmt.Errorf("sqlite migration v%d: %w", m.version, err)
				}
			}
		}
		if _, err := db.Exec(`INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)`, m.version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("sqlite record migration v%d: %w", m.version, err)
		}
	}
	return nil
}

// withImmediateTx executes fn inside a SQLite BEGIN IMMEDIATE transaction,
// serializing concurrent writers safely both in-process and across processes,
// with bounded jittered retries on transient SQLITE_BUSY / SQLITE_LOCKED errors.
func (s *Store) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	return retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()

		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		if err := fn(conn); err != nil {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
			return err
		}
		if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
			return err
		}
		return nil
	})
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked")
}

func retryBusy(ctx context.Context, fn func() error) error {
	const maxAttempts = 24
	backoff := 5 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := fn()
		if err == nil || !isSQLiteBusy(err) {
			return err
		}
		lastErr = err
		jitter := time.Duration(rand.IntN(15)) * time.Millisecond
		sleep := backoff + jitter
		if sleep > 250*time.Millisecond {
			sleep = 250 * time.Millisecond
		}
		timer := time.NewTimer(sleep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff < 160*time.Millisecond {
			backoff *= 2
		}
	}
	return lastErr
}

// CreateRun inserts a new Run row.
func (s *Store) CreateRun(ctx context.Context, r RunRecord) error {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return err
	}
	tenantID := r.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
INSERT INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at, semantic_snapshot
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot,
		)
		return err
	})
}

// CreateRunIfNotExists atomically inserts r if idempotency_key is unused,
// returning (r, true, nil). If idempotency_key already exists, it returns
// (existing, false, nil) without error so concurrent callers deduplicate cleanly.
func (s *Store) CreateRunIfNotExists(ctx context.Context, r RunRecord) (RunRecord, bool, error) {
	return s.createRunIfNotExists(ctx, r, nil)
}

// CreateRunWithEventIfNotExists implements Backend: the run row and its first
// signed event commit in the same BEGIN IMMEDIATE transaction.
func (s *Store) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) (RunRecord, bool, error) {
	if id == nil {
		return RunRecord{}, false, errors.New("create run with event: nil identity")
	}
	ev.RunID = r.ID
	return s.createRunIfNotExists(ctx, r, func(conn *sql.Conn) error {
		_, err := appendEvent(ctx, conn, id, ev)
		return err
	})
}

func (s *Store) createRunIfNotExists(ctx context.Context, r RunRecord, onCreated func(conn *sql.Conn) error) (RunRecord, bool, error) {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return RunRecord{}, false, err
	}
	tenantID := r.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	r.TenantID = tenantID
	var result RunRecord
	var created bool
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
INSERT OR IGNORE INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at, semantic_snapshot
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 1 {
			if onCreated != nil {
				if err := onCreated(conn); err != nil {
					return err // rolls back the run insert too
				}
			}
			result = r
			created = true
			return nil
		}
		row := conn.QueryRowContext(ctx, selectRunSQL+` WHERE idempotency_key = ?`, r.IdempotencyKey)
		existing, err := scanRun(row)
		if err != nil {
			return err
		}
		result = *existing
		created = false
		return nil
	})
	return result, created, err
}

// ClaimTransition atomically transitions a Run from fromState to toState inside
// a BEGIN IMMEDIATE transaction. Returns true iff this caller won the transition.
func (s *Store) ClaimTransition(ctx context.Context, runID, fromState, toState string, dispatchPID int, errorSummary, updatedAt string) (bool, error) {
	if err := ValidateRunTransition(fromState, toState); err != nil {
		return false, err
	}
	var claimed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = ?, dispatch_pid = ?, error_summary = CASE WHEN ? != '' THEN ? ELSE error_summary END, updated_at = ?
WHERE id = ? AND state = ?`,
			toState, dispatchPID, errorSummary, errorSummary, updatedAt, runID, fromState,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		claimed = n == 1
		return nil
	})
	return claimed, err
}

// ClaimDispatchLease atomically claims DISPATCHED with a durable owner_id,
// monotonic generation, and lease_expires_at timestamp.
func (s *Store) ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string) (int64, bool, error) {
	if err := ValidateRunTransition(fromState, StateDispatched); err != nil {
		return 0, false, err
	}
	var gen int64
	var claimed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = ?,
    dispatch_owner = ?,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = ?,
    updated_at = ?
WHERE id = ? AND state = ?`,
			os.Getpid(), ownerID, leaseExpiresAt, updatedAt, runID, fromState,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return nil
		}
		claimed = true
		return conn.QueryRowContext(ctx, `SELECT dispatch_generation FROM runs WHERE id = ?`, runID).Scan(&gen)
	})
	return gen, claimed, err
}

// RenewDispatchLease extends lease_expires_at iff owner_id and generation still match.
func (s *Store) RenewDispatchLease(ctx context.Context, runID, ownerID string, generation int64, leaseExpiresAt, updatedAt string) (bool, error) {
	var renewed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET lease_expires_at = ?, updated_at = ?
WHERE id = ? AND state = 'DISPATCHED' AND dispatch_owner = ? AND dispatch_generation = ?`,
			leaseExpiresAt, updatedAt, runID, ownerID, generation,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		renewed = n == 1
		return nil
	})
	return renewed, err
}

// GetKV reads a durable JSON blob from kv_state.
func (s *Store) GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	var val string
	var found bool
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		err := s.db.QueryRowContext(ctx, `SELECT value_json FROM kv_state WHERE namespace = ? AND key = ?`, namespace, key).Scan(&val)
		if errors.Is(err, sql.ErrNoRows) {
			found = false
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil || !found {
		return nil, false, err
	}
	return []byte(val), true, nil
}

// ListKV returns all key->value blobs in a namespace.
func (s *Store) ListKV(ctx context.Context, namespace string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows, err := s.db.QueryContext(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = ?`, namespace)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k, v string
			if err := rows.Scan(&k, &v); err != nil {
				return err
			}
			out[k] = []byte(v)
		}
		return rows.Err()
	})
	return out, err
}

// UpdateKV transactionally reads, transforms, and persists a kv_state entry inside BEGIN IMMEDIATE.
func (s *Store) UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var current string
		exists := true
		err := conn.QueryRowContext(ctx, `SELECT value_json FROM kv_state WHERE namespace = ? AND key = ?`, namespace, key).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
		} else if err != nil {
			return err
		}
		var curBytes []byte
		if exists {
			curBytes = []byte(current)
		}
		nextBytes, err := fn(curBytes, exists)
		if err != nil {
			return err
		}
		if nextBytes == nil {
			_, err = conn.ExecContext(ctx, `DELETE FROM kv_state WHERE namespace = ? AND key = ?`, namespace, key)
			return err
		}
		_, err = conn.ExecContext(ctx, `
INSERT INTO kv_state (namespace, key, value_json, updated_at) VALUES (?, ?, ?, ?)
ON CONFLICT(namespace, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
			namespace, key, string(nextBytes), time.Now().UTC().Format(time.RFC3339Nano),
		)
		return err
	})
}

// TransitionRunState performs a strict compare-and-swap state transition
// (`WHERE id = ? AND state = ?`) so a creator can never overwrite a run
// that has already moved out of fromState (e.g. PENDING).
func (s *Store) TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error) {
	if err := ValidateRunTransition(fromState, toState); err != nil {
		return false, err
	}
	var ok bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = ?, error_summary = ?, updated_at = ?
WHERE id = ? AND state = ?`,
			toState, errorSummary, updatedAt, runID, fromState,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		ok = n == 1
		return nil
	})
	return ok, err
}

// CompleteDispatchedRun conditionally updates a DISPATCHED run ONLY if it is still
// owned by (ownerID, generation) in state DISPATCHED. Returns ErrLeaseLost if the
// lease expired and another worker/recovery already transitioned the run (e.g. to UNCERTAIN).
func (s *Store) CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r RunRecord) error {
	if err := ValidateRunTransition(StateDispatched, r.State); err != nil {
		return err
	}
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs SET
	state = ?,
	dispatch_pid = ?,
	dispatch_owner = '',
	lease_expires_at = '',
	command_rendered = ?,
	exit_code = ?,
	target_output = ?,
	verify_output = ?,
	error_summary = ?,
	reconciliation_disposition = ?,
	reconciliation_reason = ?,
	reconciliation_actor = ?,
	reconciled_at = ?,
	updated_at = ?
WHERE id = ? AND state = 'DISPATCHED' AND dispatch_owner = ? AND dispatch_generation = ?`,
			r.State, r.DispatchPID, r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.UpdatedAt, r.ID, ownerID, generation,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLeaseLost
		}
		return nil
	})
}

// UpdateRun updates mutable fields of an existing Run row. It fails closed with
// ErrIllegalTransition when the row is terminal (TerminalImmutability) or when
// the state change is not in LegalRunTransitions (RFC-001).
func (s *Store) UpdateRun(ctx context.Context, r RunRecord) error {
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	allowed := statesAllowedBefore(r.State)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs SET
	state = ?,
	dispatch_pid = ?,
	command_rendered = ?,
	exit_code = ?,
	target_output = ?,
	verify_output = ?,
	error_summary = ?,
	reconciliation_disposition = ?,
	reconciliation_reason = ?,
	reconciliation_actor = ?,
	reconciled_at = ?,
	updated_at = ?
WHERE id = ? AND state IN (`+sqlPlaceholders(len(allowed))+`)`,
			append([]any{
				r.State, r.DispatchPID, r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
				r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
				r.UpdatedAt, r.ID,
			}, stringsToAny(allowed)...)...,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 1 {
			return nil
		}
		var current string
		if err := conn.QueryRowContext(ctx, `SELECT state FROM runs WHERE id = ?`, r.ID).Scan(&current); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if current == r.State {
			return fmt.Errorf("%w: %s is terminal and immutable", ErrIllegalTransition, current)
		}
		return ValidateRunTransition(current, r.State)
	})
}

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return "NULL"
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func stringsToAny(in []string) []any {
	out := make([]any, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// checkReconciled validates the UNCERTAIN -> RECONCILED transition and the
// RECONCILED structural invariants (disposition required) before persisting.
func checkReconciled(r RunRecord) error {
	if err := ValidateRunTransition(StateUncertain, StateReconciled); err != nil {
		return err
	}
	r.State = StateReconciled
	return CheckRunInvariants(r)
}

// GetRunByID fetches a Run by its ID.
func (s *Store) GetRunByID(ctx context.Context, id string) (*RunRecord, error) {
	var rec *RunRecord
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		row := s.db.QueryRowContext(ctx, selectRunSQL+` WHERE id = ?`, id)
		var err error
		rec, err = scanRun(row)
		return err
	})
	return rec, err
}

// GetRunByIdempotencyKey fetches a Run by its business idempotency key.
func (s *Store) GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error) {
	var rec *RunRecord
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		row := s.db.QueryRowContext(ctx, selectRunSQL+` WHERE idempotency_key = ?`, key)
		var err error
		rec, err = scanRun(row)
		return err
	})
	return rec, err
}

// ListRuns returns recent runs newest-first.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []RunRecord
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows, err := s.db.QueryContext(ctx, selectRunSQL+` ORDER BY created_at DESC LIMIT ?`, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = out[:0]
		for rows.Next() {
			r, err := scanRun(rows)
			if err != nil {
				return err
			}
			out = append(out, *r)
		}
		return rows.Err()
	})
	return out, err
}

// CountRunsSince counts active/completed runs created at or after sinceUTC
// (excluding PENDING, RETRYABLE_CONFLICT, and FAILED/policy-denied runs).
// Supports exact case-sensitive trailing "*" prefix matching (immune to LIKE wildcards).
func (s *Store) CountRunsSince(ctx context.Context, actionName, sinceUTC string) (int, error) {
	var n int
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if actionName == "" {
			return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, sinceUTC).Scan(&n)
		}
		if strings.HasSuffix(actionName, "*") {
			prefix := strings.TrimSuffix(actionName, "*")
			return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE substr(action_name, 1, length(?)) = ? AND created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, prefix, prefix, sinceUTC).Scan(&n)
		}
		return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE action_name = ? AND created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, actionName, sinceUTC).Scan(&n)
	})
	return n, err
}

// CountOpenUncertain counts runs currently in UNCERTAIN state (optionally filtered by actionName or exact trailing "*" prefix).
func (s *Store) CountOpenUncertain(ctx context.Context, actionName string) (int, error) {
	var n int
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if actionName == "" {
			return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN'`).Scan(&n)
		}
		if strings.HasSuffix(actionName, "*") {
			prefix := strings.TrimSuffix(actionName, "*")
			return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND substr(action_name, 1, length(?)) = ?`, prefix, prefix).Scan(&n)
		}
		return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND action_name = ?`, actionName).Scan(&n)
	})
	return n, err
}

// AppendEvent atomically computes the next seq + previous_event_hash, signs the event, and inserts it.
func (s *Store) AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	var signed proof.Event
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var err error
		signed, err = appendEvent(ctx, conn, id, ev)
		return err
	})
	return signed, err
}

// Reconcile commits a single operator decision and its signed event together.
func (s *Store) Reconcile(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) error {
	if err := checkReconciled(r); err != nil {
		return err
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `UPDATE runs SET state = 'RECONCILED',
            reconciliation_disposition = ?, reconciliation_reason = ?, reconciliation_actor = ?,
            reconciled_at = ?, updated_at = ? WHERE id = ? AND state = 'UNCERTAIN'`,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("run no longer uncertain")
		}
		_, err = appendEvent(ctx, conn, id, ev)
		return err
	})
}

// AutoReconcile atomically transitions an UNCERTAIN run to RECONCILED with signed
// probe evidence and a reconciled event in a single SQLite transaction.
// Returns (true, nil) if this caller won the transition, or (false, nil) if
// another caller already moved the run out of UNCERTAIN.
func (s *Store) AutoReconcile(ctx context.Context, id *proof.Identity, r RunRecord, probeEv, reconcileEv proof.Event) (bool, error) {
	if err := checkReconciled(r); err != nil {
		return false, err
	}
	var claimed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `UPDATE runs SET state = 'RECONCILED',
            reconciliation_disposition = ?, reconciliation_reason = ?, reconciliation_actor = ?,
            reconciled_at = ?, updated_at = ? WHERE id = ? AND state = 'UNCERTAIN'`,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			claimed = false
			return nil
		}
		if _, err := appendEvent(ctx, conn, id, probeEv); err != nil {
			return err
		}
		if _, err := appendEvent(ctx, conn, id, reconcileEv); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	return claimed, err
}

// ClaimAbsentRetry delegates to ClaimAbsentRetryLease with a PID-scoped owner and default lease.
func (s *Store) ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error) {
	owner := fmt.Sprintf("pid-%d", dispatchPID)
	leaseExp := time.Now().UTC().Add(60 * time.Second).Format(time.RFC3339Nano)
	_, claimed, err := s.ClaimAbsentRetryLease(ctx, id, runID, owner, leaseExp, updatedAt, maxRetries, probeEv)
	return claimed, err
}

// ClaimAbsentRetryLease atomically transitions an UNCERTAIN run back to DISPATCHED
// for a single controlled retry with a fresh monotonic dispatch_generation and lease,
// recording the signed probe_confirmed_absent event in the same transaction.
func (s *Store) ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, runID, ownerID, leaseExpiresAt, updatedAt string, maxRetries int, probeEv proof.Event) (int64, bool, error) {
	if err := ValidateRunTransition(StateUncertain, StateDispatched); err != nil {
		return 0, false, err
	}
	var (
		gen     int64
		claimed bool
	)
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = ?,
    dispatch_owner = ?,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = ?,
    retry_count = retry_count + 1,
    error_summary = '',
    updated_at = ?
WHERE id = ? AND state = 'UNCERTAIN' AND retry_count < ?`,
			os.Getpid(), ownerID, leaseExpiresAt, updatedAt, runID, maxRetries,
		)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			claimed = false
			return nil
		}
		if err := conn.QueryRowContext(ctx, `SELECT dispatch_generation FROM runs WHERE id = ?`, runID).Scan(&gen); err != nil {
			return err
		}
		if _, err := appendEvent(ctx, conn, id, probeEv); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	return gen, claimed, err
}

func appendEvent(ctx context.Context, conn *sql.Conn, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	var lastSeq int
	var lastHash string
	err := conn.QueryRowContext(ctx,
		`SELECT seq, event_hash FROM events WHERE run_id = ? ORDER BY seq DESC LIMIT 1`,
		ev.RunID,
	).Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return proof.Event{}, err
	}

	ev.Seq = lastSeq + 1
	ev.PreviousEventHash = lastHash

	signed, err := id.SignEvent(ev)
	if err != nil {
		return proof.Event{}, err
	}

	detailsJSON := "{}"
	if len(signed.Details) > 0 {
		b, err := json.Marshal(signed.Details)
		if err != nil {
			return proof.Event{}, err
		}
		detailsJSON = string(b)
	}

	_, err = conn.ExecContext(ctx, `
INSERT INTO events (
	run_id, seq, schema_version, action_name, idempotency_key, event_type,
	timestamp_utc, actor, summary, details_json, key_id,
	previous_event_hash, event_hash, signature
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		signed.RunID, signed.Seq, signed.SchemaVersion, signed.ActionName, signed.IdempotencyKey, signed.EventType,
		signed.TimestampUTC, signed.Actor, signed.Summary, detailsJSON, signed.KeyID,
		signed.PreviousEventHash, signed.EventHash, signed.Signature,
	)
	return signed, err
}

// StoredEvent pairs a signed Event with its monotonic SQLite row ID and current Run state.
type StoredEvent struct {
	ID       int64       `json:"id"`
	RunState string      `json:"run_state"`
	Event    proof.Event `json:"event"`
}

// LatestEventID returns the highest recorded event row ID (0 if none).
func (s *Store) LatestEventID(ctx context.Context) (int64, error) {
	var id int64
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`).Scan(&id)
	})
	return id, err
}

// ListEventsSince returns newly recorded signed events with id > afterID in ascending ID order.
func (s *Store) ListEventsSince(ctx context.Context, afterID int64, limit int) ([]StoredEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var out []StoredEvent
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows, err := s.db.QueryContext(ctx, `
SELECT e.id, r.state, e.seq, e.schema_version, e.run_id, e.action_name, e.idempotency_key,
       e.event_type, e.timestamp_utc, e.actor, e.summary, e.details_json, e.key_id,
       e.previous_event_hash, e.event_hash, e.signature
FROM events e
JOIN runs r ON r.id = e.run_id
WHERE e.id > ?
ORDER BY e.id ASC
LIMIT ?`, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = out[:0]
		for rows.Next() {
			var se StoredEvent
			var detailsJSON string
			if err := rows.Scan(
				&se.ID, &se.RunState,
				&se.Event.Seq, &se.Event.SchemaVersion, &se.Event.RunID, &se.Event.ActionName, &se.Event.IdempotencyKey,
				&se.Event.EventType, &se.Event.TimestampUTC, &se.Event.Actor, &se.Event.Summary, &detailsJSON, &se.Event.KeyID,
				&se.Event.PreviousEventHash, &se.Event.EventHash, &se.Event.Signature,
			); err != nil {
				return err
			}
			d, err := decodeEventDetails(detailsJSON)
			if err != nil {
				return err
			}
			se.Event.Details = d
			out = append(out, se)
		}
		return rows.Err()
	})
	return out, err
}

// HealthReport summarizes SQLite WAL and table diagnostics for `seigo doctor`.
type HealthReport struct {
	JournalMode string
	QuickCheck  string
	RunCount    int
	EventCount  int
}

// CheckHealth verifies SQLite WAL mode, integrity quick_check, and row counts.
func (s *Store) CheckHealth(ctx context.Context) (*HealthReport, error) {
	rep := &HealthReport{}
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.db.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&rep.JournalMode); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, `PRAGMA quick_check;`).Scan(&rep.QuickCheck); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs;`).Scan(&rep.RunCount); err != nil {
			return err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events;`).Scan(&rep.EventCount); err != nil {
			return err
		}
		return nil
	})
	return rep, err
}

// ListEvents returns all signed events for a Run in sequence order.
func (s *Store) ListEvents(ctx context.Context, runID string) ([]proof.Event, error) {
	var events []proof.Event
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		rows, err := s.db.QueryContext(ctx, `
SELECT seq, schema_version, run_id, action_name, idempotency_key, event_type,
       timestamp_utc, actor, summary, details_json, key_id,
       previous_event_hash, event_hash, signature
FROM events WHERE run_id = ? ORDER BY seq ASC`, runID)
		if err != nil {
			return err
		}
		defer rows.Close()

		events = events[:0]
		for rows.Next() {
			var ev proof.Event
			var detailsJSON string
			if err := rows.Scan(
				&ev.Seq, &ev.SchemaVersion, &ev.RunID, &ev.ActionName, &ev.IdempotencyKey, &ev.EventType,
				&ev.TimestampUTC, &ev.Actor, &ev.Summary, &detailsJSON, &ev.KeyID,
				&ev.PreviousEventHash, &ev.EventHash, &ev.Signature,
			); err != nil {
				return err
			}
			if detailsJSON != "" && detailsJSON != "{}" && detailsJSON != "null" {
				var d map[string]any
				if err := json.Unmarshal([]byte(detailsJSON), &d); err != nil {
					return err
				}
				ev.Details = d
			}
			events = append(events, ev)
		}
		return rows.Err()
	})
	return events, err
}

const selectRunSQL = `
SELECT id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
       dispatch_owner, dispatch_generation, lease_expires_at,
       command_rendered, exit_code, target_output, verify_output, error_summary,
       reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
       retry_count, created_at, updated_at, tenant_id, principal_id, semantic_snapshot
FROM runs`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(row rowScanner) (*RunRecord, error) {
	var r RunRecord
	var inputJSON string
	var exitCode sql.NullInt64
	err := row.Scan(
		&r.ID, &r.ActionName, &r.IdempotencyKey, &inputJSON, &r.InputHash, &r.State, &r.DispatchPID,
		&r.DispatchOwner, &r.DispatchGeneration, &r.LeaseExpiresAt,
		&r.CommandRendered, &exitCode, &r.TargetOutput, &r.VerifyOutput, &r.ErrorSummary,
		&r.ReconciliationDisposition, &r.ReconciliationReason, &r.ReconciliationActor, &r.ReconciledAt,
		&r.RetryCount, &r.CreatedAt, &r.UpdatedAt, &r.TenantID, &r.PrincipalID, &r.SemanticSnapshot,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if exitCode.Valid {
		v := int(exitCode.Int64)
		r.ExitCode = &v
	}
	inputs, err := decodeRunInputs(inputJSON)
	if err != nil {
		return nil, err
	}
	r.Inputs = inputs
	return &r, nil
}
