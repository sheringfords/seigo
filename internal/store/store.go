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

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	_ "modernc.org/sqlite"
)

const DBFilename = "seigo.db"

var (
	ErrNotFound  = errors.New("run not found")
	ErrLeaseLost = errors.New("dispatch lease lost or run already transitioned")
	// ErrRunChanged refuses a decision about a run that has changed since it was read.
	ErrRunChanged = errors.New("the run has changed since it was read: read it again and decide anew")
)

// RunRecord represents a persisted durable Run in SQLite.
type RunRecord struct {
	// Malformed is set by ListOpenRuns when some column could not be read.
	Malformed          error `json:"-"`
	ID                 string
	TenantID           string
	PrincipalID        string
	ActionName         string
	IdempotencyKey     string
	Inputs             map[string]string
	InputHash          string
	State              string
	DispatchPID        int
	DispatchHost       string `json:"-"` // the ProcessSpace of DispatchPID
	DispatchOwner      string
	DispatchGeneration int64
	LeaseExpiresAt     string
	CommandRendered    string
	ExitCode           *int
	TargetOutput       string // the bytes of the answer
	// TargetOutputEncoding is set where a run is shown to a person or a program:
	// TargetOutput is what EncodeOutput made of it then.
	TargetOutputEncoding      string `json:"target_output_encoding,omitempty"`
	TargetOutputContentType   string `json:"target_output_content_type,omitempty"`
	TargetOutputTruncated     bool   `json:"truncated,omitempty"`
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
	Limits
	// SearchAttributes are stored with the run and never change. QueryRuns and
	// RunAttributes read them; the other methods leave them out.
	SearchAttributes model.Attributes `json:"search_attributes,omitempty"`
	// CallbackURL is where a new run sends its callbacks. Only the methods that make
	// a run use it, and no method reads it.
	CallbackURL string `json:"-"`
	// Scope is a condition for the creation of the run, and no method reads it.
	Scope *IntentScope `json:"-"`
}

// Store manages durable Runs and signed Events in embedded SQLite (WAL mode).
type Store struct {
	db  *sql.DB   // one connection, for writes
	mu  writeLock // held by the write transaction
	rdb *sql.DB   // read-only connections

	poisonOnce sync.Once
	poisoned   chan struct{} // closed when a sync has failed

	testHookCommit func() error // nil outside tests: what COMMIT returns instead of committing
}

// writeLock is a mutex that is waited for no longer than ctx lasts.
type writeLock chan struct{}

func (l writeLock) lock(ctx context.Context) error {
	select {
	case l <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (l writeLock) unlock() { <-l }

const maxSQLiteReaders = 8

// Open opens (or creates) `.seigo/seigo.db` in WAL mode and ensures schema exists.
func Open(stateDir string) (*Store, error) {
	return openSQLite(stateDir, "FULL", true)
}

// openSQLite is Open. Only OpenTestCopy has other values for synchronous, the
// SQLite setting, and migrate.
func openSQLite(stateDir, synchronous string, migrate bool) (*Store, error) {
	if err := atomicfile.MkdirAll(stateDir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	dbPath := filepath.Join(stateDir, DBFilename)
	db, err := sql.Open("sqlite", sqliteDSN(dbPath, writerPragmas(synchronous)...))
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)

	// The journal mode is stored in the file. Several processes that open a new
	// database at the same time contend for this.
	if err := retryBusy(context.Background(), func() error {
		_, err := db.Exec("PRAGMA journal_mode=WAL")
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("set the journal mode of %s: %w", dbPath, err)
	}

	version, err := sqliteSchemaVersion(context.Background(), db)
	if err == nil {
		err = checkSchemaVersion(version, sqliteMigrations())
	}
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open %s: %w", dbPath, err)
	}

	// Readers. In WAL mode they see the last commit and neither wait for the
	// writer nor hold it up. query_only makes a write through them an error.
	rdb, err := sql.Open("sqlite", sqliteDSN(dbPath, "busy_timeout(15000)", "query_only(1)"))
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite %s for reading: %w", dbPath, err)
	}
	rdb.SetMaxOpenConns(maxSQLiteReaders)
	rdb.SetMaxIdleConns(maxSQLiteReaders)
	s := &Store{db: db, rdb: rdb, mu: make(writeLock, 1), poisoned: make(chan struct{})}
	if !migrate {
		return s, nil
	}
	if err := s.migrate(context.Background(), sqliteMigrations()); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return s, nil
}

// Close closes the underlying SQLite database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	if err := s.usable(); err != nil {
		return err
	}
	// The writer closes last, so that it can fold the WAL into the database.
	return errors.Join(s.rdb.Close(), s.db.Close())
}

// sqliteBaseSchema is migration v1.
const sqliteBaseSchema = `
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

// withImmediateTx executes fn inside a SQLite BEGIN IMMEDIATE transaction,
// serializing concurrent writers safely both in-process and across processes,
// with bounded jittered retries on transient SQLITE_BUSY / SQLITE_LOCKED errors.
func (s *Store) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	return retryBusy(ctx, func() (err error) {
		if err := s.mu.lock(ctx); err != nil {
			return err
		}
		defer s.mu.unlock()
		if err := s.usable(); err != nil {
			return err
		}
		defer func() { err = s.poison(err) }()

		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()

		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		if err = checkLeadership(ctx, sqliteShadowTx{conn}, ""); err == nil {
			err = fn(conn)
		}
		if err != nil {
			_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
			return err
		}
		if s.testHookCommit != nil {
			err = s.testHookCommit()
		}
		if err == nil {
			_, err = conn.ExecContext(ctx, "COMMIT")
		}
		if err != nil {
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
	output, encoding := EncodeOutput(r.TargetOutput)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
INSERT INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at, semantic_snapshot, total_deadline_at, target_output_encoding, dispatch_host, target_output_content_type, target_output_truncated
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			printable(r.CommandRendered), r.ExitCode, output, printable(r.VerifyOutput), printable(r.ErrorSummary),
			r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot, r.TotalDeadlineAt, encoding, r.DispatchHost, printable(r.TargetOutputContentType), boolInt(r.TargetOutputTruncated),
		)
		if err != nil {
			return err
		}
		if err := checkNotPruned(ctx, sqliteShadowTx{conn}, r.IdempotencyKey); err != nil {
			return err
		}
		if err := insertAttributes(ctx, sqliteShadowTx{conn}, r); err != nil {
			return err
		}
		if err := insertAwakeable(ctx, sqliteShadowTx{conn}, r); err != nil {
			return err
		}
		return checkIntentScope(ctx, sqliteShadowTx{conn}, r)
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
	output, encoding := EncodeOutput(r.TargetOutput)
	var result RunRecord
	var created bool
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
INSERT OR IGNORE INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at, semantic_snapshot, total_deadline_at, target_output_encoding, dispatch_host, target_output_content_type, target_output_truncated
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			printable(r.CommandRendered), r.ExitCode, output, printable(r.VerifyOutput), printable(r.ErrorSummary),
			r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot, r.TotalDeadlineAt, encoding, r.DispatchHost, printable(r.TargetOutputContentType), boolInt(r.TargetOutputTruncated),
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 1 {
			if err := checkNotPruned(ctx, sqliteShadowTx{conn}, r.IdempotencyKey); err != nil {
				return err // the run is rolled back as well
			}
			if err := insertAttributes(ctx, sqliteShadowTx{conn}, r); err != nil {
				return err // the run is rolled back as well
			}
			if err := insertAwakeable(ctx, sqliteShadowTx{conn}, r); err != nil {
				return err
			}
			if err := checkIntentScope(ctx, sqliteShadowTx{conn}, r); err != nil {
				return err
			}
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

// GetKV reads a durable JSON blob from kv_state.
func (s *Store) GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	var val string
	var found bool
	err := retryBusy(ctx, func() error {
		err := s.rdb.QueryRowContext(ctx, `SELECT value_json FROM kv_state WHERE namespace = ? AND key = ?`, namespace, key).Scan(&val)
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
		rows, err := s.rdb.QueryContext(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = ?`, namespace)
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
	return s.UpdateKVWithRuns(ctx, namespace, key, func(_ RunView, current []byte, exists bool) ([]byte, error) { return fn(current, exists) })
}

// UpdateKVWithRuns implements Backend.
func (s *Store) UpdateKVWithRuns(ctx context.Context, namespace, key string, fn func(runs RunView, current []byte, exists bool) ([]byte, error)) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := time.Now().UTC().Format(time.RFC3339Nano)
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
		nextBytes, err := fn(sqliteRunView{conn, now}, curBytes, exists)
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
			namespace, key, string(nextBytes), now,
		)
		return err
	})
}

// TransitionRunState performs a strict compare-and-swap state transition
// (`WHERE id = ? AND state = ?`) so a creator can never overwrite a run
// that has already moved out of fromState (e.g. PENDING).
func (s *Store) TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error) {
	return s.TransitionWithEvent(ctx, nil, runID, fromState, toState, errorSummary, updatedAt)
}

func (s *Store) TransitionWithEvent(ctx context.Context, id *proof.Identity, runID, fromState, toState, errorSummary, updatedAt string, evs ...proof.Event) (bool, error) {
	if err := checkTransitionEvents(runID, evs); err != nil {
		return false, err
	}
	if err := ValidateRunTransition(fromState, toState); err != nil {
		return false, err
	}
	deadline := approvalDeadlineFromEvents(toState, evs)
	var ok bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = ?, dispatch_pid = 0, error_summary = ?, updated_at = ?,
    total_deadline_at = CASE WHEN ? <> '' AND total_deadline_at = '' THEN ? ELSE total_deadline_at END
WHERE id = ? AND state = ?`,
			toState, printable(errorSummary), updatedAt, deadline, deadline, runID, fromState,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return nil
		}
		for _, ev := range evs {
			if _, err := appendEvent(ctx, conn, id, ev); err != nil {
				return err
			}
		}
		ok = true
		return nil
	})
	return ok && err == nil, err
}

// CompleteDispatchedRun conditionally updates a DISPATCHED run ONLY if it is still
// owned by (ownerID, generation) in state DISPATCHED. Returns ErrLeaseLost if the
// lease expired and another worker/recovery already transitioned the run (e.g. to UNCERTAIN).
func (s *Store) CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r RunRecord) error {
	return s.CompleteWithEvents(ctx, nil, ownerID, generation, r)
}

func (s *Store) CompleteWithEvents(ctx context.Context, id *proof.Identity, ownerID string, generation int64, r RunRecord, evs ...proof.Event) error {
	if err := checkTransitionEvents(r.ID, evs); err != nil {
		return err
	}
	if err := ValidateRunTransition(StateDispatched, r.State); err != nil {
		return err
	}
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	output, encoding := EncodeOutput(r.TargetOutput)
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
	target_output_encoding = ?,
	target_output_content_type = ?,
	target_output_truncated = ?,
	verify_output = ?,
	error_summary = ?,
	reconciliation_disposition = ?,
	reconciliation_reason = ?,
	reconciliation_actor = ?,
	reconciled_at = ?,
	updated_at = ?
WHERE id = ? AND state = 'DISPATCHED' AND dispatch_owner = ? AND dispatch_generation = ?`,
			r.State, r.DispatchPID, printable(r.CommandRendered), r.ExitCode, output, encoding, printable(r.TargetOutputContentType), boolInt(r.TargetOutputTruncated), printable(r.VerifyOutput), printable(r.ErrorSummary),
			r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt,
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
		for _, ev := range evs {
			if _, err := appendEvent(ctx, conn, id, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

// checkTransitionEvents keeps the evidence of one run out of another's log.
func checkTransitionEvents(runID string, evs []proof.Event) error {
	for _, ev := range evs {
		if ev.RunID != runID || ev.EventType == "" {
			return fmt.Errorf("event %q of run %q does not belong to the change of run %q", ev.EventType, ev.RunID, runID)
		}
	}
	return nil
}

// UpdateRun updates mutable fields of an existing Run row. It fails closed with
// ErrIllegalTransition when the row is terminal (TerminalImmutability) or when
// the state change is not in LegalRunTransitions (RFC-001).
func (s *Store) UpdateRun(ctx context.Context, r RunRecord) error {
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	allowed := statesAllowedBefore(r.State)
	output, encoding := EncodeOutput(r.TargetOutput)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
UPDATE runs SET
	state = ?,
	dispatch_pid = ?,
	command_rendered = ?,
	exit_code = ?,
	target_output = ?,
	target_output_encoding = ?,
	target_output_content_type = ?,
	target_output_truncated = ?,
	verify_output = ?,
	error_summary = ?,
	reconciliation_disposition = ?,
	reconciliation_reason = ?,
	reconciliation_actor = ?,
	reconciled_at = ?,
	updated_at = ?
WHERE id = ? AND state IN (`+sqlPlaceholders(len(allowed))+`)`,
			append([]any{
				r.State, r.DispatchPID, printable(r.CommandRendered), r.ExitCode, output, encoding, printable(r.TargetOutputContentType), boolInt(r.TargetOutputTruncated), printable(r.VerifyOutput), printable(r.ErrorSummary),
				r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt,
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
		row := s.rdb.QueryRowContext(ctx, selectRunSQL+` WHERE id = ?`, id)
		var err error
		rec, err = scanRun(row)
		rec, err = orPruned(ctx, sqliteShadowTx{s.rdb}, prunedByID, id, rec, err)
		return err
	})
	return rec, err
}

// GetRunByIdempotencyKey fetches a Run by its business idempotency key.
func (s *Store) GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error) {
	var rec *RunRecord
	err := retryBusy(ctx, func() error {
		row := s.rdb.QueryRowContext(ctx, selectRunSQL+` WHERE idempotency_key = ?`, key)
		var err error
		rec, err = scanRun(row)
		rec, err = orPruned(ctx, sqliteShadowTx{s.rdb}, prunedByKey, key, rec, err)
		return err
	})
	return rec, err
}

// ListRuns returns recent runs newest-first.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]RunRecord, error) {
	return s.listRuns(ctx, "", nil, limit)
}

func (s *Store) listRuns(ctx context.Context, where string, args []any, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []RunRecord
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, selectRunSQL+where+newestFirst("runs.created_at", "runs.id", "")+` LIMIT ?`, append(args, limit)...)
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
		if actionName == "" {
			return s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, sinceUTC).Scan(&n)
		}
		if strings.HasSuffix(actionName, "*") {
			prefix := strings.TrimSuffix(actionName, "*")
			return s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE substr(action_name, 1, length(?)) = ? AND created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, prefix, prefix, sinceUTC).Scan(&n)
		}
		return s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs WHERE action_name = ? AND created_at >= ? AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, actionName, sinceUTC).Scan(&n)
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
func (s *Store) Reconcile(ctx context.Context, id *proof.Identity, r RunRecord, seenAt string, ev proof.Event) error {
	if err := checkReconciled(r); err != nil {
		return err
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `UPDATE runs SET state = 'RECONCILED',
            reconciliation_disposition = ?, reconciliation_reason = ?, reconciliation_actor = ?,
            reconciled_at = ?, updated_at = ? WHERE id = ? AND state = 'UNCERTAIN' AND dispatch_generation = ? AND updated_at = ?`,
			r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID, r.DispatchGeneration, seenAt)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrRunChanged
		}
		_, err = appendEvent(ctx, conn, id, ev)
		return err
	})
}

// AutoReconcile atomically transitions an UNCERTAIN run to RECONCILED with signed
// probe evidence and a reconciled event in a single SQLite transaction.
// Returns (true, nil) if this caller won the transition, or (false, nil) if
// another caller already moved the run out of UNCERTAIN, or sent it again since r
// was read: the probe says nothing about that later request. The answer of the target
// in r is stored as well, because it can arrive after the run became UNCERTAIN.
func (s *Store) AutoReconcile(ctx context.Context, id *proof.Identity, r RunRecord, probeEv, reconcileEv proof.Event) (bool, error) {
	if err := checkReconciled(r); err != nil {
		return false, err
	}
	var claimed bool
	output, encoding := EncodeOutput(r.TargetOutput)
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `UPDATE runs SET state = 'RECONCILED', exit_code = ?, target_output = ?, target_output_encoding = ?, target_output_content_type = ?, target_output_truncated = ?, verify_output = ?,
            reconciliation_disposition = ?, reconciliation_reason = ?, reconciliation_actor = ?,
            reconciled_at = ?, updated_at = ? WHERE id = ? AND state = 'UNCERTAIN' AND dispatch_generation = ?`,
			r.ExitCode, output, encoding, printable(r.TargetOutputContentType), boolInt(r.TargetOutputTruncated), printable(r.VerifyOutput), r.ReconciliationDisposition, printable(r.ReconciliationReason), r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID, r.DispatchGeneration)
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
	_, claimed, err := s.ClaimAbsentRetryLease(ctx, id, ClaimRequest{RunID: runID, Owner: owner, Lasts: time.Minute, Clock: time.Now(), UpdatedAt: updatedAt}, maxRetries, probeEv)
	return claimed, err
}

// ClaimAbsentRetryLease atomically transitions an UNCERTAIN run back to DISPATCHED
// for a single controlled retry with a fresh monotonic dispatch_generation and lease,
// recording the signed probe_confirmed_absent event in the same transaction.
func (s *Store) ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, c ClaimRequest, maxRetries int, probeEv proof.Event) (g Grant, claimed bool, err error) {
	if err := ValidateRunTransition(StateUncertain, StateDispatched); err != nil {
		return Grant{}, false, err
	}
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := sqliteKeyOpen(ctx, conn, c.RunID); err != nil {
			return err
		}
		if g, err = c.grant(ctx, sqliteShadowTx{conn}); err != nil {
			return err
		}
		result, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = ?,
    dispatch_host = ?,
    dispatch_owner = ?,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = ?,
    retry_count = retry_count + 1,
    error_summary = '',
    updated_at = ?,
    attempt_deadline_at = ?,
    heartbeat_timeout_ms = ?,
    last_heartbeat_at = ''
WHERE id = ? AND state = 'UNCERTAIN' AND retry_count < ?`,
			os.Getpid(), ProcessSpace(), c.Owner, g.ExpiresAt, c.UpdatedAt, g.DeadlineAt, c.Attempt.heartbeatMS(), c.RunID, maxRetries,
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
		if err := conn.QueryRowContext(ctx, `SELECT dispatch_generation FROM runs WHERE id = ?`, c.RunID).Scan(&g.Generation); err != nil {
			return err
		}
		if _, err := appendEvent(ctx, conn, id, probeEv); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	return g, claimed && err == nil, err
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

	signed, err := id.SignEvent(printableEvent(ev))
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

// StoredEvent is a signed Event with its row ID, its place in the order of all
// events and the current state of its run.
type StoredEvent struct {
	ID       int64       `json:"id"`
	RunState string      `json:"run_state"`
	Cursor   EventCursor `json:"-"`
	TenantID string      `json:"-"` // the run's tenant
	Event    proof.Event `json:"event"`
}

// LatestEvent returns the cursor of the last event.
func (s *Store) LatestEvent(ctx context.Context) (EventCursor, error) {
	var c EventCursor
	err := retryBusy(ctx, func() error {
		return s.rdb.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`).Scan(&c.ID)
	})
	return c, err
}

// ListEventsSince returns the events after a cursor, in the order of cursors.
func (s *Store) ListEventsSince(ctx context.Context, after EventCursor, limit int) ([]StoredEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	var out []StoredEvent
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, `
SELECT e.id, r.state, r.tenant_id, e.seq, e.schema_version, e.run_id, e.action_name, e.idempotency_key,
       e.event_type, e.timestamp_utc, e.actor, e.summary, e.details_json, e.key_id,
       e.previous_event_hash, e.event_hash, e.signature
FROM events e
JOIN runs r ON r.id = e.run_id
WHERE e.id > ?
ORDER BY e.id ASC
LIMIT ?`, after.ID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		out = out[:0]
		for rows.Next() {
			var se StoredEvent
			var detailsJSON string
			if err := rows.Scan(
				&se.ID, &se.RunState, &se.TenantID,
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
			se.Event.Details, se.Cursor.ID = d, se.ID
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

// Ping reads at most one row.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.usable(); err != nil {
		return err
	}
	var any bool
	return s.rdb.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM runs)`).Scan(&any)
}

// CheckHealth verifies SQLite WAL mode, integrity quick_check, and row counts.
func (s *Store) CheckHealth(ctx context.Context) (*HealthReport, error) {
	rep := &HealthReport{}
	err := retryBusy(ctx, func() error {
		if err := s.rdb.QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&rep.JournalMode); err != nil {
			return err
		}
		if err := s.rdb.QueryRowContext(ctx, `PRAGMA quick_check;`).Scan(&rep.QuickCheck); err != nil {
			return err
		}
		if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM runs;`).Scan(&rep.RunCount); err != nil {
			return err
		}
		if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM events;`).Scan(&rep.EventCount); err != nil {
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
		rows, err := s.rdb.QueryContext(ctx, `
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
       retry_count, created_at, updated_at, tenant_id, principal_id, semantic_snapshot,
       attempt_deadline_at, total_deadline_at, heartbeat_timeout_ms, last_heartbeat_at,
       target_output_encoding, dispatch_host, target_output_content_type, target_output_truncated
FROM runs`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(row rowScanner) (*RunRecord, error) {
	r, err := scanRunRow(row)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// scanRunRow returns what it could read of a malformed row with the error.
func scanRunRow(row rowScanner) (*RunRecord, error) {
	var r RunRecord
	var inputJSON, encoding string
	var exitCode sql.NullInt64
	var truncated int
	err := row.Scan(
		&r.ID, &r.ActionName, &r.IdempotencyKey, &inputJSON, &r.InputHash, &r.State, &r.DispatchPID,
		&r.DispatchOwner, &r.DispatchGeneration, &r.LeaseExpiresAt,
		&r.CommandRendered, &exitCode, &r.TargetOutput, &r.VerifyOutput, &r.ErrorSummary,
		&r.ReconciliationDisposition, &r.ReconciliationReason, &r.ReconciliationActor, &r.ReconciledAt,
		&r.RetryCount, &r.CreatedAt, &r.UpdatedAt, &r.TenantID, &r.PrincipalID, &r.SemanticSnapshot,
		&r.AttemptDeadlineAt, &r.TotalDeadlineAt, &r.HeartbeatTimeoutMS, &r.LastHeartbeatAt,
		&encoding, &r.DispatchHost, &r.TargetOutputContentType, &truncated,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return &r, fmt.Errorf("%w: %w", ErrMalformedRun, err)
	}
	r.TargetOutputTruncated = truncated != 0
	if exitCode.Valid {
		v := int(exitCode.Int64)
		r.ExitCode = &v
	}
	if r.Inputs, err = decodeRunInputs(inputJSON); err != nil {
		return &r, err
	}
	if r.TargetOutput, err = DecodeOutput(r.TargetOutput, encoding); err != nil {
		return &r, err
	}
	return &r, nil
}
