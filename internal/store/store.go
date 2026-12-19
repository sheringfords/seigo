package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/sheringfords/seigo/internal/proof"
	_ "modernc.org/sqlite"
)

const DBFilename = "seigo.db"

var ErrNotFound = errors.New("run not found")

// RunRecord represents a persisted durable Run in SQLite.
type RunRecord struct {
	ID                        string
	ActionName                string
	IdempotencyKey            string
	Inputs                    map[string]string
	InputHash                 string
	State                     string
	DispatchPID               int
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
		// WAL initialization can contend with other CLI processes during recovery.
		"PRAGMA busy_timeout=5000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=FULL;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	if err := migrate(db); err != nil {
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
	// Idempotent migration for databases created before retry_count existed.
	_, _ = db.Exec(`ALTER TABLE runs ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`)
	return nil
}

// withImmediateTx executes fn inside a SQLite BEGIN IMMEDIATE transaction,
// serializing concurrent writers safely both in-process and across processes.
func (s *Store) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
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
}

// CreateRun inserts a new Run row.
func (s *Store) CreateRun(ctx context.Context, r RunRecord) error {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return err
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
INSERT INTO runs (
	id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt,
		)
		return err
	})
}

// CreateRunIfNotExists atomically inserts r if idempotency_key is unused,
// returning (r, true, nil). If idempotency_key already exists, it returns
// (existing, false, nil) without error so concurrent callers deduplicate cleanly.
func (s *Store) CreateRunIfNotExists(ctx context.Context, r RunRecord) (RunRecord, bool, error) {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return RunRecord{}, false, err
	}
	var result RunRecord
	var created bool
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
INSERT OR IGNORE INTO runs (
	id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
			r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.CreatedAt, r.UpdatedAt,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 1 {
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

// UpdateRun updates mutable fields of an existing Run row.
func (s *Store) UpdateRun(ctx context.Context, r RunRecord) error {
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
WHERE id = ?`,
			r.State, r.DispatchPID, r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
			r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
			r.UpdatedAt, r.ID,
		)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// GetRunByID fetches a Run by its ID.
func (s *Store) GetRunByID(ctx context.Context, id string) (*RunRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, selectRunSQL+` WHERE id = ?`, id)
	return scanRun(row)
}

// GetRunByIdempotencyKey fetches a Run by its business idempotency key.
func (s *Store) GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := s.db.QueryRowContext(ctx, selectRunSQL+` WHERE idempotency_key = ?`, key)
	return scanRun(row)
}

// ListRuns returns recent runs newest-first.
func (s *Store) ListRuns(ctx context.Context, limit int) ([]RunRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, selectRunSQL+` ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RunRecord
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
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

// ClaimAbsentRetry atomically transitions an UNCERTAIN run back to DISPATCHED
// for a single controlled retry after an authoritative probe confirms the prior
// attempt did not land, recording the signed probe_confirmed_absent event in the
// same transaction. Returns (false, nil) if retry_count >= maxRetries or the run
// is no longer UNCERTAIN.
func (s *Store) ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error) {
	var claimed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		result, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = ?,
    retry_count = retry_count + 1,
    error_summary = '',
    updated_at = ?
WHERE id = ? AND state = 'UNCERTAIN' AND retry_count < ?`,
			dispatchPID, updatedAt, runID, maxRetries,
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
		if _, err := appendEvent(ctx, conn, id, probeEv); err != nil {
			return err
		}
		claimed = true
		return nil
	})
	return claimed, err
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

// ListEvents returns all signed events for a Run in sequence order.
func (s *Store) ListEvents(ctx context.Context, runID string) ([]proof.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `
SELECT seq, schema_version, run_id, action_name, idempotency_key, event_type,
       timestamp_utc, actor, summary, details_json, key_id,
       previous_event_hash, event_hash, signature
FROM events WHERE run_id = ? ORDER BY seq ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []proof.Event
	for rows.Next() {
		var ev proof.Event
		var detailsJSON string
		if err := rows.Scan(
			&ev.Seq, &ev.SchemaVersion, &ev.RunID, &ev.ActionName, &ev.IdempotencyKey, &ev.EventType,
			&ev.TimestampUTC, &ev.Actor, &ev.Summary, &detailsJSON, &ev.KeyID,
			&ev.PreviousEventHash, &ev.EventHash, &ev.Signature,
		); err != nil {
			return nil, err
		}
		if detailsJSON != "" && detailsJSON != "{}" && detailsJSON != "null" {
			var d map[string]any
			if err := json.Unmarshal([]byte(detailsJSON), &d); err != nil {
				return nil, err
			}
			ev.Details = d
		}
		events = append(events, ev)
	}
	return events, rows.Err()
}

const selectRunSQL = `
SELECT id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
       command_rendered, exit_code, target_output, verify_output, error_summary,
       reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
       retry_count, created_at, updated_at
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
		&r.CommandRendered, &exitCode, &r.TargetOutput, &r.VerifyOutput, &r.ErrorSummary,
		&r.ReconciliationDisposition, &r.ReconciliationReason, &r.ReconciliationActor, &r.ReconciledAt,
		&r.RetryCount, &r.CreatedAt, &r.UpdatedAt,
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
	if inputJSON != "" {
		_ = json.Unmarshal([]byte(inputJSON), &r.Inputs)
	}
	return &r, nil
}
