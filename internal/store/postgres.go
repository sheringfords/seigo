package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/sheringfords/seigo/internal/proof"
)

// PostgresStore implements Backend using PostgreSQL + pgxpool for distributed
// multi-container swarms with atomic ON CONFLICT claims and row-level locking.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// PostgresSchemaSQL returns the idempotent PostgreSQL DDL for Seigo tables.
func PostgresSchemaSQL() string {
	return `
CREATE TABLE IF NOT EXISTS runs (
	id TEXT PRIMARY KEY,
	action_name TEXT NOT NULL,
	idempotency_key TEXT NOT NULL UNIQUE,
	input_json TEXT NOT NULL,
	input_hash TEXT NOT NULL,
	state TEXT NOT NULL,
	dispatch_pid INTEGER NOT NULL DEFAULT 0,
	dispatch_owner TEXT NOT NULL DEFAULT '',
	dispatch_generation BIGINT NOT NULL DEFAULT 0,
	lease_expires_at TEXT NOT NULL DEFAULT '',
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
CREATE INDEX IF NOT EXISTS idx_runs_state_action ON runs(state, action_name);

CREATE TABLE IF NOT EXISTS events (
	id BIGSERIAL PRIMARY KEY,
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

CREATE TABLE IF NOT EXISTS kv_state (
	namespace TEXT NOT NULL,
	key TEXT NOT NULL,
	value_json TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	PRIMARY KEY (namespace, key)
);
`
}

// OpenPostgres connects to PostgreSQL using pgxpool and runs versioned migrations.
func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := checkPostgresSchema(ctx, pool, postgresMigrations()); err != nil {
		pool.Close()
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	if err := migratePostgres(ctx, pool, postgresMigrations()); err != nil {
		pool.Close()
		return nil, fmt.Errorf("init postgres schema: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

func (p *PostgresStore) Close() error {
	if p != nil && p.pool != nil {
		p.pool.Close()
	}
	return nil
}

func (p *PostgresStore) CreateRun(ctx context.Context, r RunRecord) error {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return err
	}
	tenantID := r.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	_, err = p.pool.Exec(ctx, `
INSERT INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	retry_count, created_at, updated_at, semantic_snapshot
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`,
		r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
		r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
		r.RetryCount, r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot,
	)
	return err
}

func (p *PostgresStore) CreateRunIfNotExists(ctx context.Context, r RunRecord) (RunRecord, bool, error) {
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return RunRecord{}, false, err
	}
	tenantID := r.TenantID
	if tenantID == "" {
		tenantID = "default"
	}
	r.TenantID = tenantID
	tag, err := p.pool.Exec(ctx, `
INSERT INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	retry_count, created_at, updated_at, semantic_snapshot
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
ON CONFLICT (idempotency_key) DO NOTHING`,
		r.ID, tenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
		r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
		r.RetryCount, r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot,
	)
	if err != nil {
		return RunRecord{}, false, err
	}
	if tag.RowsAffected() == 1 {
		return r, true, nil
	}
	existing, err := p.GetRunByIdempotencyKey(ctx, r.IdempotencyKey)
	if err != nil {
		return RunRecord{}, false, err
	}
	return *existing, false, nil
}

// CreateRunWithEventIfNotExists implements Backend: the run row and its first
// signed event commit in the same PostgreSQL transaction.
func (p *PostgresStore) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) (RunRecord, bool, error) {
	if id == nil {
		return RunRecord{}, false, errors.New("create run with event: nil identity")
	}
	inputJSON, err := json.Marshal(r.Inputs)
	if err != nil {
		return RunRecord{}, false, err
	}
	if r.TenantID == "" {
		r.TenantID = "default"
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return RunRecord{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
INSERT INTO runs (
	id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
	command_rendered, exit_code, target_output, verify_output, error_summary,
	reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
	retry_count, created_at, updated_at, semantic_snapshot
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
ON CONFLICT (idempotency_key) DO NOTHING`,
		r.ID, r.TenantID, r.PrincipalID, r.ActionName, r.IdempotencyKey, string(inputJSON), r.InputHash, r.State, r.DispatchPID,
		r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
		r.RetryCount, r.CreatedAt, r.UpdatedAt, r.SemanticSnapshot,
	)
	if err != nil {
		return RunRecord{}, false, err
	}
	if tag.RowsAffected() != 1 {
		existing, err := scanPGRun(tx.QueryRow(ctx, pgSelectRunSQL+` WHERE idempotency_key = $1`, r.IdempotencyKey))
		if err != nil {
			return RunRecord{}, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RunRecord{}, false, err
		}
		return *existing, false, nil
	}
	ev.RunID = r.ID
	if _, err := pgAppendEvent(ctx, tx, id, ev); err != nil {
		return RunRecord{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RunRecord{}, false, err
	}
	return r, true, nil
}

func (p *PostgresStore) ClaimTransition(ctx context.Context, runID, fromState, toState string, dispatchPID int, errorSummary, updatedAt string) (bool, error) {
	if err := ValidateRunTransition(fromState, toState); err != nil {
		return false, err
	}
	tag, err := p.pool.Exec(ctx, `
UPDATE runs
SET state = $1,
    dispatch_pid = $2,
    error_summary = CASE WHEN $3 <> '' THEN $3 ELSE error_summary END,
    updated_at = $4
WHERE id = $5 AND state = $6`,
		toState, dispatchPID, errorSummary, updatedAt, runID, fromState,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *PostgresStore) ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits ...CircuitLimit) (int64, bool, error) {
	if err := ValidateRunTransition(fromState, StateDispatched); err != nil {
		return 0, false, err
	}
	if len(limits) > 0 {
		return p.claimWithin(ctx, runID, fromState, ownerID, leaseExpiresAt, updatedAt, limits)
	}
	return pgClaimDispatch(ctx, p.pool, runID, fromState, ownerID, leaseExpiresAt, updatedAt)
}

func pgClaimDispatch(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, runID, fromState, ownerID, leaseExpiresAt, updatedAt string) (int64, bool, error) {
	var gen int64
	err := q.QueryRow(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_owner = $1,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = $2,
    updated_at = $3
WHERE id = $4 AND state = $5
RETURNING dispatch_generation`,
		ownerID, leaseExpiresAt, updatedAt, runID, fromState,
	).Scan(&gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return gen, true, nil
}

func (p *PostgresStore) RenewDispatchLease(ctx context.Context, runID, ownerID string, generation int64, leaseExpiresAt, updatedAt string) (bool, error) {
	tag, err := p.pool.Exec(ctx, `
UPDATE runs
SET lease_expires_at = $1, updated_at = $2
WHERE id = $3 AND state = 'DISPATCHED' AND dispatch_owner = $4 AND dispatch_generation = $5`,
		leaseExpiresAt, updatedAt, runID, ownerID, generation,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *PostgresStore) GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	var val string
	err := p.pool.QueryRow(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2`, namespace, key).Scan(&val)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return []byte(val), true, nil
}

func (p *PostgresStore) ListKV(ctx context.Context, namespace string) (map[string][]byte, error) {
	rows, err := p.pool.Query(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = $1`, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]byte)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = []byte(v)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize concurrent inserts/updates for (namespace, key) via transactional advisory lock.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, namespace, key); err != nil {
		return err
	}
	var current string
	exists := true
	err = tx.QueryRow(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2 FOR UPDATE`, namespace, key).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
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
		if _, err := tx.Exec(ctx, `DELETE FROM kv_state WHERE namespace = $1 AND key = $2`, namespace, key); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO kv_state (namespace, key, value_json, updated_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (namespace, key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = EXCLUDED.updated_at`,
		namespace, key, string(nextBytes), time.Now().UTC().Format(time.RFC3339Nano),
	); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error) {
	return p.TransitionWithEvent(ctx, nil, runID, fromState, toState, errorSummary, updatedAt)
}

func (p *PostgresStore) TransitionWithEvent(ctx context.Context, id *proof.Identity, runID, fromState, toState, errorSummary, updatedAt string, evs ...proof.Event) (bool, error) {
	if err := checkTransitionEvents(runID, evs); err != nil {
		return false, err
	}
	if err := ValidateRunTransition(fromState, toState); err != nil {
		return false, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The update locks the row, which also serializes the event chain.
	tag, err := tx.Exec(ctx, `
UPDATE runs
SET state = $1, dispatch_pid = 0, error_summary = $2, updated_at = $3
WHERE id = $4 AND state = $5`,
		toState, errorSummary, updatedAt, runID, fromState,
	)
	if err != nil || tag.RowsAffected() != 1 {
		return false, err
	}
	for _, ev := range evs {
		if _, err := pgAppendEvent(ctx, tx, id, ev); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (p *PostgresStore) CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r RunRecord) error {
	return p.CompleteWithEvents(ctx, nil, ownerID, generation, r)
}

func (p *PostgresStore) CompleteWithEvents(ctx context.Context, id *proof.Identity, ownerID string, generation int64, r RunRecord, evs ...proof.Event) error {
	if err := checkTransitionEvents(r.ID, evs); err != nil {
		return err
	}
	if err := ValidateRunTransition(StateDispatched, r.State); err != nil {
		return err
	}
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, `
UPDATE runs SET
	state = $1,
	dispatch_pid = $2,
	dispatch_owner = '',
	lease_expires_at = '',
	command_rendered = $3,
	exit_code = $4,
	target_output = $5,
	verify_output = $6,
	error_summary = $7,
	reconciliation_disposition = $8,
	reconciliation_reason = $9,
	reconciliation_actor = $10,
	reconciled_at = $11,
	updated_at = $12
WHERE id = $13 AND state = 'DISPATCHED' AND dispatch_owner = $14 AND dispatch_generation = $15`,
		r.State, r.DispatchPID, r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
		r.UpdatedAt, r.ID, ownerID, generation,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	for _, ev := range evs {
		if _, err := pgAppendEvent(ctx, tx, id, ev); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// UpdateRun updates mutable fields of an existing Run row, failing closed with
// ErrIllegalTransition on terminal rows or illegal state jumps (RFC-001).
func (p *PostgresStore) UpdateRun(ctx context.Context, r RunRecord) error {
	if err := CheckRunInvariants(r); err != nil {
		return err
	}
	allowed := statesAllowedBefore(r.State)
	tag, err := p.pool.Exec(ctx, `
UPDATE runs SET
	state = $1,
	dispatch_pid = $2,
	command_rendered = $3,
	exit_code = $4,
	target_output = $5,
	verify_output = $6,
	error_summary = $7,
	reconciliation_disposition = $8,
	reconciliation_reason = $9,
	reconciliation_actor = $10,
	reconciled_at = $11,
	updated_at = $12
WHERE id = $13 AND state = ANY($14)`,
		r.State, r.DispatchPID, r.CommandRendered, r.ExitCode, r.TargetOutput, r.VerifyOutput, r.ErrorSummary,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt,
		r.UpdatedAt, r.ID, allowed,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var current string
	if err := p.pool.QueryRow(ctx, `SELECT state FROM runs WHERE id = $1`, r.ID).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if current == r.State {
		return fmt.Errorf("%w: %s is terminal and immutable", ErrIllegalTransition, current)
	}
	return ValidateRunTransition(current, r.State)
}

const pgSelectRunSQL = `
SELECT id, action_name, idempotency_key, input_json, input_hash, state, dispatch_pid,
       dispatch_owner, dispatch_generation, lease_expires_at,
       command_rendered, exit_code, target_output, verify_output, error_summary,
       reconciliation_disposition, reconciliation_reason, reconciliation_actor, reconciled_at,
       retry_count, created_at, updated_at, tenant_id, principal_id, semantic_snapshot
FROM runs`

func scanPGRun(row pgx.Row) (*RunRecord, error) {
	r, err := scanPGRunRow(row)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// scanPGRunRow returns what it could read of a malformed row with the error.
func scanPGRunRow(row pgx.Row) (*RunRecord, error) {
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
	if errors.Is(err, pgx.ErrNoRows) {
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
		return &r, err
	}
	r.Inputs = inputs
	return &r, nil
}

func (p *PostgresStore) GetRunByID(ctx context.Context, id string) (*RunRecord, error) {
	return scanPGRun(p.pool.QueryRow(ctx, pgSelectRunSQL+` WHERE id = $1`, id))
}

func (p *PostgresStore) GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error) {
	return scanPGRun(p.pool.QueryRow(ctx, pgSelectRunSQL+` WHERE idempotency_key = $1`, key))
}

func (p *PostgresStore) ListRuns(ctx context.Context, limit int) ([]RunRecord, error) {
	return p.listRuns(ctx, "", nil, limit)
}

func (p *PostgresStore) listRuns(ctx context.Context, where string, args []any, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, fmt.Sprintf("%s%s ORDER BY created_at DESC LIMIT $%d", pgSelectRunSQL, where, len(args)+1), append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RunRecord
	for rows.Next() {
		r, err := scanPGRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) CountRunsSince(ctx context.Context, actionName, sinceUTC string) (int, error) {
	var n int
	var err error
	if actionName == "" {
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE created_at >= $1 AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, sinceUTC).Scan(&n)
	} else if len(actionName) > 0 && actionName[len(actionName)-1] == '*' {
		prefix := actionName[:len(actionName)-1]
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE left(action_name, length($1)) = $1 AND created_at >= $2 AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, prefix, sinceUTC).Scan(&n)
	} else {
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE action_name = $1 AND created_at >= $2 AND state NOT IN ('PENDING', 'RETRYABLE_CONFLICT', 'FAILED')`, actionName, sinceUTC).Scan(&n)
	}
	return n, err
}

func (p *PostgresStore) CountOpenUncertain(ctx context.Context, actionName string) (int, error) {
	var n int
	var err error
	if actionName == "" {
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN'`).Scan(&n)
	} else if len(actionName) > 0 && actionName[len(actionName)-1] == '*' {
		prefix := actionName[:len(actionName)-1]
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND left(action_name, length($1)) = $1`, prefix).Scan(&n)
	} else {
		err = p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND action_name = $1`, actionName).Scan(&n)
	}
	return n, err
}

func (p *PostgresStore) AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return proof.Event{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Row-level lock on parent Run serializes concurrent event-chain appends across containers.
	var lockID string
	if err := tx.QueryRow(ctx, `SELECT id FROM runs WHERE id = $1 FOR UPDATE`, ev.RunID).Scan(&lockID); err != nil {
		return proof.Event{}, err
	}
	signed, err := pgAppendEvent(ctx, tx, id, ev)
	if err != nil {
		return proof.Event{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return proof.Event{}, err
	}
	return signed, nil
}

func (p *PostgresStore) Reconcile(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) error {
	if err := checkReconciled(r); err != nil {
		return err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
UPDATE runs SET state = 'RECONCILED',
    reconciliation_disposition = $1, reconciliation_reason = $2, reconciliation_actor = $3,
    reconciled_at = $4, updated_at = $5
WHERE id = $6 AND state = 'UNCERTAIN'`,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return errors.New("run no longer uncertain")
	}
	if _, err := pgAppendEvent(ctx, tx, id, ev); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) AutoReconcile(ctx context.Context, id *proof.Identity, r RunRecord, probeEv, reconcileEv proof.Event) (bool, error) {
	if err := checkReconciled(r); err != nil {
		return false, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, `
UPDATE runs SET state = 'RECONCILED',
    reconciliation_disposition = $1, reconciliation_reason = $2, reconciliation_actor = $3,
    reconciled_at = $4, updated_at = $5
WHERE id = $6 AND state = 'UNCERTAIN' AND dispatch_generation = $7`,
		r.ReconciliationDisposition, r.ReconciliationReason, r.ReconciliationActor, r.ReconciledAt, r.UpdatedAt, r.ID, r.DispatchGeneration,
	)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() != 1 {
		return false, nil
	}
	if _, err := pgAppendEvent(ctx, tx, id, probeEv); err != nil {
		return false, err
	}
	if _, err := pgAppendEvent(ctx, tx, id, reconcileEv); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func (p *PostgresStore) ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error) {
	owner := fmt.Sprintf("pid-%d", dispatchPID)
	leaseExp := time.Now().UTC().Add(60 * time.Second).Format(time.RFC3339Nano)
	_, claimed, err := p.ClaimAbsentRetryLease(ctx, id, runID, owner, leaseExp, updatedAt, maxRetries, probeEv)
	return claimed, err
}

func (p *PostgresStore) ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, runID, ownerID, leaseExpiresAt, updatedAt string, maxRetries int, probeEv proof.Event) (int64, bool, error) {
	if err := ValidateRunTransition(StateUncertain, StateDispatched); err != nil {
		return 0, false, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var gen int64
	err = tx.QueryRow(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = $1,
    dispatch_owner = $2,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = $3,
    retry_count = retry_count + 1,
    error_summary = '',
    updated_at = $4
WHERE id = $5 AND state = 'UNCERTAIN' AND retry_count < $6
RETURNING dispatch_generation`,
		os.Getpid(), ownerID, leaseExpiresAt, updatedAt, runID, maxRetries,
	).Scan(&gen)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if _, err := pgAppendEvent(ctx, tx, id, probeEv); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, false, err
	}
	return gen, true, nil
}

func pgAppendEvent(ctx context.Context, tx pgx.Tx, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	var lastSeq int
	var lastHash string
	err := tx.QueryRow(ctx,
		`SELECT seq, event_hash FROM events WHERE run_id = $1 ORDER BY seq DESC LIMIT 1`,
		ev.RunID,
	).Scan(&lastSeq, &lastHash)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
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

	_, err = tx.Exec(ctx, `
INSERT INTO events (
	run_id, seq, schema_version, action_name, idempotency_key, event_type,
	timestamp_utc, actor, summary, details_json, key_id,
	previous_event_hash, event_hash, signature
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		signed.RunID, signed.Seq, signed.SchemaVersion, signed.ActionName, signed.IdempotencyKey, signed.EventType,
		signed.TimestampUTC, signed.Actor, signed.Summary, detailsJSON, signed.KeyID,
		signed.PreviousEventHash, signed.EventHash, signed.Signature,
	)
	return signed, err
}

func (p *PostgresStore) ListEvents(ctx context.Context, runID string) ([]proof.Event, error) {
	rows, err := p.pool.Query(ctx, `
SELECT seq, schema_version, run_id, action_name, idempotency_key, event_type,
       timestamp_utc, actor, summary, details_json, key_id,
       previous_event_hash, event_hash, signature
FROM events WHERE run_id = $1 ORDER BY seq ASC`, runID)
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
		d, err := decodeEventDetails(detailsJSON)
		if err != nil {
			return nil, err
		}
		ev.Details = d
		events = append(events, ev)
	}
	return events, rows.Err()
}

func (p *PostgresStore) LatestEventID(ctx context.Context) (int64, error) {
	var id int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(id), 0) FROM events`).Scan(&id)
	return id, err
}

func (p *PostgresStore) ListEventsSince(ctx context.Context, afterID int64, limit int) ([]StoredEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := p.pool.Query(ctx, `
SELECT e.id, r.state, r.tenant_id, e.seq, e.schema_version, e.run_id, e.action_name, e.idempotency_key,
       e.event_type, e.timestamp_utc, e.actor, e.summary, e.details_json, e.key_id,
       e.previous_event_hash, e.event_hash, e.signature
FROM events e
JOIN runs r ON r.id = e.run_id
WHERE e.id > $1
ORDER BY e.id ASC
LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []StoredEvent
	for rows.Next() {
		var se StoredEvent
		var detailsJSON string
		if err := rows.Scan(
			&se.ID, &se.RunState, &se.TenantID,
			&se.Event.Seq, &se.Event.SchemaVersion, &se.Event.RunID, &se.Event.ActionName, &se.Event.IdempotencyKey,
			&se.Event.EventType, &se.Event.TimestampUTC, &se.Event.Actor, &se.Event.Summary, &detailsJSON, &se.Event.KeyID,
			&se.Event.PreviousEventHash, &se.Event.EventHash, &se.Event.Signature,
		); err != nil {
			return nil, err
		}
		if detailsJSON != "" && detailsJSON != "{}" && detailsJSON != "null" {
			var d map[string]any
			if err := json.Unmarshal([]byte(detailsJSON), &d); err != nil {
				return nil, err
			}
			se.Event.Details = d
		}
		out = append(out, se)
	}
	return out, rows.Err()
}

// Ping reads at most one row.
func (p *PostgresStore) Ping(ctx context.Context) error {
	var any bool
	return p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM runs)`).Scan(&any)
}

func (p *PostgresStore) CheckHealth(ctx context.Context) (*HealthReport, error) {
	rep := &HealthReport{JournalMode: "postgres-mvcc", QuickCheck: "ok"}
	if err := p.pool.Ping(ctx); err != nil {
		return nil, err
	}
	if err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM runs`).Scan(&rep.RunCount); err != nil {
		return nil, err
	}
	if err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM events`).Scan(&rep.EventCount); err != nil {
		return nil, err
	}
	return rep, nil
}
