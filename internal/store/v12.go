package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"
)

// fixedTimeLayout writes every instant in UTC with nine fraction digits, so
// that text order is time order. RFC3339Nano drops trailing zeros, and then
// "05Z" sorts after "05.3Z".
const fixedTimeLayout = "2006-01-02T15:04:05.000000000Z"

// fixedTime rewrites an RFC 3339 instant to the form that SQL compares.
func fixedTime(s string) (string, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return "", fmt.Errorf("store: not an RFC 3339 time: %w", err)
	}
	return t.UTC().Format(fixedTimeLayout), nil
}

// fixedTimeOrEmpty allows "", which means that no expiry applies.
func fixedTimeOrEmpty(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	return fixedTime(s)
}

// fixedTimes rewrites several instants at once.
func fixedTimes(ts ...*string) error {
	for _, t := range ts {
		v, err := fixedTime(*t)
		if err != nil {
			return err
		}
		*t = v
	}
	return nil
}

// comparedTimes are the columns that SQL compares with an instant.
var comparedTimes = [][2]string{
	{"dpop_jti_replay", "expires_at"},
	{"capability_leases", "expires_at"},
	{"memory_entries", "expires_at"},
	{"webhook_outbox", "expires_at"},
	{"webhook_outbox", "next_attempt_at"},
}

// v12Statements is migration v12: fixed-width times, the claim of an outbox
// row, and an index over the few runs that recovery looks at. offsetTimes is
// the UPDATE for a time written with an offset, which each database converts
// in its own way.
func v12Statements(addColumn, offsetTimes string) []string {
	var out []string
	for _, c := range comparedTimes {
		out = append(out, fmt.Sprintf(`UPDATE %[1]s SET %[2]s = CASE WHEN %[2]s LIKE '%%.%%'
			THEN substr(substr(%[2]s, 1, 20) || rtrim(substr(%[2]s, 21), 'Z') || '000000000', 1, 29) || 'Z'
			ELSE substr(%[2]s, 1, 19) || '.000000000Z' END
			WHERE %[2]s LIKE '____-__-__T__:__:__%%Z'`, c[0], c[1]))
		out = append(out, fmt.Sprintf(offsetTimes, c[0], c[1]))
	}
	return append(out,
		`ALTER TABLE webhook_outbox ADD COLUMN `+addColumn+`claim_token TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE webhook_outbox ADD COLUMN `+addColumn+`claim_until TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_runs_open ON runs(id) WHERE state IN ('PENDING', 'DISPATCHED')`,
	)
}

// V12SQLiteMigrationsSQL returns the SQLite statements of migration v12. SQLite
// reads a time only to the millisecond, so the fraction is copied as text.
func V12SQLiteMigrationsSQL() []string {
	return v12Statements("", `UPDATE %[1]s SET %[2]s = strftime('%%Y-%%m-%%dT%%H:%%M:%%S', substr(%[2]s, 1, 19) || substr(%[2]s, -6)) || '.' ||
			CASE WHEN %[2]s LIKE '%%.%%' THEN substr(substr(%[2]s, 21, length(%[2]s) - 26) || '000000000', 1, 9) ELSE '000000000' END || 'Z'
		WHERE %[2]s LIKE '____-__-__T__:__:__%%' AND %[2]s GLOB '*[+-][0-9][0-9]:[0-9][0-9]'
			AND strftime('%%s', substr(%[2]s, 1, 19) || substr(%[2]s, -6)) IS NOT NULL`)
}

// V12PostgresMigrationsSQL returns the PostgreSQL statements of migration v12.
func V12PostgresMigrationsSQL() []string {
	return v12Statements("IF NOT EXISTS ", `UPDATE %[1]s
		SET %[2]s = to_char(%[2]s::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '000Z'
		WHERE %[2]s ~ '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?[+-]\d\d:\d\d$'`)
}

// ---------- Open runs ----------

// openRunStates are the states that recovery looks at. The partial index
// idx_runs_open has the same condition.
//
// SQLite is told to use it: without statistics it prefers an index on the
// state, which cannot return the runs by ID.
const openRunsIndexed = ` INDEXED BY idx_runs_open WHERE `

const openRunStates = `state IN ('PENDING', 'DISPATCHED') AND id > `

func (s *Store) ListOpenRuns(ctx context.Context, afterID string, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	var out []RunRecord
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, selectRunSQL+openRunsIndexed+openRunStates+`? ORDER BY id LIMIT ?`, afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = out[:0]
		for rows.Next() {
			r, err := scanRunRow(rows)
			if err != nil && (r == nil || r.ID == "") {
				return err
			}
			r.Malformed = err
			out = append(out, *r)
		}
		return rows.Err()
	})
	return out, err
}

func (p *PostgresStore) ListOpenRuns(ctx context.Context, afterID string, limit int) ([]RunRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.pool.Query(ctx, pgSelectRunSQL+` WHERE `+openRunStates+`$1 ORDER BY id LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunRecord
	for rows.Next() {
		r, err := scanPGRunRow(rows)
		if err != nil && !errors.Is(err, ErrMalformedRun) {
			return nil, err
		}
		r.Malformed = err
		out = append(out, *r)
	}
	return out, rows.Err()
}

// ---------- Webhook outbox claims ----------

// ErrOutboxClaimLost means that the row is no longer held under that claim:
// another sweeper took it over, or its delivery is already recorded.
var ErrOutboxClaimLost = errors.New("store: webhook outbox claim lost")

const outboxColumns = `id, event_id, kind, url, format, chat_id, event_json,
	status, attempts, max_attempts, next_attempt_at, expires_at,
	last_error, created_at, updated_at`

func (r *OutboxRow) scanFields() []any {
	return []any{
		&r.ID, &r.EventID, &r.Kind, &r.URL, &r.Format, &r.ChatID, &r.EventJSON,
		&r.Status, &r.Attempts, &r.MaxAttempts, &r.NextAttemptAt, &r.ExpiresAt,
		&r.LastError, &r.CreatedAt, &r.UpdatedAt,
	}
}

func outboxClaimArgs(claimToken string, claimFor time.Duration, limit *int) error {
	if claimToken == "" || claimFor <= 0 {
		return errors.New("store: an outbox claim needs a token and a duration")
	}
	if *limit <= 0 {
		*limit = 32
	}
	return nil
}

func sortDue(rows []OutboxRow) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].NextAttemptAt != rows[j].NextAttemptAt {
			return rows[i].NextAttemptAt < rows[j].NextAttemptAt
		}
		return rows[i].ID < rows[j].ID
	})
}

func outboxOutcome(dead bool) string {
	if dead {
		return "dead"
	}
	return "pending"
}

func claimHeld(n int64, err error) error {
	if err == nil && n == 0 {
		return ErrOutboxClaimLost
	}
	return err
}

// ClaimDueWebhookOutbox claims rows in one write transaction. The end of a
// claim is on this host's clock, which every process with this file shares.
func (s *Store) ClaimDueWebhookOutbox(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	return s.claimOutbox(ctx, `<>`, nowUTC, claimToken, claimFor, limit)
}

// ClaimDueCallbacks implements RelationalStore.
func (s *Store) ClaimDueCallbacks(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	return s.claimOutbox(ctx, `=`, nowUTC, claimToken, claimFor, limit)
}

// claimOutbox claims the rows whose format is, or is not, CallbackFormat.
func (s *Store) claimOutbox(ctx context.Context, is, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	if err := errors.Join(outboxClaimArgs(claimToken, claimFor, &limit), fixedTimes(&nowUTC)); err != nil {
		return nil, err
	}
	var out []OutboxRow
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		clock := time.Now().UTC()
		rows, err := conn.QueryContext(ctx, `
			UPDATE webhook_outbox SET claim_token = ?, claim_until = ?
			WHERE id IN (
				SELECT id FROM webhook_outbox
				WHERE status = 'pending' AND format `+is+` '`+CallbackFormat+`' AND next_attempt_at <= ? AND expires_at > ? AND claim_until <= ?
				ORDER BY next_attempt_at, id LIMIT ?)
			RETURNING `+outboxColumns,
			claimToken, clock.Add(claimFor).Format(fixedTimeLayout), nowUTC, nowUTC, clock.Format(fixedTimeLayout), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r OutboxRow
			if err := rows.Scan(r.scanFields()...); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	sortDue(out)
	return out, nil
}

func (s *Store) MarkWebhookOutboxDelivered(ctx context.Context, id, claimToken, nowUTC string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE webhook_outbox SET status = 'delivered', last_error = '', claim_token = '', claim_until = '', updated_at = ?
			WHERE id = ? AND claim_token = ? AND claim_token <> '' AND status = 'pending'`, nowUTC, id, claimToken)
		if err != nil {
			return err
		}
		return claimHeld(res.RowsAffected())
	})
}

func (s *Store) RecordWebhookOutboxFailure(ctx context.Context, id, claimToken, nextAttemptAtUTC, lastError, nowUTC string, dead bool) error {
	if err := fixedTimes(&nextAttemptAtUTC); err != nil {
		return err
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE webhook_outbox
			SET status = ?, attempts = attempts + 1, next_attempt_at = ?, last_error = ?, claim_token = '', claim_until = '', updated_at = ?
			WHERE id = ? AND claim_token = ? AND claim_token <> '' AND status = 'pending'`,
			outboxOutcome(dead), nextAttemptAtUTC, lastError, nowUTC, id, claimToken)
		if err != nil {
			return err
		}
		return claimHeld(res.RowsAffected())
	})
}

// pruneOutbox implements PruneWebhookOutbox. The rows that are lost go first and are
// returned by their own DELETE, so two sweepers never report the same one.
func pruneOutbox(ctx context.Context, tx shadowTx, nowUTC string) (int64, []OutboxRow, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, nil, err
	}
	var lost []OutboxRow
	if err := tx.query(ctx, `DELETE FROM webhook_outbox WHERE expires_at <= $1 AND status = 'pending' RETURNING `+outboxColumns, func(scan func(...any) error) error {
		var r OutboxRow
		if err := scan(r.scanFields()...); err != nil {
			return err
		}
		lost = append(lost, r)
		return nil
	}, nowUTC); err != nil {
		return 0, nil, err
	}
	n, err := tx.exec(ctx, `DELETE FROM webhook_outbox WHERE expires_at <= $1`, nowUTC)
	return n + int64(len(lost)), lost, err
}

// PruneWebhookOutbox implements RelationalStore.
func (s *Store) PruneWebhookOutbox(ctx context.Context, nowUTC string) (deleted int64, lost []OutboxRow, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) error {
		deleted, lost, err = pruneOutbox(ctx, tx, nowUTC)
		return err
	})
	return deleted, lost, err
}

// PruneWebhookOutbox implements RelationalStore on PostgreSQL.
func (p *PostgresStore) PruneWebhookOutbox(ctx context.Context, nowUTC string) (deleted int64, lost []OutboxRow, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) error {
		deleted, lost, err = pruneOutbox(ctx, tx, nowUTC)
		return err
	})
	return deleted, lost, err
}

// pgFixedTime is fixedTimeLayout on the clock of the database, so sweepers on
// hosts whose clocks differ agree on when a claim ends.
const pgFixedTime = `to_char(%s AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US') || '000Z'`

// ClaimDueWebhookOutbox skips the rows that another sweeper is claiming at
// this moment, so two sweepers neither wait for each other nor share a row.
func (p *PostgresStore) ClaimDueWebhookOutbox(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	return p.claimOutbox(ctx, `<>`, nowUTC, claimToken, claimFor, limit)
}

// ClaimDueCallbacks implements RelationalStore.
func (p *PostgresStore) ClaimDueCallbacks(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	return p.claimOutbox(ctx, `=`, nowUTC, claimToken, claimFor, limit)
}

// claimOutbox claims the rows whose format is, or is not, CallbackFormat.
func (p *PostgresStore) claimOutbox(ctx context.Context, is, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error) {
	if err := errors.Join(outboxClaimArgs(claimToken, claimFor, &limit), fixedTimes(&nowUTC)); err != nil {
		return nil, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(ctx, tx)
	rows, err := tx.Query(ctx, `
		WITH due AS MATERIALIZED (
			SELECT id AS due_id FROM webhook_outbox
			WHERE status = 'pending' AND format `+is+` '`+CallbackFormat+`' AND next_attempt_at <= $1 AND expires_at > $1
			  AND claim_until <= `+fmt.Sprintf(pgFixedTime, `clock_timestamp()`)+`
			ORDER BY next_attempt_at, id LIMIT $2
			FOR UPDATE SKIP LOCKED)
		UPDATE webhook_outbox SET claim_token = $3,
			claim_until = `+fmt.Sprintf(pgFixedTime, `(clock_timestamp() + $4::bigint * interval '1 microsecond')`)+`
		FROM due WHERE id = due_id
		RETURNING `+outboxColumns, nowUTC, limit, claimToken, claimFor.Microseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		if err := rows.Scan(r.scanFields()...); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	sortDue(out)
	return out, nil
}

func (p *PostgresStore) MarkWebhookOutboxDelivered(ctx context.Context, id, claimToken, nowUTC string) error {
	tag, err := p.pool.Exec(ctx, `
		UPDATE webhook_outbox SET status = 'delivered', last_error = '', claim_token = '', claim_until = '', updated_at = $1
		WHERE id = $2 AND claim_token = $3 AND claim_token <> '' AND status = 'pending'`, nowUTC, id, claimToken)
	return claimHeld(tag.RowsAffected(), err)
}

func (p *PostgresStore) RecordWebhookOutboxFailure(ctx context.Context, id, claimToken, nextAttemptAtUTC, lastError, nowUTC string, dead bool) error {
	if err := fixedTimes(&nextAttemptAtUTC); err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `
		UPDATE webhook_outbox
		SET status = $1, attempts = attempts + 1, next_attempt_at = $2, last_error = $3, claim_token = '', claim_until = '', updated_at = $4
		WHERE id = $5 AND claim_token = $6 AND claim_token <> '' AND status = 'pending'`,
		outboxOutcome(dead), nextAttemptAtUTC, lastError, nowUTC, id, claimToken)
	return claimHeld(tag.RowsAffected(), err)
}
