package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	ErrIncarnationConflict = errors.New("workload incarnation conflict")
	ErrChallengeInvalid    = errors.New("enrollment challenge invalid, expired, or consumed")
)

// WorkloadEnrollmentRow represents a server-enforced workload enrollment with
// explicit identity profile ("software_dpop" vs "attested_incarnation") and
// monotonic incarnation fencing.
type WorkloadEnrollmentRow struct {
	WorkloadID           string
	Profile              string // "software_dpop" | "attested_incarnation"
	BootID               string
	JKT                  string
	Incarnation          uint64
	AuthorityIncarnation uint64
	Revoked              bool
	UpdatedAt            string
}

// EnrollmentChallengeRow represents a single-use server-issued attestation challenge.
type EnrollmentChallengeRow struct {
	ChallengeID string
	WorkloadID  string
	Nonce       string
	ExpiresAt   string
	Consumed    bool
	CreatedAt   string
}

// Stage2Store extends SQLite (*Store) and PostgreSQL (*PostgresStore) with
// v6 workload attestation, incarnation fencing, and principal revocation tables.
type Stage2Store interface {
	CreateEnrollmentChallenge(ctx context.Context, row EnrollmentChallengeRow) error
	ConsumeEnrollmentChallenge(ctx context.Context, challengeID, workloadID, nowUTC string) (EnrollmentChallengeRow, error)
	UpsertWorkloadEnrollment(ctx context.Context, row WorkloadEnrollmentRow, expectedIncarnation uint64) (WorkloadEnrollmentRow, error)
	GetWorkloadEnrollment(ctx context.Context, workloadID string) (*WorkloadEnrollmentRow, bool, error)
	RevokeWorkload(ctx context.Context, workloadID, nowUTC string) error
	RevokePrincipal(ctx context.Context, principal, reason, nowUTC string) error
	IsPrincipalRevoked(ctx context.Context, principal string) (string, bool, error)
}

var _ Stage2Store = (*Store)(nil)
var _ Stage2Store = (*PostgresStore)(nil)

// Stage2SQLiteMigrationsSQL returns migration v6 DDL for SQLite.
func Stage2SQLiteMigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'`,
		`ALTER TABLE runs ADD COLUMN principal_id TEXT NOT NULL DEFAULT ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_tenant_principal_key ON runs(tenant_id, principal_id, idempotency_key);`,
		`CREATE TABLE IF NOT EXISTS workload_enrollments (
			workload_id TEXT PRIMARY KEY,
			profile TEXT NOT NULL DEFAULT 'software_dpop',
			boot_id TEXT NOT NULL,
			jkt TEXT NOT NULL,
			incarnation BIGINT NOT NULL DEFAULT 1,
			authority_incarnation BIGINT NOT NULL DEFAULT 1,
			revoked INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS enrollment_challenges (
			challenge_id TEXT PRIMARY KEY,
			workload_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			consumed INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_enrollment_challenges_expires ON enrollment_challenges(expires_at);`,
		`CREATE TABLE IF NOT EXISTS revoked_principals (
			principal TEXT PRIMARY KEY,
			reason TEXT NOT NULL DEFAULT '',
			revoked_at TEXT NOT NULL
		);`,
	}
}

// Stage2PostgresMigrationsSQL returns migration v6 DDL for PostgreSQL.
func Stage2PostgresMigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default'`,
		`ALTER TABLE runs ADD COLUMN IF NOT EXISTS principal_id TEXT NOT NULL DEFAULT ''`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_runs_tenant_principal_key ON runs(tenant_id, principal_id, idempotency_key);`,
		`CREATE TABLE IF NOT EXISTS workload_enrollments (
			workload_id TEXT PRIMARY KEY,
			profile TEXT NOT NULL DEFAULT 'software_dpop',
			boot_id TEXT NOT NULL,
			jkt TEXT NOT NULL,
			incarnation BIGINT NOT NULL DEFAULT 1,
			authority_incarnation BIGINT NOT NULL DEFAULT 1,
			revoked INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS enrollment_challenges (
			challenge_id TEXT PRIMARY KEY,
			workload_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			consumed INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_enrollment_challenges_expires ON enrollment_challenges(expires_at);`,
		`CREATE TABLE IF NOT EXISTS revoked_principals (
			principal TEXT PRIMARY KEY,
			reason TEXT NOT NULL DEFAULT '',
			revoked_at TEXT NOT NULL
		);`,
	}
}

// ---------- SQLite Stage2Store implementation ----------

func (s *Store) CreateEnrollmentChallenge(ctx context.Context, row EnrollmentChallengeRow) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO enrollment_challenges (challenge_id, workload_id, nonce, expires_at, consumed, created_at)
			VALUES (?, ?, ?, ?, 0, ?)`,
			row.ChallengeID, row.WorkloadID, row.Nonce, row.ExpiresAt, row.CreatedAt,
		)
		return err
	})
}

func (s *Store) ConsumeEnrollmentChallenge(ctx context.Context, challengeID, workloadID, nowUTC string) (EnrollmentChallengeRow, error) {
	nowTime, err := time.Parse(time.RFC3339Nano, nowUTC)
	if err != nil {
		return EnrollmentChallengeRow{}, ErrChallengeInvalid
	}
	var out EnrollmentChallengeRow
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var consumed int
		err := conn.QueryRowContext(ctx, `
			SELECT challenge_id, workload_id, nonce, expires_at, consumed, created_at
			FROM enrollment_challenges WHERE challenge_id = ?`, challengeID).Scan(
			&out.ChallengeID, &out.WorkloadID, &out.Nonce, &out.ExpiresAt, &consumed, &out.CreatedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrChallengeInvalid
		}
		if err != nil {
			return err
		}
		exp, parseErr := time.Parse(time.RFC3339Nano, out.ExpiresAt)
		if consumed != 0 || out.WorkloadID != workloadID || parseErr != nil || !exp.After(nowTime) {
			return ErrChallengeInvalid
		}
		if _, err := conn.ExecContext(ctx, `UPDATE enrollment_challenges SET consumed = 1 WHERE challenge_id = ?`, challengeID); err != nil {
			return err
		}
		out.Consumed = true
		return nil
	})
	return out, err
}

func (s *Store) UpsertWorkloadEnrollment(ctx context.Context, row WorkloadEnrollmentRow, expectedIncarnation uint64) (WorkloadEnrollmentRow, error) {
	var out WorkloadEnrollmentRow
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var curInc uint64
		err := conn.QueryRowContext(ctx, `SELECT incarnation FROM workload_enrollments WHERE workload_id = ?`, row.WorkloadID).Scan(&curInc)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if expectedIncarnation != 0 {
				return ErrIncarnationConflict
			}
			row.Incarnation = 1
			if row.AuthorityIncarnation == 0 {
				row.AuthorityIncarnation = 1
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO workload_enrollments (workload_id, profile, boot_id, jkt, incarnation, authority_incarnation, revoked, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
				row.WorkloadID, row.Profile, row.BootID, row.JKT, row.Incarnation, row.AuthorityIncarnation, row.UpdatedAt,
			); err != nil {
				return err
			}
			out = row
			return nil
		case err != nil:
			return err
		default:
			if expectedIncarnation != curInc {
				return ErrIncarnationConflict
			}
			row.Incarnation = curInc + 1
			if row.AuthorityIncarnation == 0 {
				row.AuthorityIncarnation = 1
			}
			if _, err := conn.ExecContext(ctx, `
				UPDATE workload_enrollments
				SET profile = ?, boot_id = ?, jkt = ?, incarnation = ?, authority_incarnation = ?, revoked = 0, updated_at = ?
				WHERE workload_id = ? AND incarnation = ?`,
				row.Profile, row.BootID, row.JKT, row.Incarnation, row.AuthorityIncarnation, row.UpdatedAt, row.WorkloadID, curInc,
			); err != nil {
				return err
			}
			out = row
			return nil
		}
	})
	return out, err
}

func (s *Store) GetWorkloadEnrollment(ctx context.Context, workloadID string) (*WorkloadEnrollmentRow, bool, error) {
	var out *WorkloadEnrollmentRow
	var exists bool
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		var r WorkloadEnrollmentRow
		var rev int
		err := s.db.QueryRowContext(ctx, `
			SELECT workload_id, profile, boot_id, jkt, incarnation, authority_incarnation, revoked, updated_at
			FROM workload_enrollments WHERE workload_id = ?`, workloadID).Scan(
			&r.WorkloadID, &r.Profile, &r.BootID, &r.JKT, &r.Incarnation, &r.AuthorityIncarnation, &rev, &r.UpdatedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		r.Revoked = rev != 0
		out = &r
		exists = true
		return nil
	})
	return out, exists, err
}

func (s *Store) RevokeWorkload(ctx context.Context, workloadID, nowUTC string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE workload_enrollments SET revoked = 1, updated_at = ? WHERE workload_id = ?`, nowUTC, workloadID)
		return err
	})
}

func (s *Store) RevokePrincipal(ctx context.Context, principal, reason, nowUTC string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO revoked_principals (principal, reason, revoked_at)
			VALUES (?, ?, ?)
			ON CONFLICT(principal) DO UPDATE SET reason = excluded.reason, revoked_at = excluded.revoked_at`,
			principal, reason, nowUTC,
		); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `UPDATE workload_enrollments SET revoked = 1, updated_at = ? WHERE workload_id = ?`, nowUTC, principal)
		return err
	})
}

func (s *Store) IsPrincipalRevoked(ctx context.Context, principal string) (string, bool, error) {
	if principal == "" {
		return "", false, nil
	}
	var reason string
	var revoked bool
	err := retryBusy(ctx, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		err := s.db.QueryRowContext(ctx, `SELECT reason FROM revoked_principals WHERE principal = ?`, principal).Scan(&reason)
		if errors.Is(err, sql.ErrNoRows) {
			revoked = false
			return nil
		}
		if err != nil {
			return err
		}
		revoked = true
		return nil
	})
	return reason, revoked, err
}

// ---------- PostgreSQL Stage2Store implementation ----------

func (p *PostgresStore) CreateEnrollmentChallenge(ctx context.Context, row EnrollmentChallengeRow) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO enrollment_challenges (challenge_id, workload_id, nonce, expires_at, consumed, created_at)
		VALUES ($1,$2,$3,$4,0,$5)`,
		row.ChallengeID, row.WorkloadID, row.Nonce, row.ExpiresAt, row.CreatedAt,
	)
	return err
}

func (p *PostgresStore) ConsumeEnrollmentChallenge(ctx context.Context, challengeID, workloadID, nowUTC string) (EnrollmentChallengeRow, error) {
	nowTime, err := time.Parse(time.RFC3339Nano, nowUTC)
	if err != nil {
		return EnrollmentChallengeRow{}, ErrChallengeInvalid
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return EnrollmentChallengeRow{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var out EnrollmentChallengeRow
	var consumed int
	err = tx.QueryRow(ctx, `
		SELECT challenge_id, workload_id, nonce, expires_at, consumed, created_at
		FROM enrollment_challenges WHERE challenge_id = $1 FOR UPDATE`, challengeID).Scan(
		&out.ChallengeID, &out.WorkloadID, &out.Nonce, &out.ExpiresAt, &consumed, &out.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnrollmentChallengeRow{}, ErrChallengeInvalid
	}
	if err != nil {
		return EnrollmentChallengeRow{}, err
	}
	exp, parseErr := time.Parse(time.RFC3339Nano, out.ExpiresAt)
	if consumed != 0 || out.WorkloadID != workloadID || parseErr != nil || !exp.After(nowTime) {
		return EnrollmentChallengeRow{}, ErrChallengeInvalid
	}
	if _, err := tx.Exec(ctx, `UPDATE enrollment_challenges SET consumed = 1 WHERE challenge_id = $1`, challengeID); err != nil {
		return EnrollmentChallengeRow{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return EnrollmentChallengeRow{}, err
	}
	out.Consumed = true
	return out, nil
}

func (p *PostgresStore) UpsertWorkloadEnrollment(ctx context.Context, row WorkloadEnrollmentRow, expectedIncarnation uint64) (WorkloadEnrollmentRow, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return WorkloadEnrollmentRow{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var curInc uint64
	err = tx.QueryRow(ctx, `SELECT incarnation FROM workload_enrollments WHERE workload_id = $1 FOR UPDATE`, row.WorkloadID).Scan(&curInc)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if expectedIncarnation != 0 {
			return WorkloadEnrollmentRow{}, ErrIncarnationConflict
		}
		row.Incarnation = 1
		if row.AuthorityIncarnation == 0 {
			row.AuthorityIncarnation = 1
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO workload_enrollments (workload_id, profile, boot_id, jkt, incarnation, authority_incarnation, revoked, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,0,$7)`,
			row.WorkloadID, row.Profile, row.BootID, row.JKT, row.Incarnation, row.AuthorityIncarnation, row.UpdatedAt,
		); err != nil {
			return WorkloadEnrollmentRow{}, err
		}
	case err != nil:
		return WorkloadEnrollmentRow{}, err
	default:
		if expectedIncarnation != curInc {
			return WorkloadEnrollmentRow{}, ErrIncarnationConflict
		}
		row.Incarnation = curInc + 1
		if row.AuthorityIncarnation == 0 {
			row.AuthorityIncarnation = 1
		}
		if _, err := tx.Exec(ctx, `
			UPDATE workload_enrollments
			SET profile = $1, boot_id = $2, jkt = $3, incarnation = $4, authority_incarnation = $5, revoked = 0, updated_at = $6
			WHERE workload_id = $7 AND incarnation = $8`,
			row.Profile, row.BootID, row.JKT, row.Incarnation, row.AuthorityIncarnation, row.UpdatedAt, row.WorkloadID, curInc,
		); err != nil {
			return WorkloadEnrollmentRow{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return WorkloadEnrollmentRow{}, err
	}
	return row, nil
}

func (p *PostgresStore) GetWorkloadEnrollment(ctx context.Context, workloadID string) (*WorkloadEnrollmentRow, bool, error) {
	var r WorkloadEnrollmentRow
	var rev int
	err := p.pool.QueryRow(ctx, `
		SELECT workload_id, profile, boot_id, jkt, incarnation, authority_incarnation, revoked, updated_at
		FROM workload_enrollments WHERE workload_id = $1`, workloadID).Scan(
		&r.WorkloadID, &r.Profile, &r.BootID, &r.JKT, &r.Incarnation, &r.AuthorityIncarnation, &rev, &r.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	r.Revoked = rev != 0
	return &r, true, nil
}

func (p *PostgresStore) RevokeWorkload(ctx context.Context, workloadID, nowUTC string) error {
	_, err := p.pool.Exec(ctx, `UPDATE workload_enrollments SET revoked = 1, updated_at = $1 WHERE workload_id = $2`, nowUTC, workloadID)
	return err
}

func (p *PostgresStore) RevokePrincipal(ctx context.Context, principal, reason, nowUTC string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO revoked_principals (principal, reason, revoked_at)
		VALUES ($1,$2,$3)
		ON CONFLICT(principal) DO UPDATE SET reason = EXCLUDED.reason, revoked_at = EXCLUDED.revoked_at`,
		principal, reason, nowUTC,
	); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE workload_enrollments SET revoked = 1, updated_at = $1 WHERE workload_id = $2`, nowUTC, principal); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) IsPrincipalRevoked(ctx context.Context, principal string) (string, bool, error) {
	if principal == "" {
		return "", false, nil
	}
	var reason string
	err := p.pool.QueryRow(ctx, `SELECT reason FROM revoked_principals WHERE principal = $1`, principal).Scan(&reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return reason, true, nil
}
