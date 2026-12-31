package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Migration v23: totals of capability leases, and declared effect identities.
//
// A lease row counts the money and tokens that its calls took. The limits are not
// here but in the signed lease.
//
// The identity of an effect is a digest of what the operator declared: the
// customer and the invoice, say. An agent that lost its memory sends the same
// effect with a new key and slightly other arguments. Both runs have the same
// digest, and seq says which was first.

func v23Migrations(bigint string) []string {
	return []string{
		`ALTER TABLE capability_leases ADD COLUMN used_amount TEXT NOT NULL DEFAULT '0'`,
		`ALTER TABLE capability_leases ADD COLUMN used_tokens ` + bigint + ` NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS run_effect_identities (
			run_id TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
			tenant_id TEXT NOT NULL,
			digest TEXT NOT NULL,
			seq BIGINT NOT NULL,
			registered_at TEXT NOT NULL,
			UNIQUE (tenant_id, digest, seq)
		)`,
	}
}

// EffectIdentity names the effect that a run wants to have.
type EffectIdentity struct {
	RunID, TenantID, Digest string
	Now                     time.Time
	// Window is for how long a run counts that is over or was never sent. One that
	// waits for a person, is being sent or has an unknown outcome always does.
	Window time.Duration
}

// registerEffect notes the identity of a run and returns another run with the same
// one that had, has or may still have the effect, or "".
//
// Runs with one identity register one after the other. Of two that nobody has sent
// yet, the later one gets the answer, so exactly one of them goes on.
func registerEffect(ctx context.Context, tx shadowTx, e EffectIdentity, bytewise string) (other string, err error) {
	if e.RunID == "" || e.Digest == "" || e.Window <= 0 || e.Now.IsZero() {
		return "", fmt.Errorf("store: an effect identity needs a run, a digest, a time and a window")
	}
	now, since := e.Now.UTC().Format(fixedTimeLayout), e.Now.Add(-e.Window).UTC().Format(fixedTimeLayout)
	// A run that was never sent and comes back after the window goes to the end of
	// the line: nobody who came in the meantime has waited for it.
	if _, err := tx.exec(ctx, `DELETE FROM run_effect_identities WHERE run_id = $1 AND (tenant_id <> $2 OR digest <> $3 OR registered_at`+bytewise+` < $4)`,
		e.RunID, e.TenantID, e.Digest, since); err != nil {
		return "", err
	}
	if _, err := tx.exec(ctx, `INSERT INTO run_effect_identities (run_id, tenant_id, digest, seq, registered_at)
		SELECT $1, $2, $3, COALESCE(MAX(seq), 0) + 1, $4 FROM run_effect_identities WHERE tenant_id = $2 AND digest = $3
		ON CONFLICT (run_id) DO NOTHING`, e.RunID, e.TenantID, e.Digest, now); err != nil {
		return "", err
	}
	err = tx.query(ctx, `SELECT r.id FROM run_effect_identities i
		JOIN run_effect_identities mine ON mine.run_id = $1
		JOIN runs r ON r.id = i.run_id
		WHERE i.tenant_id = $2 AND i.digest = $3 AND i.run_id <> $1 AND (
			r.state IN ('DISPATCHED', 'UNCERTAIN')
			OR (r.state IN ('REPORTED_SUCCESS', 'VERIFIED') OR (r.state = 'RECONCILED' AND r.reconciliation_disposition NOT IN ('`+DispositionFailed+`', '`+DispositionRolledBack+`')))
				AND r.updated_at`+bytewise+` >= $4
			OR i.seq < mine.seq AND (r.state = 'AWAITING_APPROVAL' OR r.state IN ('PENDING', 'RETRYABLE_CONFLICT') AND i.registered_at`+bytewise+` >= $4))
		ORDER BY i.seq LIMIT 1`, func(scan func(...any) error) error { return scan(&other) }, e.RunID, e.TenantID, e.Digest, since)
	if err != nil || other != "" {
		return other, err
	}
	return prunedEffect(ctx, tx, e, since, bytewise)
}

// RegisterEffect implements Backend.
func (s *Store) RegisterEffect(ctx context.Context, e EffectIdentity) (other string, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) (err error) {
		other, err = registerEffect(ctx, tx, e, "")
		return err
	})
	return other, err
}

// RegisterEffect implements Backend on PostgreSQL.
func (p *PostgresStore) RegisterEffect(ctx context.Context, e EffectIdentity) (other string, err error) {
	// READ COMMITTED: what is read after the lock was granted includes what its last
	// holder committed.
	err = pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(pg pgx.Tx) (err error) {
		tx := pgShadowTx{pg}
		if _, err := tx.exec(ctx, pgLockEffect, e.TenantID, e.Digest); err != nil {
			return err
		}
		other, err = registerEffect(ctx, tx, e, pgBytewise)
		return err
	})
	return other, err
}

const pgLockEffect = `SELECT pg_advisory_xact_lock(hashtext('run_effect_identities'), hashtext($1 || ':' || $2))`
