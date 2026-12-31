package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/proof"
)

// A claim and the decision to undo a saga exclude each other. Whoever undoes a
// saga reads the runs of its steps and closes their operation keys, and whoever
// claims a run reads whether its key is closed. Both reads would be out of date
// if the two transactions could interleave (write skew), so both take the lock of
// the key first: SQLite has one writer at a time, and PostgreSQL has an advisory
// lock, which the claims share.

// closedKeys is the namespace of the operation keys that are closed: no run that
// has one is dispatched any more.
const closedKeys = "closed_operation_keys"

// ErrKeyClosed means that a run may not be sent, because the saga that it is a
// step of is being undone or was.
var ErrKeyClosed = errors.New("store: the operation key is closed: the saga of this call is being undone")

// ClaimRequest is everything that a dispatch claim depends on.
type ClaimRequest struct {
	RunID string
	From  string // the state in which the run must be
	Owner string
	// Lasts is how long the lease lasts, from the claim on and by the clock of the
	// store.
	Lasts time.Duration
	// Clock is the clock of the caller. Only SQLite uses it.
	Clock     time.Time
	UpdatedAt string
	Limits    []CircuitLimit
	Attempt   Attempt
	// Events are the evidence that the run may be sent. They are stored with the
	// claim or not at all.
	Events []proof.Event

	expiresAt string // of ClaimDispatchLease, whose caller names the time itself
}

// grant counts the times of a claim from now. A claim without a duration would be over
// as soon as it is made, so it is refused.
func (c ClaimRequest) grant(ctx context.Context, tx shadowTx) (g Grant, err error) {
	if c.expiresAt != "" {
		return Grant{ExpiresAt: c.expiresAt}, nil
	}
	if c.Lasts <= 0 {
		return g, fmt.Errorf("store: the claim of run %s needs to last for some time", c.RunID)
	}
	now, err := tx.now(ctx, c.Clock)
	if err != nil {
		return g, err
	}
	g.ExpiresAt = now.Add(c.Lasts).Format(time.RFC3339Nano)
	if c.Attempt.Lasts > 0 {
		g.DeadlineAt = now.Add(c.Attempt.Lasts).Format(time.RFC3339Nano)
	}
	return g, nil
}

func (c ClaimRequest) check() error {
	if err := checkTransitionEvents(c.RunID, c.Events); err != nil {
		return err
	}
	return ValidateRunTransition(c.From, StateDispatched)
}

// RunView reads runs inside the transaction of UpdateKVWithRuns. Until that ends,
// no run that was read, and no other one with a key that was asked for, can be
// claimed.
type RunView interface {
	RunByID(ctx context.Context, id string) (*RunRecord, error)
	RunByKey(ctx context.Context, key string) (*RunRecord, error)
	// CloseKey ends the dispatch of runs that have this operation key. by says
	// for what.
	CloseKey(ctx context.Context, key, by string) error
}

// ClaimDispatchLease implements Backend.
func (s *Store) ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits ...CircuitLimit) (int64, bool, error) {
	g, ok, err := s.ClaimWithEvents(ctx, nil, ClaimRequest{RunID: runID, From: fromState, Owner: ownerID, expiresAt: leaseExpiresAt, UpdatedAt: updatedAt, Limits: limits})
	return g.Generation, ok, err
}

// ClaimWithEvents implements Backend.
func (s *Store) ClaimWithEvents(ctx context.Context, id *proof.Identity, c ClaimRequest) (g Grant, claimed bool, err error) {
	if err := c.check(); err != nil {
		return Grant{}, false, err
	}
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		claimed = false
		var state string
		if err := conn.QueryRowContext(ctx, `SELECT state FROM runs WHERE id = ?`, c.RunID).Scan(&state); errors.Is(err, sql.ErrNoRows) || err == nil && state != c.From {
			return nil
		} else if err != nil {
			return err
		}
		if err := sqliteKeyOpen(ctx, conn, c.RunID); err != nil {
			return err
		}
		own := 0
		if c.From == StateUncertain { // counted already
			own = 1
		}
		if err := checkCircuit(ctx, sqliteShadowTx{conn}, c.Limits, own); err != nil {
			return err
		}
		if g, err = c.grant(ctx, sqliteShadowTx{conn}); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = ?,
    dispatch_host = ?,
    dispatch_owner = ?,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = ?,
    updated_at = ?,
    attempt_deadline_at = ?,
    heartbeat_timeout_ms = ?,
    last_heartbeat_at = ''
WHERE id = ? AND state = ?`,
			os.Getpid(), ProcessSpace(), c.Owner, g.ExpiresAt, c.UpdatedAt, g.DeadlineAt, c.Attempt.heartbeatMS(), c.RunID, c.From,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return nil
		}
		if err := conn.QueryRowContext(ctx, `SELECT dispatch_generation FROM runs WHERE id = ?`, c.RunID).Scan(&g.Generation); err != nil {
			return err
		}
		for _, ev := range c.Events {
			if _, err := appendEvent(ctx, conn, id, ev); err != nil {
				return err
			}
		}
		claimed = true
		return nil
	})
	if err != nil || !claimed {
		return Grant{}, false, err
	}
	return g, true, nil
}

const keyClosedSQL = `SELECT COUNT(*) FROM kv_state WHERE namespace = '` + closedKeys + `' AND key = (SELECT idempotency_key FROM runs WHERE id = $1)`

func sqliteKeyOpen(ctx context.Context, conn *sql.Conn, runID string) error {
	return keyOpen(runID, func(n *int) error {
		return conn.QueryRowContext(ctx, dollarParam.ReplaceAllString(keyClosedSQL, "?$1"), runID).Scan(n)
	})
}

func keyOpen(runID string, count func(*int) error) error {
	var n int
	if err := count(&n); err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("%w: run %s", ErrKeyClosed, runID)
	}
	return nil
}

// ClaimDispatchLease implements Backend on PostgreSQL.
func (p *PostgresStore) ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits ...CircuitLimit) (int64, bool, error) {
	g, ok, err := p.ClaimWithEvents(ctx, nil, ClaimRequest{RunID: runID, From: fromState, Owner: ownerID, expiresAt: leaseExpiresAt, UpdatedAt: updatedAt, Limits: limits})
	return g.Generation, ok, err
}

// ClaimWithEvents implements Backend on PostgreSQL.
func (p *PostgresStore) ClaimWithEvents(ctx context.Context, id *proof.Identity, c ClaimRequest) (g Grant, claimed bool, err error) {
	if err := c.check(); err != nil {
		return Grant{}, false, err
	}
	tx, err := p.beginClaim(ctx, c.RunID)
	if err != nil {
		return Grant{}, false, err
	}
	defer rollback(ctx, tx)
	for _, lock := range circuitLocks(c.Limits) {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lock); err != nil {
			return Grant{}, false, err
		}
	}
	// After the locks, which can take a while.
	if g, err = c.grant(ctx, pgShadowTx{tx}); err != nil {
		return Grant{}, false, err
	}
	err = tx.QueryRow(ctx, `
UPDATE runs
SET state = 'DISPATCHED',
    dispatch_pid = $8,
    dispatch_host = $9,
    dispatch_owner = $1,
    dispatch_generation = dispatch_generation + 1,
    lease_expires_at = $2,
    updated_at = $3,
    attempt_deadline_at = $6,
    heartbeat_timeout_ms = $7,
    last_heartbeat_at = ''
WHERE id = $4 AND state = $5
RETURNING dispatch_generation`,
		c.Owner, g.ExpiresAt, c.UpdatedAt, c.RunID, c.From, g.DeadlineAt, c.Attempt.heartbeatMS(), os.Getpid(), ProcessSpace(),
	).Scan(&g.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return Grant{}, false, nil
	}
	if err != nil {
		return Grant{}, false, err
	}
	// The run itself is DISPATCHED now, so it is left out of the count.
	if err := checkCircuit(ctx, pgShadowTx{tx}, c.Limits, 1); err != nil {
		return Grant{}, false, err
	}
	for _, ev := range c.Events {
		if _, err := pgAppendEvent(ctx, tx, id, ev); err != nil {
			return Grant{}, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Grant{}, false, err
	}
	return g, true, nil
}

// pgLockKey is the transaction's lock of an operation key. READ COMMITTED: what
// is read after it includes what the last holder committed.
const (
	pgLockKey        = `SELECT pg_advisory_xact_lock(hashtext('` + closedKeys + `'), hashtext($1))`
	pgTryLockRunsKey = `SELECT pg_try_advisory_xact_lock(hashtext('` + closedKeys + `'), hashtext(idempotency_key)) FROM runs WHERE id = $1`
	pgShareRunsKey   = `SELECT pg_advisory_xact_lock_shared(hashtext('` + closedKeys + `'), hashtext(idempotency_key)) FROM runs WHERE id = $1`
)

// beginClaim begins the transaction of a claim and makes sure that the key of the
// run stays open until it ends. The lock comes before every other one: whoever
// undoes a saga waits for it while it holds other keys.
func (p *PostgresStore) beginClaim(ctx context.Context, runID string) (pgx.Tx, error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, pgShareRunsKey, runID); err == nil {
		err = keyOpen(runID, func(n *int) error { return tx.QueryRow(ctx, keyClosedSQL, runID).Scan(n) })
	}
	if err != nil {
		rollback(ctx, tx)
		return nil, err
	}
	return tx, nil
}

type sqliteRunView struct {
	conn *sql.Conn
	now  string
}

func (v sqliteRunView) RunByID(ctx context.Context, id string) (*RunRecord, error) {
	run, err := scanRun(v.conn.QueryRowContext(ctx, selectRunSQL+` WHERE id = ?`, id))
	return orPruned(ctx, sqliteShadowTx{v.conn}, prunedByID, id, run, err)
}

func (v sqliteRunView) RunByKey(ctx context.Context, key string) (*RunRecord, error) {
	run, err := scanRun(v.conn.QueryRowContext(ctx, selectRunSQL+` WHERE idempotency_key = ?`, key))
	return orPruned(ctx, sqliteShadowTx{v.conn}, prunedByKey, key, run, err)
}

func (v sqliteRunView) CloseKey(ctx context.Context, key, by string) error {
	_, err := sqliteShadowTx{v.conn}.exec(ctx, closeKeySQL, key, by, v.now)
	return err
}

const closeKeySQL = `INSERT INTO kv_state (namespace, key, value_json, updated_at) VALUES ('` + closedKeys + `', $1, $2, $3)
	ON CONFLICT (namespace, key) DO NOTHING`

type pgRunView struct {
	tx  pgx.Tx
	now string
}

func (v pgRunView) RunByID(ctx context.Context, id string) (*RunRecord, error) {
	r, err := scanPGRun(v.tx.QueryRow(ctx, pgSelectRunSQL+` WHERE id = $1`, id))
	if r, err = orPruned(ctx, pgShadowTx{v.tx}, prunedByID, id, r, err); err != nil {
		return nil, err
	}
	// Its key never changes, and its state counts only once the key is locked.
	return v.RunByKey(ctx, r.IdempotencyKey)
}

func (v pgRunView) RunByKey(ctx context.Context, key string) (*RunRecord, error) {
	if _, err := v.tx.Exec(ctx, pgLockKey, key); err != nil {
		return nil, err
	}
	run, err := scanPGRun(v.tx.QueryRow(ctx, pgSelectRunSQL+` WHERE idempotency_key = $1`, key))
	return orPruned(ctx, pgShadowTx{v.tx}, prunedByKey, key, run, err)
}

func (v pgRunView) CloseKey(ctx context.Context, key, by string) error {
	if _, err := v.tx.Exec(ctx, pgLockKey, key); err != nil {
		return err
	}
	_, err := v.tx.Exec(ctx, closeKeySQL, key, by, v.now)
	return err
}
