package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/proof"
)

// Migration v15: what was spent of a dispatch claim. A claim (owner and
// generation) says who may send the call of a run; runs.dispatch_spent says that
// it was sent, or is about to be. Each generation is spent once, whichever
// process asks and however often it was restarted in between.

// V15MigrationsSQL returns the statements of migration v15, the same for both
// databases. The generations of runs that exist count as spent: the version
// before did not record it, so nothing may send them again.
func V15MigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN dispatch_spent BIGINT NOT NULL DEFAULT 0`,
		`UPDATE runs SET dispatch_spent = dispatch_generation WHERE dispatch_spent < dispatch_generation`,
	}
}

// AuthorityLease is the row of leader_leases that numbers the lives of a store.
const AuthorityLease = "authority"

var (
	// ErrClaimSpent means that the claim was used before. Somebody may be sending
	// the call, so whoever gets this error must not settle the run.
	ErrClaimSpent = errors.New("store: this dispatch claim was already used")
	// ErrClaimMismatch means that the claim is for another operation, another
	// input or another incarnation of the store than the run has now.
	ErrClaimMismatch = errors.New("store: this dispatch claim is not for the run as it is now")
)

// DispatchUse is the one use of a dispatch claim and everything that it is bound
// to.
type DispatchUse struct {
	RunID      string
	Owner      string
	Generation int64
	// Operation is the action name of the run.
	Operation string
	// Resource is the input hash of the run: what the call acts on, and how.
	Resource string
	// Incarnation is the life of the store in which the claim was made.
	Incarnation uint64
}

const (
	incarnationSQL = `SELECT COALESCE(MAX(authority_incarnation), 0) FROM leader_leases WHERE name = '` + AuthorityLease + `'`
	spendDispatch  = `UPDATE runs SET dispatch_spent = $3
		WHERE id = $1 AND state = 'DISPATCHED' AND dispatch_owner = $2 AND dispatch_generation = $3
		  AND dispatch_spent < $3 AND action_name = $4 AND input_hash = $5 AND (` + incarnationSQL + `) = $6`
	whyNotSpent = `SELECT dispatch_spent, state, dispatch_owner, dispatch_generation FROM runs WHERE id = $1`
)

// useDispatch spends u in one statement. When that changes nothing it reads, in
// the same transaction, why.
func useDispatch(ctx context.Context, write func(context.Context, func(eventTx) error) error, id *proof.Identity, u DispatchUse, evs []proof.Event) error {
	if err := checkTransitionEvents(u.RunID, evs); err != nil {
		return err
	}
	if u.RunID == "" || u.Owner == "" || u.Generation <= 0 {
		return fmt.Errorf("%w: run %q has no dispatch claim", ErrLeaseLost, u.RunID)
	}
	return write(ctx, func(tx eventTx) error {
		n, err := tx.exec(ctx, spendDispatch, u.RunID, u.Owner, u.Generation, u.Operation, u.Resource, int64(u.Incarnation))
		if err != nil {
			return err
		}
		if n == 1 {
			for _, ev := range evs {
				if err := tx.append(ctx, id, ev); err != nil {
					return err
				}
			}
			return nil
		}
		why := fmt.Errorf("%w: run %s", ErrLeaseLost, u.RunID)
		err = tx.query(ctx, whyNotSpent, func(scan func(...any) error) error {
			var spent, generation int64
			var state, owner string
			if err := scan(&spent, &state, &owner, &generation); err != nil {
				return err
			}
			switch {
			case spent >= u.Generation:
				why = fmt.Errorf("%w: run %s, generation %d", ErrClaimSpent, u.RunID, u.Generation)
			case state == StateDispatched && owner == u.Owner && generation == u.Generation:
				why = fmt.Errorf("%w: run %s", ErrClaimMismatch, u.RunID)
			}
			return nil
		}, u.RunID)
		if err != nil {
			return err
		}
		return why
	})
}

func incarnation(ctx context.Context, read shadowRunner) (uint64, error) {
	var n int64
	err := read(ctx, func(tx shadowTx) error {
		return tx.query(ctx, incarnationSQL, func(scan func(...any) error) error { return scan(&n) })
	})
	return uint64(n), err
}

// UseDispatch implements Backend.
func (s *Store) UseDispatch(ctx context.Context, id *proof.Identity, u DispatchUse, evs ...proof.Event) error {
	return useDispatch(ctx, func(ctx context.Context, fn func(eventTx) error) error {
		return s.withImmediateTx(ctx, func(conn *sql.Conn) error { return fn(sqliteEventTx{sqliteShadowTx{conn}, conn}) })
	}, id, u, evs)
}

type sqliteEventTx struct {
	sqliteShadowTx
	conn *sql.Conn
}

func (t sqliteEventTx) append(ctx context.Context, id *proof.Identity, ev proof.Event) error {
	_, err := appendEvent(ctx, t.conn, id, ev)
	return err
}

type pgEventTx struct {
	pgShadowTx
	tx pgx.Tx
}

func (t pgEventTx) append(ctx context.Context, id *proof.Identity, ev proof.Event) error {
	_, err := pgAppendEvent(ctx, t.tx, id, ev)
	return err
}

// Incarnation implements Backend.
func (s *Store) Incarnation(ctx context.Context) (n uint64, err error) {
	err = retryBusy(ctx, func() error {
		n, err = incarnation(ctx, s.shadowRead)
		return err
	})
	return n, err
}

// UseDispatch implements Backend on PostgreSQL.
func (p *PostgresStore) UseDispatch(ctx context.Context, id *proof.Identity, u DispatchUse, evs ...proof.Event) error {
	return useDispatch(ctx, func(ctx context.Context, fn func(eventTx) error) error {
		return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error { return fn(pgEventTx{pgShadowTx{tx}, tx}) })
	}, id, u, evs)
}

// Incarnation implements Backend on PostgreSQL.
func (p *PostgresStore) Incarnation(ctx context.Context) (uint64, error) {
	return incarnation(ctx, p.shadowRead)
}
