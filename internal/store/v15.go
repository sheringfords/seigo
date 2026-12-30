package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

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
	// ErrLeaseOver means that the time of the claim was over before it was used. Nobody
	// has taken the run away yet, so its holder still can settle it.
	ErrLeaseOver = errors.New("store: the lease of this dispatch claim ended before the call was sent")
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
	// Life is the life of the store in which the claim was made.
	Life Life
	// Now is the clock of the caller. Only SQLite uses it.
	Now time.Time
}

const (
	// The life in the words of Life.String.
	lifeSQL = `SELECT COALESCE(MAX(authority_incarnation || CASE authority_nonce WHEN '' THEN '' ELSE '-' || authority_nonce END), '0')
		FROM leader_leases WHERE name = '` + AuthorityLease + `'`
	spendDispatch = `UPDATE runs SET dispatch_spent = $3
		WHERE id = $1 AND state = 'DISPATCHED' AND dispatch_owner = $2 AND dispatch_generation = $3
		  AND dispatch_spent < $3 AND action_name = $4 AND input_hash = $5 AND (` + lifeSQL + `) = $6`
	whyNotSpent = `SELECT dispatch_spent, state, dispatch_owner, dispatch_generation FROM runs WHERE id = $1`
)

// useDispatch spends u in one statement. When that changes nothing it reads, in
// the same transaction, why.
func useDispatch(ctx context.Context, write func(context.Context, func(eventTx) error) error, lock string, id *proof.Identity, u DispatchUse, evs []proof.Event) error {
	if err := checkTransitionEvents(u.RunID, evs); err != nil {
		return err
	}
	if u.RunID == "" || u.Owner == "" || u.Generation <= 0 {
		return fmt.Errorf("%w: run %q has no dispatch claim", ErrLeaseLost, u.RunID)
	}
	return write(ctx, func(tx eventTx) error {
		// The last look at the lease before the call leaves. A holder that was paused, or
		// whose clock is behind, does not know that its time is over.
		l, held, err := readLease(ctx, tx, lock, u.RunID, u.Owner, u.Generation)
		if err != nil {
			return err
		}
		now, err := tx.now(ctx, u.Now)
		if err != nil {
			return err
		}
		if held && l.spent < u.Generation && !l.lasts(now) {
			return fmt.Errorf("%w: run %s, generation %d", ErrLeaseOver, u.RunID, u.Generation)
		}
		n, err := tx.exec(ctx, spendDispatch, u.RunID, u.Owner, u.Generation, u.Operation, u.Resource, u.Life.String())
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

// UseDispatch implements Backend.
func (s *Store) UseDispatch(ctx context.Context, id *proof.Identity, u DispatchUse, evs ...proof.Event) error {
	return useDispatch(ctx, s.eventWrite, "", id, u, evs)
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

// UseDispatch implements Backend on PostgreSQL.
func (p *PostgresStore) UseDispatch(ctx context.Context, id *proof.Identity, u DispatchUse, evs ...proof.Event) error {
	return useDispatch(ctx, p.eventWrite, forUpdate, id, u, evs)
}
