package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A leader that was paused, or cut off from the database for a while, can go on
// with its work after another one took over. Its own clock and its context
// cannot rule that out. So the writes of a sweep carry the leadership, and each
// transaction checks it in the database: the epoch is still that of this leader,
// and stays so until the transaction ends.

type leadershipKey struct{}

// WithLeadership returns a context whose writes to a store fail with
// ErrLeadershipLost once somebody else leads.
func WithLeadership(ctx context.Context, l Leadership) context.Context {
	return context.WithValue(ctx, leadershipKey{}, l)
}

// WithoutLeadership ends that. It is for what a claim of its own protects in the
// database: whoever holds the claim of a call that was sent has to record the
// outcome, whoever leads by then.
func WithoutLeadership(ctx context.Context) context.Context {
	if _, led := ctx.Value(leadershipKey{}).(Leadership); !led {
		return ctx
	}
	return context.WithValue(ctx, leadershipKey{}, nil)
}

// checkLeadership is the first statement of a transaction that writes. lock keeps
// a successor from taking over before the transaction ends. A backend without
// tables of its own has its leaders in kv_state.
func checkLeadership(ctx context.Context, tx shadowTx, lock string) error {
	l, led := ctx.Value(leadershipKey{}).(Leadership)
	if !led {
		return nil
	}
	var now Leadership
	found := false
	if err := tx.query(ctx, `SELECT owner, epoch FROM leader_leases WHERE name = $1`+lock, func(scan func(...any) error) error {
		found = true
		return scan(&now.Owner, &now.Epoch)
	}, l.Name); err != nil {
		return err
	}
	if !found {
		if err := tx.query(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2`+lock, func(scan func(...any) error) error {
			var raw string
			if err := scan(&raw); err != nil {
				return err
			}
			return json.Unmarshal([]byte(raw), &now)
		}, leaderNamespace, l.Name); err != nil {
			return err
		}
	}
	if l.Owner == "" || now.Owner != l.Owner || now.Epoch != l.Epoch {
		return fmt.Errorf("%w: a write under epoch %d, and the epoch is %d", ErrLeadershipLost, l.Epoch, now.Epoch)
	}
	return nil
}

// fencedPool is the connection pool of PostgresStore. Every write goes through
// Begin, BeginTx or Exec, and these check the leadership. Query and QueryRow are
// for reading. Each method uses the connections that are for its context.
type fencedPool struct {
	*pgxpool.Pool
	operators *pgxpool.Pool // nil when all share Pool
}

func (p fencedPool) Query(ctx context.Context, q string, args ...any) (pgx.Rows, error) {
	return p.of(ctx).Query(ctx, q, args...)
}

func (p fencedPool) QueryRow(ctx context.Context, q string, args ...any) pgx.Row {
	return p.of(ctx).QueryRow(ctx, q, args...)
}

func (p fencedPool) Ping(ctx context.Context) error { return p.of(ctx).Ping(ctx) }

func (p fencedPool) Close() {
	p.Pool.Close()
	if p.operators != nil {
		p.operators.Close()
	}
}

func (p fencedPool) Begin(ctx context.Context) (pgx.Tx, error) {
	return p.BeginTx(ctx, pgx.TxOptions{})
}

func (p fencedPool) BeginTx(ctx context.Context, o pgx.TxOptions) (pgx.Tx, error) {
	tx, err := p.of(ctx).BeginTx(ctx, o)
	if err != nil || o.AccessMode == pgx.ReadOnly {
		return tx, err
	}
	if err := checkLeadership(ctx, pgShadowTx{tx}, ` FOR SHARE`); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return nil, err
	}
	return tx, nil
}

func (p fencedPool) Exec(ctx context.Context, q string, args ...any) (tag pgconn.CommandTag, err error) {
	if _, led := ctx.Value(leadershipKey{}).(Leadership); !led {
		return p.of(ctx).Exec(ctx, q, args...)
	}
	err = pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		tag, err = tx.Exec(ctx, q, args...)
		return err
	})
	return tag, err
}
