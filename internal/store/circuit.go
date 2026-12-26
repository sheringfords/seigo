package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// CircuitLimit is a circuit breaker's limit on the runs whose outcome is
// unknown. Scope is an action name, a prefix ending in "*", or "" for all.
type CircuitLimit struct {
	Scope string
	Max   int
}

// ErrCircuitFull means that a claim would have let more runs than a
// CircuitLimit allows end UNCERTAIN.
var ErrCircuitFull = errors.New("store: circuit breaker limit reached")

// A run in DISPATCHED can still end UNCERTAIN, so that state is its
// reservation. ClaimDispatchLease counts and takes it in one transaction, and
// it ends with the state: a crash leaves nothing to clean up.
const unsettledSQL = `SELECT COUNT(*) FROM runs WHERE state IN ('UNCERTAIN', 'DISPATCHED')`

// scopeSQL returns the condition for scope, with $1 as its only parameter.
func scopeSQL(scope string) (cond string, args []any) {
	if scope == "" {
		return "", nil
	}
	if prefix, ok := strings.CutSuffix(scope, "*"); ok {
		return " AND substr(action_name, 1, length($1)) = $1", []any{prefix}
	}
	return " AND action_name = $1", []any{scope}
}

func checkCircuit(limits []CircuitLimit, count func(q string, args ...any) (int, error)) error {
	for _, l := range limits {
		if l.Max <= 0 {
			continue
		}
		cond, args := scopeSQL(l.Scope)
		n, err := count(unsettledSQL+cond, args...)
		if err != nil {
			return err
		}
		if n >= l.Max {
			return fmt.Errorf("%w: %d runs are UNCERTAIN or in flight (limit=%d)", ErrCircuitFull, n, l.Max)
		}
	}
	return nil
}

func sqliteCircuitCount(ctx context.Context, conn *sql.Conn) func(string, ...any) (int, error) {
	return func(q string, args ...any) (n int, err error) {
		err = conn.QueryRowContext(ctx, dollarParam.ReplaceAllString(q, "?$1"), args...).Scan(&n)
		return n, err
	}
}

// pgCircuitLock makes limited claims on PostgreSQL take turns ("seigocir").
const pgCircuitLock int64 = 0x73656967_6f636972

func (p *PostgresStore) claimWithin(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits []CircuitLimit) (gen int64, claimed bool, err error) {
	// READ COMMITTED: the counts include what the last holder of the lock
	// committed, whatever the server's default level is.
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, pgCircuitLock); err != nil {
		return 0, false, err
	}
	gen, claimed, err = pgClaimDispatch(ctx, tx, runID, fromState, ownerID, leaseExpiresAt, updatedAt)
	if err != nil || !claimed {
		return 0, false, err
	}
	// The run itself is DISPATCHED now, so it is left out of the count.
	if err := checkCircuit(limits, func(q string, args ...any) (n int, err error) {
		args = append(args, runID)
		err = tx.QueryRow(ctx, fmt.Sprintf("%s AND id <> $%d", q, len(args)), args...).Scan(&n)
		return n, err
	}); err != nil {
		return 0, false, err
	}
	return gen, true, tx.Commit(ctx)
}

// ListTenantRuns returns the most recent runs of one tenant, newest first.
func (s *Store) ListTenantRuns(ctx context.Context, tenant string, limit int) ([]RunRecord, error) {
	return s.listRuns(ctx, ` WHERE tenant_id = ?`, []any{runTenantID(tenant)}, limit)
}

// ListTenantRuns implements Backend on PostgreSQL.
func (p *PostgresStore) ListTenantRuns(ctx context.Context, tenant string, limit int) ([]RunRecord, error) {
	return p.listRuns(ctx, ` WHERE tenant_id = $1`, []any{runTenantID(tenant)}, limit)
}

func runTenantID(tenant string) string {
	if tenant = strings.TrimSpace(tenant); tenant == "" {
		return "default"
	}
	return tenant
}

// ListRunsInState returns the most recent runs in state, newest first. With an
// empty tenant it returns those of every tenant.
func (s *Store) ListRunsInState(ctx context.Context, tenant, state string, limit int) ([]RunRecord, error) {
	if tenant == "" {
		return s.listRuns(ctx, ` WHERE state = ?`, []any{state}, limit)
	}
	return s.listRuns(ctx, ` WHERE state = ? AND tenant_id = ?`, []any{state, tenant}, limit)
}

// ListRunsInState implements Backend on PostgreSQL.
func (p *PostgresStore) ListRunsInState(ctx context.Context, tenant, state string, limit int) ([]RunRecord, error) {
	if tenant == "" {
		return p.listRuns(ctx, ` WHERE state = $1`, []any{state}, limit)
	}
	return p.listRuns(ctx, ` WHERE state = $1 AND tenant_id = $2`, []any{state, tenant}, limit)
}
