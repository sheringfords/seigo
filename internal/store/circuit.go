package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/model"
)

// CircuitLimit is a circuit breaker's limit that a claim enforces.
type CircuitLimit = model.CircuitLimit

// ErrCircuitFull means that a claim would have let more runs than a
// CircuitLimit allows end UNCERTAIN.
var ErrCircuitFull = errors.New("store: circuit breaker limit reached")

// A run in DISPATCHED can still end UNCERTAIN, so that state is its
// reservation. ClaimDispatchLease counts and takes it in one transaction, and
// it ends with the state: a crash leaves nothing to clean up.
const (
	unsettledSQL = `SELECT COALESCE(SUM(uncertain + dispatched), 0) FROM run_counts`
	uncertainSQL = `SELECT COALESCE(SUM(uncertain), 0) FROM run_counts`
)

// scopeSQL returns the condition for scope, with $1 as its only parameter.
func scopeSQL(scope string) (cond string, args []any) {
	if scope == "" {
		return "", nil
	}
	if prefix, ok := strings.CutSuffix(scope, "*"); ok {
		return " WHERE substr(action_name, 1, length($1)) = $1", []any{prefix}
	}
	return " WHERE action_name = $1", []any{scope}
}

// checkCircuit refuses a claim that would pass one of limits. own is how many of
// the counted runs are the claimed one.
func checkCircuit(ctx context.Context, tx shadowTx, limits []CircuitLimit, own int) error {
	for _, l := range limits {
		if l.Max <= 0 {
			continue
		}
		n, err := countScope(ctx, tx, unsettledSQL, l.Scope)
		if err != nil {
			return err
		}
		if n -= own; n >= l.Max {
			return fmt.Errorf("%w: %d runs are UNCERTAIN or in flight (limit=%d)", ErrCircuitFull, n, l.Max)
		}
	}
	return nil
}

func countScope(ctx context.Context, tx shadowTx, q, scope string) (n int, err error) {
	cond, args := scopeSQL(scope)
	err = tx.query(ctx, q+cond, func(scan func(...any) error) error { return scan(&n) }, args...)
	return n, err
}

// CountOpenUncertain counts the runs of a scope (see CircuitLimit) that are
// UNCERTAIN.
func (s *Store) CountOpenUncertain(ctx context.Context, scope string) (n int, err error) {
	err = retryBusy(ctx, func() error {
		n, err = countScope(ctx, sqliteShadowTx{s.rdb}, uncertainSQL, scope)
		return err
	})
	return n, err
}

// CountOpenUncertain implements Backend on PostgreSQL.
func (p *PostgresStore) CountOpenUncertain(ctx context.Context, scope string) (n int, err error) {
	err = p.shadowRead(ctx, func(tx shadowTx) error {
		n, err = countScope(ctx, tx, uncertainSQL, scope)
		return err
	})
	return n, err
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
