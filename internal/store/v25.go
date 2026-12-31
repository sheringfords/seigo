package store

import (
	"context"
	"errors"
	"fmt"
)

// Migration v25: runs that were pruned.
//
// PruneRuns deletes the rows of a run and its events once they are in an epoch bundle.
// It leaves one row here, which is there for good. The operation key of the run stays
// used, so the call is never sent a second time, and a new run with the same declared
// effect still finds that it is not the first.

func v25Migrations(collate string) []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS pruned_runs (
			run_id TEXT PRIMARY KEY,
			idempotency_key TEXT NOT NULL UNIQUE,
			tenant_id TEXT NOT NULL,
			principal_id TEXT NOT NULL,
			action_name TEXT NOT NULL,
			input_hash TEXT NOT NULL,
			state TEXT NOT NULL,
			reconciliation_disposition TEXT NOT NULL,
			effect_digest TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			root_hash TEXT NOT NULL,
			bundle TEXT NOT NULL,
			pruned_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_pruned_runs_effect ON pruned_runs(tenant_id, effect_digest, updated_at` + collate + `) WHERE effect_digest <> ''`,
	}
}

// ErrRunPruned means that a run is over and that its rows are in an epoch bundle. It is
// not ErrNotFound: who looks for a key must not take it for a new one.
var ErrRunPruned = errors.New("store: the run was pruned")

// PrunedError is what is left of a run that was pruned.
type PrunedError struct {
	// Run has the identity, the state and the times of the run, and nothing else.
	Run RunRecord
	// Bundle is the digest of the epoch bundle that has the run.
	Bundle   string
	PrunedAt string
}

func (e *PrunedError) Error() string {
	return fmt.Sprintf("%v: run %s ended as %s, and its events are in the epoch bundle %s", ErrRunPruned, e.Run.ID, e.Run.State, e.Bundle)
}

func (e *PrunedError) Unwrap() error { return ErrRunPruned }

// PrunedRun returns what is left of the run that err is about, or nil if err does not say
// that a run was pruned.
func PrunedRun(err error) *RunRecord {
	var p *PrunedError
	if !errors.As(err, &p) {
		return nil
	}
	run := p.Run
	return &run
}

const (
	prunedByID  = `run_id = $1`
	prunedByKey = `idempotency_key = $1`
)

// orPruned replaces ErrNotFound with a PrunedError if the run was there once. The look at
// the runs came first. A run moves from one table to the other in one transaction, so it
// is found in one of them.
func orPruned(ctx context.Context, tx shadowTx, where, idOrKey string, run *RunRecord, err error) (*RunRecord, error) {
	if !errors.Is(err, ErrNotFound) {
		return run, err
	}
	var p *PrunedError
	if qErr := tx.query(ctx, `SELECT run_id, idempotency_key, tenant_id, principal_id, action_name, input_hash, state, reconciliation_disposition,
			created_at, updated_at, bundle, pruned_at FROM pruned_runs WHERE `+where, func(scan func(...any) error) error {
		p = &PrunedError{}
		r := &p.Run
		return scan(&r.ID, &r.IdempotencyKey, &r.TenantID, &r.PrincipalID, &r.ActionName, &r.InputHash, &r.State, &r.ReconciliationDisposition,
			&r.CreatedAt, &r.UpdatedAt, &p.Bundle, &p.PrunedAt)
	}, idOrKey); qErr != nil {
		return nil, qErr
	}
	if p != nil {
		return nil, p
	}
	return nil, err
}

// checkNotPruned runs after the insert of a run, in its transaction. On PostgreSQL that
// insert waits for a prune of the same key, and only a later statement sees its result.
func checkNotPruned(ctx context.Context, tx shadowTx, key string) error {
	_, err := orPruned(ctx, tx, prunedByKey, key, nil, ErrNotFound)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// prunedEffect returns a pruned run that had this effect since a time, or "".
func prunedEffect(ctx context.Context, tx shadowTx, e EffectIdentity, since, bytewise string) (other string, err error) {
	err = tx.query(ctx, `SELECT run_id FROM pruned_runs WHERE tenant_id = $1 AND effect_digest = $2 AND effect_digest <> '' AND updated_at`+bytewise+` >= $3 AND `+hadEffect+`
		ORDER BY updated_at`+bytewise+` LIMIT 1`, func(scan func(...any) error) error { return scan(&other) }, e.TenantID, e.Digest, since)
	return other, err
}

// hadEffect is the condition on a run that is over and may have changed the target.
const hadEffect = `(state IN ('REPORTED_SUCCESS', 'VERIFIED') OR (state = 'RECONCILED' AND reconciliation_disposition NOT IN ('` + DispositionFailed + `', '` + DispositionRolledBack + `')))`
