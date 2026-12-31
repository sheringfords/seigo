package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Pruning deletes runs whose events are in an epoch bundle outside of the store (package
// archive). The caller has verified the bundle and compared it with the anchor. What the
// store knows better is decided here, in the transaction that deletes: whether the run is
// over, for how long, whether something still needs it, and whether its events are the
// ones in the bundle.

// MinPruneAge is the shortest time for which a run stays after its end.
const MinPruneAge = 24 * time.Hour

// pruneBatch is how many runs one transaction deletes. Other writers wait for it.
const pruneBatch = 50

// PruneRun names a run in a bundle. Events and Root say how many events it has there and
// the hash of the last one, which fixes all of them.
type PruneRun struct {
	ID     string
	Events int
	Root   string
}

// PruneHold finds runs that are needed by an entry of kv_state. Needs returns their IDs
// or operation keys. An entry that cannot be read stops the prune.
type PruneHold struct {
	Namespace string
	Needs     func(key string, value []byte) (idsOrKeys []string, err error)
}

// PruneRequest says what to delete and what to keep.
type PruneRequest struct {
	Runs []PruneRun
	// Scope is the event log that the bundle was made from. It must be the present one.
	Scope string
	// Bundle is the digest of the bundle.
	Bundle string
	// Ends has the hash of the last event of each epoch in the bundle.
	Ends map[string]bool
	// MinAge is for how long a run must have been over, and at least MinPruneAge.
	MinAge time.Duration
	Holds  []PruneHold
	Now    time.Time // only SQLite uses it
	// DryRun deletes nothing.
	DryRun bool
}

// PruneResult says what became of the runs of a PruneRequest.
type PruneResult struct {
	Pruned, Events int
	// Gone counts runs that an earlier prune deleted.
	Gone int
	// Kept has the reason for each run that stays.
	Kept map[string]string
}

// Pruner is implemented by both backends.
type Pruner interface {
	// PruneRuns deletes the runs of a bundle that nothing needs any more. After an
	// error, or a crash, some of them are deleted and all others are as they were: the
	// same request again does the rest.
	PruneRuns(ctx context.Context, r PruneRequest) (PruneResult, error)
	// ListEndedRuns returns runs that are over and were last changed before a time, by
	// ID, beginning after afterID.
	ListEndedRuns(ctx context.Context, before time.Time, afterID string, limit int) ([]RunRecord, error)
}

var (
	_ Pruner = (*Store)(nil)
	_ Pruner = (*PostgresStore)(nil)
)

// ErrPruneRequest refuses a request that could delete what is still needed.
var ErrPruneRequest = errors.New("store: this prune is not possible")

func (r PruneRequest) check() error {
	switch {
	case r.MinAge < MinPruneAge:
		return fmt.Errorf("%w: a run stays for at least %s after its end", ErrPruneRequest, MinPruneAge)
	case len(r.Bundle) != 64 || r.Scope == "":
		return fmt.Errorf("%w: it does not name its bundle and its log", ErrPruneRequest)
	}
	return nil
}

// PruneRuns implements Pruner.
func (s *Store) PruneRuns(ctx context.Context, r PruneRequest) (PruneResult, error) {
	return pruneRuns(ctx, r, "", s.shadowWrite)
}

// PruneRuns implements Pruner on PostgreSQL.
func (p *PostgresStore) PruneRuns(ctx context.Context, r PruneRequest) (PruneResult, error) {
	return pruneRuns(ctx, r, forUpdate, func(ctx context.Context, fn func(shadowTx) error) error {
		// READ COMMITTED: what is read after a lock includes what its last holder
		// committed.
		return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(pg pgx.Tx) error {
			// The log does not change its name before this ends.
			if _, err := pg.Exec(ctx, pgLockKV, epochNamespace, epochStateKey); err != nil {
				return err
			}
			return fn(pgShadowTx{pg})
		})
	})
}

func pruneRuns(ctx context.Context, r PruneRequest, lock string, write shadowRunner) (PruneResult, error) {
	total := PruneResult{Kept: map[string]string{}}
	if err := r.check(); err != nil {
		return total, err
	}
	for start := 0; start < len(r.Runs); start += pruneBatch {
		batch := r.Runs[start:min(start+pruneBatch, len(r.Runs))]
		var res PruneResult
		if err := write(ctx, func(tx shadowTx) error {
			res = PruneResult{Kept: map[string]string{}}
			busy, err := lockForPrune(ctx, tx, lock, batch)
			if err != nil {
				return err
			}
			// Only now, so that it has what the last holders of the locks committed.
			p, err := newPrune(ctx, tx, r)
			if err != nil {
				return err
			}
			for _, run := range batch {
				if busy[run.ID] {
					res.Kept[run.ID] = "a saga or a call uses its key right now"
					continue
				}
				if err := p.one(ctx, tx, lock, run, &res); err != nil {
					return fmt.Errorf("prune run %s: %w", run.ID, err)
				}
			}
			return nil
		}); err != nil {
			return total, err
		}
		total.Pruned, total.Events, total.Gone = total.Pruned+res.Pruned, total.Events+res.Events, total.Gone+res.Gone
		for id, why := range res.Kept {
			total.Kept[id] = why
		}
	}
	return total, nil
}

// lockForPrune takes the locks of the operation keys of runs until the transaction ends.
// Whoever writes a reference to a run, such as a step of a saga, reads the run under the
// same lock and in the transaction of the reference (RunView). So the prune sees the
// reference, or the other one sees that the run was pruned. A lock that somebody holds is
// not waited for, because they can wait for one of ours. On SQLite one transaction writes
// at a time, and there is no lock to take.
func lockForPrune(ctx context.Context, tx shadowTx, lock string, runs []PruneRun) (busy map[string]bool, err error) {
	busy = map[string]bool{}
	if lock == "" {
		return busy, nil
	}
	for _, run := range runs {
		if err := tx.query(ctx, pgTryLockRunsKey, func(scan func(...any) error) error {
			free := false
			err := scan(&free)
			busy[run.ID] = !free
			return err
		}, run.ID); err != nil {
			return nil, fmt.Errorf("lock the key of run %s: %w", run.ID, err)
		}
	}
	return busy, nil
}

// prune is one transaction of PruneRuns, with what holds runs back.
type prune struct {
	PruneRequest
	now    time.Time
	needed map[string]string // ID or key of a run to the entry that needs it
	sinks  map[string]sinkState
}

func newPrune(ctx context.Context, tx shadowTx, r PruneRequest) (*prune, error) {
	p := &prune{PruneRequest: r, needed: map[string]string{}, sinks: map[string]sinkState{}}
	var err error
	if p.now, err = tx.now(ctx, r.Now); err != nil {
		return nil, err
	}
	entries := func(namespace string, each func(key string, value []byte) error) error {
		return tx.query(ctx, `SELECT key, value_json FROM kv_state WHERE namespace = $1`, func(scan func(...any) error) error {
			var key, value string
			if err := scan(&key, &value); err != nil {
				return err
			}
			if err := each(key, []byte(value)); err != nil {
				return fmt.Errorf("read %s %q: %w", namespace, key, err)
			}
			return nil
		}, namespace)
	}
	var log epochState
	if err := tx.query(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2`, func(scan func(...any) error) error {
		var raw string
		if err := scan(&raw); err != nil {
			return err
		}
		return json.Unmarshal([]byte(raw), &log)
	}, epochNamespace, epochStateKey); err != nil {
		return nil, err
	}
	if log.Scope != r.Scope {
		return nil, fmt.Errorf("%w: the bundle is from the log %q, and the store has the log %q; export it again", ErrPruneRequest, r.Scope, log.Scope)
	}
	for _, h := range r.Holds {
		if err := entries(h.Namespace, func(key string, value []byte) error {
			refs, err := h.Needs(key, value)
			for _, ref := range refs {
				p.needed[ref] = strings.TrimSuffix(h.Namespace, "s") + " " + key
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return p, entries(sinkNamespace, func(key string, value []byte) error {
		var st sinkState
		err := json.Unmarshal(value, &st)
		p.sinks[key] = st
		return err
	})
}

// one deletes a run or says why it stays.
func (p *prune) one(ctx context.Context, tx shadowTx, lock string, run PruneRun, res *PruneResult) error {
	var r RunRecord
	if err := tx.query(ctx, `SELECT id, idempotency_key, tenant_id, principal_id, action_name, input_hash, state, reconciliation_disposition,
			lease_expires_at, created_at, updated_at FROM runs WHERE id = $1`+lock, func(scan func(...any) error) error {
		return scan(&r.ID, &r.IdempotencyKey, &r.TenantID, &r.PrincipalID, &r.ActionName, &r.InputHash, &r.State, &r.ReconciliationDisposition,
			&r.LeaseExpiresAt, &r.CreatedAt, &r.UpdatedAt)
	}, run.ID); err != nil {
		return err
	}
	if r.ID == "" {
		_, err := orPruned(ctx, tx, prunedByID, run.ID, nil, ErrNotFound)
		switch {
		case errors.Is(err, ErrRunPruned):
			res.Gone++
			return nil
		case errors.Is(err, ErrNotFound):
			res.Kept[run.ID] = "it is not in this store"
			return nil
		}
		return err
	}
	ends, why, err := p.keep(ctx, tx, run, r)
	if err != nil {
		return err
	}
	if why != "" {
		res.Kept[run.ID] = why
		return nil
	}
	res.Pruned, res.Events = res.Pruned+1, res.Events+run.Events
	if p.DryRun {
		return nil
	}
	at := p.now.UTC().Format(time.RFC3339Nano)
	for _, hash := range ends {
		if _, err := tx.exec(ctx, `INSERT INTO kv_state (namespace, key, value_json, updated_at) VALUES ($1, $2, $3, $4) ON CONFLICT (namespace, key) DO NOTHING`,
			prunedEnds, hash, `"`+p.Bundle+`"`, at); err != nil {
			return err
		}
	}
	if _, err := tx.exec(ctx, `INSERT INTO pruned_runs (run_id, idempotency_key, tenant_id, principal_id, action_name, input_hash, state, reconciliation_disposition,
			effect_digest, created_at, updated_at, root_hash, bundle, pruned_at)
		SELECT id, idempotency_key, tenant_id, principal_id, action_name, input_hash, state, reconciliation_disposition,
			COALESCE((SELECT digest FROM run_effect_identities WHERE run_id = runs.id), ''), created_at, updated_at, $2, $3, $4 FROM runs WHERE id = $1`,
		run.ID, run.Root, p.Bundle, at); err != nil {
		return err
	}
	if _, err := tx.exec(ctx, `DELETE FROM events WHERE run_id = $1`, run.ID); err != nil {
		return err
	}
	_, err = tx.exec(ctx, `DELETE FROM runs WHERE id = $1`, run.ID) // and what belongs to it alone
	return err
}

// keep returns why a run must stay, or "". ends are those of its events that a cursor of
// the event log can point to.
func (p *prune) keep(ctx context.Context, tx shadowTx, run PruneRun, r RunRecord) (ends []string, why string, err error) {
	if !IsTerminal(r.State) {
		return nil, "it is " + r.State, nil
	}
	if r.LeaseExpiresAt != "" && before(p.now, r.LeaseExpiresAt) {
		return nil, "its lease is not over", nil
	}
	ended, err := time.Parse(time.RFC3339Nano, r.UpdatedAt)
	if err != nil {
		return nil, "the time of its end cannot be read", nil
	}
	if p.now.Sub(ended) < p.MinAge {
		return nil, "it ended less than " + p.MinAge.String() + " ago", nil
	}
	for _, ref := range []string{r.ID, r.IdempotencyKey} {
		if by := p.needed[ref]; by != "" {
			return nil, by + " needs it", nil
		}
	}
	// A session reads the runs of its own calls, which are younger than the session. One
	// that begins now is younger than every run that could be pruned.
	var waits, shadows int
	if err := tx.query(ctx, `SELECT (SELECT COUNT(*) FROM run_awakeables WHERE run_id = $1 AND state = 'armed'),
			(SELECT COUNT(*) FROM shadow_sessions WHERE tenant_id = $2 AND created_at <= $3 AND (live = 1 OR state = 'PROMOTING'))`,
		func(scan func(...any) error) error { return scan(&waits, &shadows) }, r.ID, r.TenantID, r.CreatedAt); err != nil {
		return nil, "", err
	}
	if waits > 0 {
		return nil, "somebody waits for it", nil
	}
	if shadows > 0 {
		return nil, "a shadow session from before it is open", nil
	}
	count, last, late := 0, "", ""
	if err := tx.query(ctx, `SELECT `+eventXID(tx)+`, id, event_hash FROM events WHERE run_id = $1 ORDER BY seq`, func(scan func(...any) error) error {
		var c EventCursor
		if err := scan(&c.XID, &c.ID, &last); err != nil {
			return err
		}
		count++
		end := p.Ends[last]
		for name, at := range p.sinks {
			if (EventCursor{at.XID, at.ID}).Before(c) {
				late = name
			}
			end = end || at.Hash == last
		}
		if end {
			ends = append(ends, last)
		}
		return nil
	}, r.ID); err != nil {
		return nil, "", err
	}
	if count != run.Events || last != run.Root {
		return nil, "its events are not those of the bundle", nil
	}
	if late != "" {
		return nil, "the audit sink " + late + " does not have all of its events", nil
	}
	return ends, "", nil
}

func eventXID(tx shadowTx) string {
	if _, pg := tx.(pgShadowTx); pg {
		return "xid"
	}
	return "0"
}

// prunedEnds is the namespace of events that were pruned and that a cursor of the log can
// point to. The value is the digest of the bundle that has the event.
const prunedEnds = "pruned_epoch_ends"

const listEndedRuns = ` WHERE state IN ('REPORTED_SUCCESS', 'VERIFIED', 'FAILED', 'RECONCILED') AND updated_at`

// ListEndedRuns implements Pruner.
func (s *Store) ListEndedRuns(ctx context.Context, before time.Time, afterID string, limit int) (out []RunRecord, err error) {
	err = retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, selectRunSQL+listEndedRuns+` < ? AND id > ? ORDER BY id LIMIT ?`, before.UTC().Format(time.RFC3339Nano), afterID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = overdue(rows, func() (*RunRecord, error) { return scanRunRow(rows) })
		return err
	})
	return out, err
}

// ListEndedRuns implements Pruner on PostgreSQL.
func (p *PostgresStore) ListEndedRuns(ctx context.Context, before time.Time, afterID string, limit int) ([]RunRecord, error) {
	rows, err := p.pool.Query(ctx, pgSelectRunSQL+listEndedRuns+pgBytewise+` < $1 AND id > $2 ORDER BY id LIMIT $3`, before.UTC().Format(time.RFC3339Nano), afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return overdue(rows, func() (*RunRecord, error) { return scanPGRunRow(rows) })
}
