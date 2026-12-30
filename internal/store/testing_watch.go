package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// RunChange is one committed change of a run, or one effect of it at the target.
type RunChange struct {
	Run         string `json:"run"`
	State       string `json:"state,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Generation  int64  `json:"generation,omitempty"`
	Retries     int    `json:"retries,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	// Used says that the claim was used, so that its call may have been sent, and
	// Limited that the run has a total deadline.
	Used    bool `json:"used,omitempty"`
	Limited bool `json:"limited,omitempty"`
	// Effect says that the target applied the run. Only Run is set then.
	Effect bool `json:"effect,omitempty"`
}

var errNotWatched = errors.New("runs are watched only in a test binary, on a store that is not wrapped")

// WatchRuns makes the database itself keep a list of what becomes of its runs, for
// tests that compare it with spec/SeigoKernel.tla. The triggers see every change
// that is committed, whichever process or method makes it, and no other. The
// changes of one run are in their order, because each of them locks its row.
func WatchRuns(ctx context.Context, be Backend) error {
	const (
		columns = `, run_id TEXT NOT NULL, state TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', generation BIGINT NOT NULL DEFAULT 0,
	retries INTEGER NOT NULL DEFAULT 0, disposition TEXT NOT NULL DEFAULT '', spent BIGINT NOT NULL DEFAULT 0, deadline TEXT NOT NULL DEFAULT '', effect INTEGER NOT NULL DEFAULT 0);`
		insert = `INSERT INTO run_changes (run_id, state, owner, generation, retries, disposition, spent, deadline)
	VALUES (NEW.id, NEW.state, NEW.dispatch_owner, NEW.dispatch_generation, NEW.retry_count, NEW.reconciliation_disposition, NEW.dispatch_spent, NEW.total_deadline_at);`
	)
	return execWatched(ctx, be,
		`CREATE TABLE run_changes (seq INTEGER PRIMARY KEY AUTOINCREMENT`+columns+`
CREATE TRIGGER run_created AFTER INSERT ON runs BEGIN `+insert+` END;
CREATE TRIGGER run_changed AFTER UPDATE ON runs BEGIN `+insert+` END;`,
		`CREATE TABLE run_changes (seq BIGSERIAL PRIMARY KEY`+columns+`
CREATE FUNCTION run_changed() RETURNS trigger AS $$ BEGIN `+insert+` RETURN NEW; END $$ LANGUAGE plpgsql;
CREATE TRIGGER run_changed AFTER INSERT OR UPDATE ON runs FOR EACH ROW EXECUTE FUNCTION run_changed();`)
}

// NoteEffect adds to the list of WatchRuns that the target applied the run with
// this key. The target calls it before it answers.
func NoteEffect(ctx context.Context, be Backend, key string) error {
	const note = `INSERT INTO run_changes (run_id, effect) SELECT id, 1 FROM runs WHERE idempotency_key = $1`
	return execWatched(ctx, be, strings.Replace(note, "$1", "?", 1), note, key)
}

func execWatched(ctx context.Context, be Backend, sqlite, postgres string, args ...any) error {
	if !testing.Testing() {
		return errNotWatched
	}
	switch b := be.(type) {
	case *Store:
		_, err := b.db.ExecContext(ctx, sqlite, args...)
		return err
	case *PostgresStore:
		_, err := b.pool.Exec(ctx, postgres, args...)
		return err
	}
	return fmt.Errorf("%w: %T", errNotWatched, be)
}

// RunChanges returns the list of WatchRuns, oldest first.
func RunChanges(ctx context.Context, be Backend) ([]RunChange, error) {
	const query = `SELECT run_id, state, owner, generation, retries, disposition, spent, deadline, effect FROM run_changes ORDER BY seq`
	var rows interface {
		Next() bool
		Scan(...any) error
		Err() error
	}
	switch b := be.(type) {
	case *Store:
		r, err := b.db.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		defer func() { _ = r.Close() }()
		rows = r
	case *PostgresStore:
		r, err := b.pool.Query(ctx, query)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		rows = r
	default:
		return nil, fmt.Errorf("%w: %T", errNotWatched, be)
	}
	var out []RunChange
	for rows.Next() {
		var c RunChange
		var effect, spent int64
		var deadline string
		if err := rows.Scan(&c.Run, &c.State, &c.Owner, &c.Generation, &c.Retries, &c.Disposition, &spent, &deadline, &effect); err != nil {
			return nil, err
		}
		c.Used, c.Limited, c.Effect = spent > 0 && spent == c.Generation, deadline != "", effect != 0
		out = append(out, c)
	}
	return out, rows.Err()
}
