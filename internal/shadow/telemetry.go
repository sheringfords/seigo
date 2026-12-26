package shadow

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// MigrationTelemetry is what PostgreSQL did for a change set in its transaction
// on the copy: the locks that it would hold in production until the commit, the
// tables that it wrote anew, and the rows that it touched. It is an observation
// for the people who decide. Nothing is allowed or refused because of it, and a
// verification does not fail when it cannot be read.
type MigrationTelemetry struct {
	// StrongestLock is the strongest lock on a relation that production has
	// already. ACCESS EXCLUSIVE also stops reads.
	StrongestLock string           `json:"strongest_lock,omitempty"`
	Locks         []RelationLock   `json:"locks,omitempty"` // strongest first
	Rewrites      []RelationChange `json:"rewrites,omitempty"`
	Rows          []RowDelta       `json:"rows,omitempty"`
	// DurationMS is how long the statements ran on the copy. The locks are held
	// at least that long.
	DurationMS int64 `json:"duration_ms"`
	// Omitted counts entries beyond the first maxTelemetry of each list.
	Omitted int `json:"omitted,omitempty"`
	// NotObserved lists what this record says nothing about.
	NotObserved []string `json:"not_observed,omitempty"`
}

// RelationChange names a relation and what it is.
type RelationChange struct {
	Relation string `json:"relation"`
	Kind     string `json:"kind"`
}

// RelationLock is the strongest lock that the transaction took on a relation.
type RelationLock struct {
	RelationChange
	Mode string `json:"mode"`
	// New is true for a relation that the changes created: nobody waits for it.
	New bool `json:"new,omitempty"`
}

// RowDelta counts the rows that were written in one table, also by a trigger
// or a cascade.
type RowDelta struct {
	Relation string `json:"relation"`
	Inserted int64  `json:"inserted"`
	Updated  int64  `json:"updated"`
	Deleted  int64  `json:"deleted"`
}

const maxTelemetry = 200

// lockModes are PostgreSQL's table locks from weak to strong. The weakest is
// left out: every look at a table takes it, Seigo's own too.
var lockModes = []string{"RowShareLock", "RowExclusiveLock", "ShareUpdateExclusiveLock", "ShareLock", "ShareRowExclusiveLock", "ExclusiveLock", "AccessExclusiveLock"}

var lockNames = map[string]string{"RowShareLock": "ROW SHARE", "RowExclusiveLock": "ROW EXCLUSIVE", "ShareUpdateExclusiveLock": "SHARE UPDATE EXCLUSIVE",
	"ShareLock": "SHARE", "ShareRowExclusiveLock": "SHARE ROW EXCLUSIVE", "ExclusiveLock": "EXCLUSIVE", "AccessExclusiveLock": "ACCESS EXCLUSIVE"}

var relationKinds = map[string]string{"r": "table", "p": "partitioned table", "v": "view", "m": "materialized view", "i": "index", "I": "partitioned index", "S": "sequence", "f": "foreign table"}

type relationFile struct{ name, kind, file string }

type rowCount struct{ inserted, updated, deleted int64 }

// watcher compares the copy before and after the changes.
type watcher struct {
	c         *dbConn
	started   time.Time
	relations map[string]relationFile // by OID
	rows      map[string]rowCount
	err       error
}

// watch starts to observe the open transaction. It returns nil for SQLite, and
// when there is nothing to watch.
func (c *dbConn) watch(ctx context.Context, changes []Change) *watcher {
	if c.dialect != "postgres" || len(changes) == 0 {
		return nil
	}
	w := &watcher{c: c}
	w.err = c.aside(ctx, func() (err error) {
		if w.relations, err = c.relationFiles(ctx); err == nil {
			w.rows, err = c.rowCounts(ctx)
		}
		return err
	})
	w.started = time.Now()
	return w
}

// done reads what happened since. The transaction must still be open, because
// its locks end with it.
func (w *watcher) done(ctx context.Context, online int) *MigrationTelemetry {
	if w == nil {
		return nil
	}
	t := &MigrationTelemetry{DurationMS: time.Since(w.started).Milliseconds()}
	if online > 0 {
		t.NotObserved = append(t.NotObserved, fmt.Sprintf("%d CONCURRENTLY statement(s) that run after the transaction", online))
	}
	var relations map[string]relationFile
	var rows map[string]rowCount
	var locks [][2]string
	counted := ""
	err := w.err
	if err == nil {
		err = w.c.aside(ctx, func() (err error) {
			if relations, err = w.c.relationFiles(ctx); err != nil {
				return err
			}
			if locks, err = w.c.relationLocks(ctx); err != nil {
				return err
			}
			if rows, err = w.c.rowCounts(ctx); err != nil {
				return err
			}
			counted, err = w.c.scalar(ctx, "SELECT current_setting('track_counts')")
			return err
		})
	}
	if err != nil { // its text could hold anything
		t.NotObserved = append(t.NotObserved, "locks, rewrites and rows: they could not be read")
		return t
	}
	t.locks(w.relations, relations, locks)
	for id, now := range relations {
		if old, ok := w.relations[id]; ok && old.file != now.file && old.file != "0" && now.file != "0" {
			t.Rewrites = append(t.Rewrites, RelationChange{now.name, relationKinds[now.kind]})
		}
	}
	slices.SortFunc(t.Rewrites, func(a, b RelationChange) int { return cmp.Compare(a.Relation, b.Relation) })
	for id, n := range rows {
		old := w.rows[id]
		if d := (RowDelta{relations[id].name, n.inserted - old.inserted, n.updated - old.updated, n.deleted - old.deleted}); d.Relation != "" && (d.Inserted != 0 || d.Updated != 0 || d.Deleted != 0) {
			t.Rows = append(t.Rows, d)
		}
	}
	slices.SortFunc(t.Rows, func(a, b RowDelta) int { return cmp.Compare(a.Relation, b.Relation) })
	if counted != "on" {
		t.NotObserved = append(t.NotObserved, "rows: track_counts is off on the server of the copy")
	}
	t.Locks, t.Omitted = firstOf(t.Locks, t.Omitted)
	t.Rewrites, t.Omitted = firstOf(t.Rewrites, t.Omitted)
	t.Rows, t.Omitted = firstOf(t.Rows, t.Omitted)
	return t
}

func firstOf[T any](list []T, omitted int) ([]T, int) {
	if len(list) <= maxTelemetry {
		return list, omitted
	}
	return list[:maxTelemetry], omitted + len(list) - maxTelemetry
}

// locks keeps the strongest lock on each relation. A relation that was dropped
// has its name from before.
func (t *MigrationTelemetry) locks(before, after map[string]relationFile, held [][2]string) {
	strongest := map[string]int{}
	for _, l := range held {
		if mode := slices.Index(lockModes, l[1]); mode >= 0 {
			if old, ok := strongest[l[0]]; !ok || mode > old {
				strongest[l[0]] = mode
			}
		}
	}
	top := -1
	ids := slices.SortedFunc(maps.Keys(strongest), func(a, b string) int {
		return cmp.Or(cmp.Compare(strongest[b], strongest[a]), cmp.Compare(a, b))
	})
	for _, id := range ids {
		rel, old := before[id]
		if now, ok := after[id]; ok {
			rel = now
		} else if !old {
			continue // the system's own, such as a TOAST table
		}
		t.Locks = append(t.Locks, RelationLock{RelationChange{rel.name, relationKinds[rel.kind]}, lockNames[lockModes[strongest[id]]], !old})
		if old {
			top = max(top, strongest[id])
		}
	}
	if top >= 0 {
		t.StrongestLock = lockNames[lockModes[top]]
	}
}

// aside runs queries in the open transaction. If one fails, the transaction
// goes on as if they had not run.
func (c *dbConn) aside(ctx context.Context, fn func() error) error {
	if err := c.exec(ctx, "SAVEPOINT seigo_aside"); err != nil {
		return err
	}
	err := fn()
	if err != nil {
		if back := c.exec(ctx, "ROLLBACK TO SAVEPOINT seigo_aside"); back != nil {
			return back
		}
	}
	if end := c.exec(ctx, "RELEASE SAVEPOINT seigo_aside"); err == nil {
		err = end
	}
	return err
}

// relationFiles reads the name and the file of every relation of the user's
// schemas. PostgreSQL writes a table anew into another file.
func (c *dbConn) relationFiles(ctx context.Context) (map[string]relationFile, error) {
	rows, err := c.conn.QueryContext(ctx, `SELECT c.oid::text, format('%I.%I', n.nspname, c.relname), c.relkind::text, coalesce(pg_relation_filenode(c.oid),0)::text
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','i','I','S','f') AND `+pgUserRelation)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]relationFile{}
	for rows.Next() {
		var id string
		var r relationFile
		if err := rows.Scan(&id, &r.name, &r.kind, &r.file); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

// relationLocks lists the table locks that this connection holds.
func (c *dbConn) relationLocks(ctx context.Context) ([][2]string, error) {
	lines, err := c.strings(ctx, `SELECT DISTINCT l.relation||' '||l.mode FROM pg_locks l WHERE l.pid=pg_backend_pid() AND l.granted AND l.locktype='relation'
		AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())`)
	if err != nil {
		return nil, err
	}
	out := make([][2]string, 0, len(lines))
	for _, l := range lines {
		id, mode, _ := strings.Cut(l, " ")
		out = append(out, [2]string{id, mode})
	}
	return out, nil
}

// rowCounts reads PostgreSQL's own counters of this connection's transaction.
func (c *dbConn) rowCounts(ctx context.Context) (map[string]rowCount, error) {
	rows, err := c.conn.QueryContext(ctx, `SELECT relid::text, n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_xact_user_tables`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]rowCount{}
	for rows.Next() {
		var id string
		var n rowCount
		if err := rows.Scan(&id, &n.inserted, &n.updated, &n.deleted); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// observed adds to the details of a signed event which copy was used and a
// digest of the telemetry, so that the record cannot be changed unseen.
func (r *Report) observed(details map[string]any) map[string]any {
	if c := r.DatabaseCopy; c != nil {
		details["database_copy"] = c.String()
	}
	if r.Migration != nil {
		if d, err := digest("seigo.shadow-telemetry.v1", r.Migration); err == nil {
			details["migration_telemetry_digest"] = d
		}
	}
	return details
}
