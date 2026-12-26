package shadow

import (
	"slices"
	"strings"
	"testing"
)

// The telemetry says what PostgreSQL did, and an unreadable one stops nothing.
func TestShadowTelemetryPostgres(t *testing.T) {
	root := openCluster(t)
	ctx := t.Context()
	root.drops("DROP SCHEMA IF EXISTS tele CASCADE")
	root.run("CREATE SCHEMA tele", "CREATE TABLE tele.t (id int PRIMARY KEY, x int, y text)", "INSERT INTO tele.t SELECT g, g, 'y' FROM generate_series(1, 100) g",
		"CREATE TABLE tele.child (t_id int REFERENCES tele.t ON DELETE CASCADE)", "INSERT INTO tele.child VALUES (1), (2)", "CREATE TABLE tele.gone (id int)", "CREATE TABLE tele.quiet (id int)")
	see := func(sql string, online int) *MigrationTelemetry {
		t.Helper()
		if err := root.begin(ctx); err != nil {
			t.Fatal(err)
		}
		defer root.rollback()
		w := root.watch(ctx, []Change{{Name: "1", SQL: sql}})
		root.run(sql)
		return w.done(ctx, online)
	}
	lock := func(m *MigrationTelemetry, name string) string {
		for _, l := range m.Locks {
			if l.Relation == name {
				return l.Mode
			}
		}
		return ""
	}
	rewritten := func(m *MigrationTelemetry, name string) bool {
		return slices.ContainsFunc(m.Rewrites, func(r RelationChange) bool { return r.Relation == name })
	}

	m := see("ALTER TABLE tele.t ALTER COLUMN x TYPE bigint", 0)
	if m.StrongestLock != "ACCESS EXCLUSIVE" || lock(m, "tele.t") != "ACCESS EXCLUSIVE" || !rewritten(m, "tele.t") || lock(m, "tele.quiet") != "" {
		t.Errorf("a new type: %+v", m)
	}
	m = see("ALTER TABLE tele.t ADD COLUMN z int DEFAULT 1", 0) // locks and writes nothing anew
	if m.StrongestLock != "ACCESS EXCLUSIVE" || len(m.Rewrites) != 0 || len(m.Rows) != 0 {
		t.Errorf("a new column: %+v", m)
	}
	m = see("CREATE INDEX new_index ON tele.t (x)", 1)
	if m.StrongestLock != "SHARE" || len(m.NotObserved) != 1 || !strings.Contains(m.NotObserved[0], "CONCURRENTLY") {
		t.Errorf("an index: %+v", m)
	}
	m = see("UPDATE tele.t SET x = 0 WHERE id <= 10; DELETE FROM tele.t WHERE id = 1; INSERT INTO tele.t VALUES (1000, 1, 'z')", 0)
	if want := []RowDelta{{"tele.child", 0, 0, 1}, {"tele.t", 1, 10, 1}}; m.StrongestLock != "ROW EXCLUSIVE" || !slices.Equal(m.Rows, want) {
		t.Errorf("rows: %+v", m)
	}
	m = see("CREATE TABLE tele.fresh (id int); INSERT INTO tele.fresh VALUES (1); DROP TABLE tele.gone", 0)
	if i := slices.IndexFunc(m.Locks, func(l RelationLock) bool { return l.Relation == "tele.fresh" }); i < 0 || !m.Locks[i].New || lock(m, "tele.gone") != "ACCESS EXCLUSIVE" {
		t.Errorf("new and dropped: %+v", m)
	}
	if m = see("CREATE TABLE tele.fresh (id int)", 0); m.StrongestLock != "" {
		t.Errorf("a table that nobody knows blocks nobody: %+v", m)
	}

	// Unreadable: the transaction goes on, and the record says so.
	if err := root.begin(ctx); err != nil {
		t.Fatal(err)
	}
	defer root.rollback()
	w := root.watch(ctx, []Change{{}})
	// The migration puts a function of its own before PostgreSQL's.
	root.run("CREATE TABLE tele.later (id int)", "CREATE FUNCTION tele.pg_relation_filenode(oid) RETURNS oid LANGUAGE plpgsql AS 'BEGIN RAISE ''CANARY''; END'",
		"SET LOCAL search_path = tele, pg_catalog")
	m = w.done(ctx, 0)
	if m == nil || len(m.NotObserved) != 1 || strings.Contains(m.NotObserved[0], "CANARY") || len(m.Locks) != 0 {
		t.Errorf("unreadable: %+v", m)
	}
	if got := root.text("SELECT count(*) FROM tele.later"); got != "0" {
		t.Error("the telemetry ended the transaction")
	}
}

func TestTelemetryIsBounded(t *testing.T) {
	m := &MigrationTelemetry{}
	after, held := map[string]relationFile{}, [][2]string{}
	for i := range maxTelemetry + 5 {
		id := strings.Repeat("1", i+1)
		after[id] = relationFile{name: "r" + id, kind: "r"}
		held = append(held, [2]string{id, "RowShareLock"}, [2]string{id, "AccessExclusiveLock"}, [2]string{id, "AccessShareLock"})
	}
	m.locks(after, after, append(held, [2]string{"9", "AccessExclusiveLock"}))
	if len(m.Locks) != maxTelemetry+5 || m.Locks[0].Mode != "ACCESS EXCLUSIVE" {
		t.Errorf("%d locks", len(m.Locks))
	}
	if list, n := firstOf(m.Locks, 1); len(list) != maxTelemetry || n != 6 {
		t.Errorf("%d kept, %d omitted", len(list), n)
	}
	if (&dbConn{dialect: "sqlite"}).watch(t.Context(), []Change{{}}).done(t.Context(), 0) != nil {
		t.Error("SQLite has no such telemetry")
	}
}
