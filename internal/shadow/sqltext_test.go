package shadow

import (
	"errors"
	"testing"
)

func TestSplitSQLAllowsPlainChanges(t *testing.T) {
	for _, c := range []struct {
		dialect, sql string
		n            int
	}{
		{"sqlite", "-- a comment; with a semicolon\nCREATE TABLE t (a TEXT DEFAULT ';'); /* ; */ CREATE UNIQUE INDEX i ON t(a);;", 2},
		{"sqlite", "UPDATE t SET a = 'it''s; COMMIT'; insert into [odd;name] values (1)", 2},
		{"postgres", "ALTER TABLE public.t ADD COLUMN b int; DELETE FROM ONLY t WHERE a = 'x;y'", 2},
		{"postgres", `INSERT INTO "user" (a) SELECT max(a) FROM t`, 1},
		{"postgres", "  \n-- nothing\n", 0},
	} {
		got, err := splitSQL(c.dialect, c.sql)
		if err != nil || len(got) != c.n {
			t.Errorf("%s %q: %v, %v", c.dialect, c.sql, got, err)
		}
	}
}

func TestSplitSQLRefusesEscapes(t *testing.T) {
	both := []string{
		"COMMIT", "BEGIN", "ROLLBACK", "SAVEPOINT x", "SELECT 1", "WITH x AS (SELECT 1) DELETE FROM t",
		"UPDATE t SET a=1; cOmMiT", "/* x */ COMMIT", "UPDATE t SET a = 'x", "/* never closed", "/* a /* b */ COMMIT; */",
		"CREATE TRIGGER x AFTER INSERT ON t BEGIN SELECT 1; END", "DROP", "UPDATE t SET a=1\x00; COMMIT",
		"INSERT INTO seigo_shadow_promotions VALUES (1)", `DROP TABLE "Seigo_Shadow_Promotions"`, "INSERT INTO 'seigo_shadow_promotions' VALUES (1)",
		"-- a\rCOMMIT",
	}
	for _, sql := range both {
		for _, d := range []string{"sqlite", "postgres"} {
			if got, err := splitSQL(d, sql); !errors.Is(err, ErrForbiddenSQL) {
				t.Errorf("%s accepted %q: %v", d, sql, got)
			}
		}
	}
	only := map[string][]string{
		"sqlite": {"PRAGMA writable_schema=1", "ATTACH 'x' AS y", "VACUUM", "INSERT OR REPLACE INTO t VALUES (1)", "UPDATE OR REPLACE t SET a=1",
			"CREATE TABLE t (a UNIQUE ON CONFLICT REPLACE)", "UPDATE t SET a = load_extension('x')", "DELETE FROM sqlite_sequence", "CREATE VIRTUAL TABLE x USING y"},
		"postgres": {"UPDATE t SET a = $$x$$", `UPDATE t SET a = E'\'; COMMIT; --'`, "COPY t FROM PROGRAM 'id'", "GRANT x TO y", "SET ROLE x",
			"CREATE FUNCTION f() RETURNS int", "DO 'x'", "INSERT INTO t SELECT pg_read_file('/etc/passwd')", "INSERT INTO t SELECT current_user", "INSERT INTO t SELECT user",
			"INSERT INTO t SELECT query_to_xml('DELETE FROM t',true,true,'')", `INSERT INTO t SELECT U&"\0070g_read_file"('x')`, `INSERT INTO t SELECT "pg_read_file"('x')`,
			"CREATE EXTENSION x", "ALTER ROLE x SUPERUSER", "ALTER SYSTEM SET x = 1", "TRUNCATE t", "INSERT INTO t SELECT dblink('x')"},
	}
	for d, list := range only {
		for _, sql := range list {
			if got, err := splitSQL(d, sql); !errors.Is(err, ErrForbiddenSQL) {
				t.Errorf("%s accepted %q: %v", d, sql, got)
			}
		}
	}
}

func TestDiffStatesFindsDestruction(t *testing.T) {
	before := dbState{Schema: []string{"a", "b"}, Tables: map[string]tableState{
		"public.t": {Rows: 3, Columns: []string{"id", "x"}}, "gone": {Rows: 1}, "same": {Rows: 2}}}
	after := dbState{Schema: []string{"b", "c"}, Tables: map[string]tableState{
		"public.t": {Rows: 2, Columns: []string{"id", "y"}}, "same": {Rows: 2}, "new": {}}}
	d := diffStates(before, after, map[string]int64{"same": 1}, nil)
	want := []string{"deletes rows from same", "drops column x of public.t", "drops table gone", "loses rows of public.t"}
	if len(d.Destructive) != len(want) {
		t.Fatalf("got %q", d.Destructive)
	}
	for i := range want {
		if d.Destructive[i] != want[i] {
			t.Errorf("got %q, want %q", d.Destructive[i], want[i])
		}
	}
	if d = diffStates(before, after, map[string]int64{"SAME": 1}, []string{"t", "gone", "same"}); len(d.Destructive) != 0 {
		t.Errorf("allowed tables are reported: %q", d.Destructive)
	}
	if len(d.SchemaAdded) != 1 || len(d.SchemaRemoved) != 1 || len(d.Tables) != 3 {
		t.Errorf("diff %+v", d)
	}
}
