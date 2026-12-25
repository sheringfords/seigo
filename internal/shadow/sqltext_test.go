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
	d := diffStates(before, after, effects{deleted: map[string]int64{"same": 1}}, nil)
	want := []string{"deletes rows from same", "drops column x of public.t", "drops table gone", "loses rows of public.t"}
	if len(d.Destructive) != len(want) {
		t.Fatalf("got %q", d.Destructive)
	}
	for i := range want {
		if d.Destructive[i] != want[i] {
			t.Errorf("got %q, want %q", d.Destructive[i], want[i])
		}
	}
	if d = diffStates(before, after, effects{deleted: map[string]int64{"SAME": 1}}, []string{"t", "gone", "same"}); len(d.Destructive) != 0 {
		t.Errorf("allowed tables are reported: %q", d.Destructive)
	}
	if len(d.SchemaAdded) != 1 || len(d.SchemaRemoved) != 1 || len(d.Tables) != 3 {
		t.Errorf("diff %+v", d)
	}
}

func TestSplitSQLRefusesRoutineCalls(t *testing.T) {
	for _, sql := range []string{
		"UPDATE t SET a = wipe()", "UPDATE t SET a = public.wipe (1)", `UPDATE t SET a = "wipe"/* x */(1)`, "INSERT INTO t SELECT * FROM wipe()",
		"UPDATE t SET a = nextval('s')", "INSERT INTO t SELECT setval('s', 1)", "ALTER TABLE t ALTER COLUMN a SET DEFAULT nextval('s')", "UPDATE t SET a = pg_catalog.setval('s', 1)",
		"DELETE FROM t WHERE wipe(id)", "ALTER TABLE t ADD COLUMN b int DEFAULT wipe()", "ALTER TABLE t ALTER COLUMN a TYPE int USING wipe(a)",
		"CREATE INDEX i ON t (wipe(a))", "CREATE INDEX i ON t (a) WHERE wipe(a)", "UPDATE t SET a = 1 FROM x JOIN y ON wipe(x.a)",
		"CREATE TABLE t (a int CHECK (wipe(a)))", "INSERT INTO t VALUES (other.lower('x'))", "CREATE VIEW v AS SELECT wipe(a) FROM t",
		"CREATE VIEW v AS SELECT 1 FROM x JOIN y ON wipe(x.a)", "CREATE TABLE index AS SELECT 1 FROM x JOIN y ON wipe(x.a)",
		"CREATE INDEX i ON t (a, (b) ) WHERE a = (SELECT 1 FROM x JOIN y ON wipe(1))",
	} {
		if got, err := splitSQL("postgres", sql); !errors.Is(err, ErrForbiddenSQL) {
			t.Errorf("accepted %q: %v", sql, got)
		}
	}
	for _, sql := range []string{
		"CREATE TABLE IF NOT EXISTS app.t (id bigint PRIMARY KEY, n numeric(10,2) CHECK (n >= 0), UNIQUE (n), FOREIGN KEY (id) REFERENCES u (id))",
		"CREATE UNIQUE INDEX i ON app.t USING btree (lower(a), coalesce(b, 0)) WHERE (c IS NOT NULL)", "CREATE TYPE mood AS ENUM ('a','b')",
		"INSERT INTO app.t (a, b) VALUES (1, now()), (2, now()) ON CONFLICT (a) DO UPDATE SET b = excluded.b", "CREATE VIEW v (a) AS SELECT count(*) FROM t",
		"UPDATE t SET (a, b) = (SELECT max(x), min(y) FROM u WHERE u.id IN (1,2) AND NOT EXISTS (SELECT 1 FROM z))",
		"UPDATE t SET a = x.a FROM (VALUES (1,2)) AS x(id, a) WHERE x.id = t.id", "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0)",
	} {
		if _, err := splitSQL("postgres", sql); err != nil {
			t.Errorf("refused %q: %v", sql, err)
		}
	}
}
