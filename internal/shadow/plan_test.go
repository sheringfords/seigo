package shadow

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanChangesSplitsThePhases(t *testing.T) {
	for in, want := range map[string]string{
		"CREATE TABLE t (a int); CREATE INDEX CONCURRENTLY i ON t (a)":                                     "1+1",
		"CREATE UNIQUE INDEX concurrently IF NOT EXISTS i ON s.t (lower(a)); DROP INDEX CONCURRENTLY s.j;": "0+2",
		`DROP INDEX CONCURRENTLY IF EXISTS "S"."J"`:                                                        "0+1",
		"CREATE INDEX i ON t (a); DROP INDEX j; ALTER TYPE e ADD VALUE 'x'":                                "3+0",
		`CREATE TABLE t ("concurrently" int)`:                                                              "1+0",
		"INSERT INTO t VALUES ('concurrently')":                                                            "1+0",

		"CREATE INDEX CONCURRENTLY i ON t (a); UPDATE t SET a = 1":                       "may follow",
		"CREATE INDEX CONCURRENTLY ON t (a)":                                             "allowed only in",
		"DROP INDEX CONCURRENTLY i, j":                                                   "allowed only in",
		"DROP INDEX CONCURRENTLY i CASCADE":                                              "allowed only in",
		"ALTER TABLE t DETACH PARTITION p CONCURRENTLY":                                  "allowed only in",
		"DROP INDEX CONCURRENTLY i; CREATE INDEX CONCURRENTLY I ON t (a)":                "occurs twice",
		"CREATE INDEX CONCURRENTLY i ON t (a); CREATE INDEX CONCURRENTLY \"i\" ON t (b)": "occurs twice",
	} {
		p, err := planChanges("postgres", []Change{{Name: "c", SQL: in}})
		if err != nil {
			if !errors.Is(err, ErrForbiddenSQL) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v", in, err)
			}
		} else if got := fmt.Sprintf("%d+%d", len(p.tx), len(p.online)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	// The order counts across files too.
	if _, err := planChanges("postgres", []Change{{"1", "CREATE INDEX CONCURRENTLY i ON t (a)"}, {"2", "UPDATE t SET a = 1"}}); err == nil {
		t.Error("a transaction after an online statement was accepted")
	}
}

// lossCases change tables that hold values, and keep every name.
type lossCase struct{ name, sql, want string }

func checkLosses(t *testing.T, c *dbConn, cases []lossCase) {
	t.Helper()
	ctx := t.Context()
	for _, x := range cases {
		t.Run(x.name, func(t *testing.T) {
			plan, err := planChanges(c.dialect, []Change{{Name: "c", SQL: x.sql}})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.begin(ctx); err != nil {
				t.Fatal(err)
			}
			defer c.rollback()
			before, err := c.state(ctx, true)
			if err != nil {
				t.Fatal(err)
			}
			did, err := c.apply(ctx, plan.tx)
			if err != nil {
				t.Fatal(err)
			}
			after, err := c.state(ctx, true)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(diffStates(before, after, did, nil).Destructive, "; ")
			if (x.want == "") != (got == "") || !strings.Contains(got, x.want) {
				t.Errorf("got %q, want %q", got, x.want)
			}
			if d := diffStates(before, after, did, []string{"t", "u", "p"}).Destructive; len(d) > 0 {
				t.Errorf("allow_destructive does not cover %q", d)
			}
		})
	}
}

func TestReplacedDataIsDestructiveSQLite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT); INSERT INTO t VALUES (1,'a','b'),(2,'c',NULL); CREATE TABLE u (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	c, err := openConn(t.Context(), "sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	checkLosses(t, c, []lossCase{
		{"drop and add", "ALTER TABLE t DROP COLUMN x; ALTER TABLE t ADD COLUMN x TEXT", "drops column x of t"},
		{"without COLUMN", `ALTER TABLE main."T" DROP x; ALTER TABLE t ADD x TEXT`, "drops column x of t"},
		{"by another name", "ALTER TABLE t RENAME COLUMN x TO z; ALTER TABLE t ADD COLUMN x TEXT; ALTER TABLE t DROP COLUMN z", "drops column z of t"},
		{"table by another name", "ALTER TABLE t RENAME TO v; ALTER TABLE v DROP COLUMN x; ALTER TABLE v ADD COLUMN x TEXT; ALTER TABLE v RENAME TO t", "drops column x of t"},
		{"IF NOT EXISTS is no alibi", "CREATE TABLE IF NOT EXISTS t (id INTEGER); ALTER TABLE t DROP COLUMN x; ALTER TABLE t ADD COLUMN x TEXT", "drops column x of t"},
		{"rebuilt without a column", "CREATE TABLE n (id INTEGER PRIMARY KEY, x TEXT, y TEXT); INSERT INTO n (id, y) SELECT id, y FROM t; DROP TABLE t; ALTER TABLE n RENAME TO t", "loses 2 values of column x of t"},
		{"swapped without a column", "ALTER TABLE t RENAME TO old; CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT); INSERT INTO t (id, x) SELECT id, x FROM old; DROP TABLE old", "loses 1 values of column y of t"},
		{"rebuilt whole", "CREATE TABLE n (id INTEGER PRIMARY KEY, x TEXT NOT NULL, y TEXT); INSERT INTO n SELECT * FROM t; DROP TABLE t; ALTER TABLE n RENAME TO t", ""},
		{"its own new table", "CREATE TABLE n (id INTEGER, a TEXT, b TEXT); ALTER TABLE n DROP COLUMN b; ALTER TABLE t ADD COLUMN w TEXT", ""},
	})
}

// See server.TestShadowProductionPostgres for the setup.
func TestReplacedDataIsDestructivePostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	ctx := t.Context()
	c, err := openConn(ctx, "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	drop := "DROP TABLE IF EXISTS t, u, p CASCADE"
	if err := c.exec(ctx, drop+`; CREATE TABLE t (id int PRIMARY KEY, x text, y int); INSERT INTO t VALUES (1,'a',1),(2,'c',NULL); CREATE TABLE u (id int REFERENCES t ON DELETE CASCADE);
		INSERT INTO u VALUES (1); CREATE TABLE p (id int) PARTITION BY LIST (id); CREATE TABLE p1 PARTITION OF p FOR VALUES IN (1); INSERT INTO p VALUES (1)`); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.exec(ctx, drop) }()
	checkLosses(t, c, []lossCase{
		{"drop and add", "ALTER TABLE t DROP COLUMN x; ALTER TABLE t ADD COLUMN x text", "drops column x and adds a new one of that name to public.t"},
		{"in one statement", "ALTER TABLE t DROP COLUMN x, ADD COLUMN x text", "adds a new one of that name to public.t"},
		{"by another name", "ALTER TABLE t RENAME COLUMN x TO z; ALTER TABLE t ADD COLUMN x text; ALTER TABLE t DROP COLUMN z", "adds a new one of that name to public.t"},
		{"another table", "CREATE TABLE n (id int, x text, y int); INSERT INTO n SELECT id, x, y FROM t; DROP TABLE t CASCADE; ALTER TABLE n RENAME TO t", "replaces table public.t"},
		{"a new type", "ALTER TABLE t ALTER COLUMN x TYPE int USING NULL", "loses 2 values of column x of public.t"},
		{"a harmless new type", "ALTER TABLE t ALTER COLUMN y TYPE bigint", ""},
		{"a detached partition", "ALTER TABLE p DETACH PARTITION p1", "drops or detaches partition public.p1 of public.p"},
		{"a replaced partition", "DROP TABLE p1; CREATE TABLE p1 PARTITION OF p FOR VALUES IN (1)", "public.p1 of public.p"},
		{"a new column", "ALTER TABLE t ADD COLUMN w int; UPDATE t SET w = y", ""},
	})

	// Production counts what a transaction does and reads no table for it.
	if err := c.begin(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.rollback()
	const scans = "SELECT sum(seq_scan)+sum(coalesce(idx_scan,0)) FROM pg_stat_xact_user_tables"
	scansBefore, err := c.scalar(ctx, scans)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.state(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	if st.Tables["public.t"].Rows != 0 || st.Tables["public.t"].attnums["x"] != 2 {
		t.Fatalf("%+v", st.Tables["public.t"])
	}
	if n, err := c.scalar(ctx, scans); err != nil || n != scansBefore {
		t.Fatalf("%s scans of tables, %v", n, err)
	}
	base, err := c.netRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.exec(ctx, "DELETE FROM t WHERE id = 1; INSERT INTO p VALUES (1); INSERT INTO t VALUES (3)"); err != nil {
		t.Fatal(err)
	}
	net, err := c.netRows(ctx)
	for name := range net {
		net[name] -= base[name]
	}
	if err != nil || net["public.t"] != 0 || net["public.u"] != -1 || net["public.p"] != 1 {
		t.Fatalf("%v %v", net, err)
	}
}

func TestOnlinePending(t *testing.T) {
	have := map[string]indexState{"a": {"A", true, false}, "half": {"H", false, false}, "other": {"X", true, false}, "old": {"O", true, false}, "busy": {"B", false, true}}
	for want, o := range map[string]OnlineIndex{
		"done":    {Index: "a", Definition: "A"},
		"pending": {Index: "half", Definition: "H"},
		"missing": {Index: "new", Definition: "N"},
		"drop":    {Index: "old", Definition: "O", Drop: true},
		"dropped": {Index: "gone", Definition: "G", Drop: true},
		"busy":    {Index: "busy", Definition: "B"},
		"foreign": {Index: "other", Definition: "A"},
	} {
		p, err := onlinePending(have, []OnlineIndex{o})
		if (err != nil) != (want == "foreign" || want == "busy") || (len(p) == 1) != (want == "pending" || want == "missing" || want == "drop") {
			t.Errorf("%s: %v %v", want, p, err)
		}
	}
}
