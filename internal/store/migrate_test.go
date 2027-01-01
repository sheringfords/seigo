package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// migrationDB is what the tests below need of either database.
type migrationDB struct {
	b       Backend
	migrate func(...migration) error
	exec    func(q string) error
	count   func(q string) int
	reopen  func() (Backend, error)
}

func sqliteMigrationDB(t *testing.T) migrationDB {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return migrationDB{b: st,
		migrate: func(m ...migration) error { return st.migrate(context.Background(), m) },
		exec:    func(q string) error { _, err := st.db.Exec(q); return err },
		count: func(q string) (n int) {
			if err := st.rdb.QueryRow(q).Scan(&n); err != nil {
				t.Errorf("%s: %v", q, err)
			}
			return n
		},
		reopen: func() (Backend, error) { return Open(dir) },
	}
}

// pgSchemaDSN creates an empty schema and returns a DSN that uses only it.
func pgSchemaDSN(t *testing.T) string {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	admin, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("seigo_mig_%d", time.Now().UnixNano())
	if _, err := admin.pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.pool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`)
		_ = admin.Close()
	})
	sep := "?"
	if containsQuery(dsn) {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema
}

func postgresMigrationDB(t *testing.T) migrationDB {
	ctx, dsn := context.Background(), pgSchemaDSN(t)
	pg, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return migrationDB{b: pg,
		migrate: func(m ...migration) error { return migratePostgres(ctx, pg.pool.Pool, m) },
		exec:    func(q string) error { _, err := pg.pool.Exec(ctx, q); return err },
		count: func(q string) (n int) {
			if err := pg.pool.QueryRow(ctx, q).Scan(&n); err != nil {
				t.Errorf("%s: %v", q, err)
			}
			return n
		},
		reopen: func() (Backend, error) { return OpenPostgres(ctx, dsn) },
	}
}

func eachMigrationDB(t *testing.T, run func(*testing.T, migrationDB)) {
	t.Run("sqlite", func(t *testing.T) { run(t, sqliteMigrationDB(t)) })
	t.Run("postgres", func(t *testing.T) { run(t, postgresMigrationDB(t)) })
}

// TestMigrationCommitsWithItsVersion: a migration that fails half way leaves
// neither its first statements nor its version behind, and can run again.
func TestMigrationCommitsWithItsVersion(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		first := `CREATE TABLE half_done (a INTEGER)`
		if err := db.migrate(migration{version: 900, stmts: []string{first, `INSERT INTO no_such_table VALUES (1)`}}); err == nil {
			t.Fatal("a failing migration was accepted")
		}
		if n := db.count(`SELECT COUNT(*) FROM schema_migrations WHERE version = 900`); n != 0 {
			t.Fatal("the version of a failed migration was recorded")
		}
		if err := db.migrate(migration{version: 900, stmts: []string{first}}); err != nil {
			t.Fatalf("its first statement was left behind: %v", err)
		}
		if n := db.count(`SELECT COUNT(*) FROM schema_migrations WHERE version = 900`); n != 1 {
			t.Fatal("the version was not recorded")
		}
		// Recorded means done: the statements do not run again.
		if err := db.migrate(migration{version: 900, stmts: []string{first}}); err != nil {
			t.Fatalf("an applied migration ran again: %v", err)
		}
	})
}

// TestSQLiteMigrationSkipsOnlyPresentColumns: a version before v11 could
// crash between the statements of a migration. The columns it had added are
// skipped; an error that only sounds alike is not.
func TestSQLiteMigrationSkipsOnlyPresentColumns(t *testing.T) {
	db := sqliteMigrationDB(t)
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE version = 3`,
		`ALTER TABLE runs DROP COLUMN lease_expires_at`, // v3 stopped before its last statement
	} {
		if err := db.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	again, err := db.reopen()
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
	if n := db.count(`SELECT COUNT(*) FROM pragma_table_info('runs') WHERE name = 'lease_expires_at'`); n != 1 {
		t.Fatal("the missing column was not added")
	}
	if err := db.migrate(migration{version: 901, stmts: []string{`CREATE TABLE twice (a TEXT, a TEXT)`}}); err == nil {
		t.Fatal("a failure that reads 'duplicate column name' was ignored")
	}
}

// TestConcurrentOpenMigratesOnce opens one new database from many places.
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	run := func(t *testing.T, want int, open func() (Backend, error), count func(string) int) {
		const n = 8
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			wg.Go(func() {
				<-start
				b, err := open()
				if err != nil {
					t.Errorf("open %d: %v", i, err)
					return
				}
				defer func() { _ = b.Close() }()
				if _, err := b.ListRuns(context.Background(), 1); err != nil {
					t.Errorf("open %d returned before the schema was there: %v", i, err)
				}
			})
		}
		close(start)
		wg.Wait()
		if t.Failed() {
			return
		}
		if got := count(`SELECT COUNT(*) FROM schema_migrations`); got != want {
			t.Fatalf("%d versions recorded, want %d", got, want)
		}
	}
	t.Run("sqlite", func(t *testing.T) {
		for range 5 {
			dir := t.TempDir()
			run(t, len(sqliteMigrations()), func() (Backend, error) { return Open(dir) }, func(q string) (n int) {
				st, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = st.Close() }()
				if err := st.rdb.QueryRow(q).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			})
		}
	})
	t.Run("postgres", func(t *testing.T) {
		for range 5 {
			dsn := pgSchemaDSN(t)
			run(t, len(postgresMigrations()), func() (Backend, error) { return OpenPostgres(context.Background(), dsn) }, func(q string) (n int) {
				pg, err := OpenPostgres(context.Background(), dsn)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = pg.Close() }()
				if err := pg.pool.QueryRow(context.Background(), q).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			})
		}
	})
}

// TestPostgresOpenRunsNoDDLWhenCurrent: a replica that finds every version
// applied changes nothing, so it does not undo what an operator changed.
func TestPostgresOpenRunsNoDDLWhenCurrent(t *testing.T) {
	db := postgresMigrationDB(t)
	if err := db.exec(`DROP INDEX idx_runs_newest`); err != nil {
		t.Fatal(err)
	}
	b, err := db.reopen()
	if err != nil {
		t.Fatal(err)
	}
	_ = b.Close()
	if n := db.count(`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'idx_runs_newest'`); n != 0 {
		t.Fatal("an applied migration ran again")
	}
}

func TestRunIndexesExistOnBothDatabases(t *testing.T) {
	for name, list := range map[string][]migration{"sqlite": sqliteMigrations(), "postgres": postgresMigrations()} {
		if v11 := list[10]; v11.version != 11 || len(v11.stmts)+len(v11.concurrent) != 3 {
			t.Errorf("%s: %+v", name, v11)
		}
	}
	db := sqliteMigrationDB(t)
	st := db.b.(*Store)
	for q, index := range map[string]string{
		`SELECT COUNT(*) FROM runs WHERE action_name = 'a' AND created_at >= 't'`:      "idx_runs_action_created",
		`SELECT COUNT(*) FROM runs WHERE state = 'UNCERTAIN' AND action_name = 'a'`:    "idx_runs_state_action",
		`SELECT id FROM runs WHERE tenant_id = 'a' ORDER BY created_at DESC LIMIT 100`: "idx_runs_tenant_newest",
		selectRunSQL + openRunsIndexed + openRunStates + `'x' ORDER BY id LIMIT 500`:   "idx_runs_open",
	} {
		var id, parent, unused int
		var detail string
		if err := st.rdb.QueryRow(`EXPLAIN QUERY PLAN `+q).Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(detail, index) {
			t.Errorf("%s\n  plan %q does not use %s", q, detail, index)
		}
	}
}

// TestSQLiteReadsDoNotWaitForTheWriter holds a write transaction open and
// reads. The readers see the last commit, and cannot write.
func TestSQLiteReadsDoNotWaitForTheWriter(t *testing.T) {
	st := sqliteMigrationDB(t).b.(*Store)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	set := func(v string) error {
		return st.UpdateKV(ctx, "ns", "k", func([]byte, bool) ([]byte, error) { return []byte(v), nil })
	}
	if err := set(`"old"`); err != nil {
		t.Fatal(err)
	}
	inTx, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- st.UpdateKV(ctx, "ns", "k", func([]byte, bool) ([]byte, error) {
			close(inTx)
			<-release
			return []byte(`"new"`), nil
		})
	}()
	<-inTx
	var wg sync.WaitGroup
	for range 4 * maxSQLiteReaders {
		wg.Go(func() {
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			defer rcancel()
			v, ok, err := st.GetKV(rctx, "ns", "k")
			if err != nil || !ok || string(v) != `"old"` {
				t.Errorf("read during a write transaction: %s %v %v", v, ok, err)
			}
			if _, err := st.ListRuns(rctx, 10); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// A committed write is visible to every later read.
	for range 2 * maxSQLiteReaders {
		if v, _, err := st.GetKV(ctx, "ns", "k"); err != nil || string(v) != `"new"` {
			t.Fatalf("read after the commit: %s %v", v, err)
		}
	}
	if _, err := st.rdb.ExecContext(ctx, `DELETE FROM kv_state`); err == nil {
		t.Fatal("a read connection wrote")
	}
}

// TestCircuitClaimsCannotOvershoot lets many runs claim at once under one
// limit. A run counts from its claim until its outcome is known.
func TestCircuitClaimsCannotOvershoot(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx := context.Background()
		id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		const runs, limit = 24, 3
		add := func(name, action string) {
			r := RunRecord{ID: name, ActionName: action, IdempotencyKey: name, InputHash: "h", State: StatePending, CreatedAt: "t", UpdatedAt: "t"}
			if _, _, err := db.b.CreateRunWithEventIfNotExists(ctx, id, r, AdmittedEvent(r, "test")); err != nil {
				t.Fatal(err)
			}
		}
		for i := range runs {
			add(fmt.Sprint("r", i), "http:pay:post:/x")
		}
		add("other", "http:mail:post:/x")
		scoped := CircuitLimit{Scope: "http:pay:*", Max: limit}
		claim := func(run string, limits ...CircuitLimit) (int64, bool, error) {
			return db.b.ClaimDispatchLease(ctx, run, StatePending, "o", "2099-01-01T00:00:00Z", "t", limits...)
		}

		var mu sync.Mutex
		var won []string
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range runs {
			wg.Go(func() {
				<-start
				name := fmt.Sprint("r", i)
				_, ok, err := claim(name, scoped)
				switch {
				case ok && err == nil:
					mu.Lock()
					won = append(won, name)
					mu.Unlock()
				case !errors.Is(err, ErrCircuitFull):
					t.Errorf("%s: %v %v", name, ok, err)
				}
			})
		}
		close(start)
		wg.Wait()
		if len(won) != limit {
			t.Fatalf("%d runs were claimed under a limit of %d", len(won), limit)
		}
		if n := db.count(`SELECT COUNT(*) FROM runs WHERE state = 'DISPATCHED'`); n != limit {
			t.Fatalf("%d runs are DISPATCHED", n)
		}

		// An unknown outcome keeps its place; a known one gives it back.
		var next string
		for i := range runs {
			if r, _ := db.b.GetRunByID(ctx, fmt.Sprint("r", i)); r.State == StatePending {
				next = r.ID
			}
		}
		finish := func(run, state string) {
			t.Helper()
			r, err := db.b.GetRunByID(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			r.State, r.ErrorSummary = state, "x"
			if err := db.b.CompleteDispatchedRun(ctx, "o", r.DispatchGeneration, *r); err != nil {
				t.Fatal(err)
			}
		}
		finish(won[0], StateUncertain)
		if _, ok, err := claim(next, scoped); ok || !errors.Is(err, ErrCircuitFull) {
			t.Fatalf("an UNCERTAIN run lost its place: %v %v", ok, err)
		}
		finish(won[1], StateReported)
		if _, ok, err := claim(next, scoped); !ok || err != nil {
			t.Fatalf("a settled run kept its place: %v %v", ok, err)
		}
		// Another scope is not affected, a global limit counts everything.
		if _, ok, err := claim("other", CircuitLimit{Max: limit}); ok || !errors.Is(err, ErrCircuitFull) {
			t.Fatalf("global limit: %v %v", ok, err)
		}
		if _, ok, err := claim("other", CircuitLimit{Scope: "http:mail:*", Max: 1}); !ok || err != nil {
			t.Fatalf("other scope: %v %v", ok, err)
		}
		// A run that is not claimable is "not claimed", also when the limit is full.
		if _, ok, err := claim("other", CircuitLimit{Max: 1}); ok || err != nil {
			t.Fatalf("second claim: %v %v", ok, err)
		}
	})
}

// TestNewerSchemaIsRefused: a program does not open a database that a later
// version has migrated, and leaves it as it is.
func TestNewerSchemaIsRefused(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		last := sqliteMigrations()[len(sqliteMigrations())-1].version
		if p := postgresMigrations(); p[len(p)-1].version != last {
			t.Fatal("the two databases have different last versions")
		}
		// A missing earlier version must not be applied either.
		for _, q := range []string{
			`DELETE FROM schema_migrations WHERE version = 11`,
			fmt.Sprintf(`INSERT INTO schema_migrations(version, applied_at) VALUES (%d, 'later')`, last+1),
		} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		again, err := db.reopen()
		if err == nil {
			_ = again.Close()
		}
		if !errors.Is(err, ErrSchemaTooNew) {
			t.Fatalf("a database of version %d was opened: %v", last+1, err)
		}
		if n := db.count(`SELECT COUNT(*) FROM schema_migrations WHERE version = 11`); n != 0 {
			t.Fatal("the refused open migrated the database")
		}
		if err := db.exec(fmt.Sprintf(`DELETE FROM schema_migrations WHERE version = %d`, last+1)); err != nil {
			t.Fatal(err)
		}
		if again, err = db.reopen(); err != nil {
			t.Fatalf("the current version was refused: %v", err)
		}
		_ = again.Close()
	})
}

// TestPostgresSingleConnectionPoolMigratesWithoutDeadlock verifies that
// OpenPostgres completes all migrations (including non-blocking v15 backfill
// and CONCURRENTLY indexes) when pool_max_conns=1.
func TestPostgresSingleConnectionPoolMigratesWithoutDeadlock(t *testing.T) {
	dsn := pgSchemaDSN(t)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	singleConnDSN := dsn + sep + "pool_max_conns=1"

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPostgres(ctx, singleConnDSN)
	if err != nil {
		t.Fatalf("OpenPostgres with pool_max_conns=1 failed: %v", err)
	}
	defer func() { _ = pg.Close() }()

	var count int
	if err := pg.pool.QueryRow(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if want := len(postgresMigrations()); count != want {
		t.Fatalf("schema_migrations count = %d, want %d", count, want)
	}
}
