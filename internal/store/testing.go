package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/proof"
)

// errNotATest is what OpenTestCopy returns in a program that is no test.
var errNotATest = errors.New("OpenTestCopy works only in a test binary")

// migratedTemplate returns the file of an empty database that this program
// migrated. It is made once per process, so it always has the current schema.
var migratedTemplate = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "seigo-template-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	st, err := Open(dir)
	if err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil { // folds the WAL into the file
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, DBFilename))
})

// OpenTestCopy is Open for tests of what is built on the store. A new database
// starts as a copy of a migrated one and is not synced to the disk
// (synchronous=OFF). A crash of the operating system can damage it, so tests of
// crashes, the WAL, corruption, migrations and upgrades use Open.
//
// No other program can use it: outside of a test binary it returns an error and
// touches nothing.
func OpenTestCopy(stateDir string) (*Store, error) {
	if !testing.Testing() {
		return nil, errNotATest
	}
	template, err := migratedTemplate()
	if err != nil {
		return nil, fmt.Errorf("make the template: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, DBFilename), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("copy the template: %w", err) // an existing database is for Open
	}
	_, err = f.Write(template)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("copy the template: %w", err)
	}
	return openSQLite(stateDir, "OFF", false)
}

// ReopenTestCopy opens a database of OpenTestCopy again, still not synced to the
// disk, as a process does that is started anew. It works only in a test binary.
func ReopenTestCopy(stateDir string) (*Store, error) {
	if !testing.Testing() {
		return nil, errNotATest
	}
	if _, err := os.Stat(filepath.Join(stateDir, DBFilename)); err != nil {
		return nil, err // a new database is for OpenTestCopy
	}
	return openSQLite(stateDir, "OFF", false)
}

// TestDSN names the PostgreSQL server for tests (SEIGO_TEST_PG_DSN).
const TestDSN = "SEIGO_TEST_PG_DSN"

// OnEachTestBackend runs test on a new database of each kind, so that both keep
// the same promises. open opens the database, again after it was closed: what a
// process does that is started anew. PostgreSQL is skipped without a TestDSN.
func OnEachTestBackend(t *testing.T, test func(t *testing.T, open func() Backend)) {
	t.Run("sqlite", func(t *testing.T) {
		dir := t.TempDir()
		test(t, func() Backend {
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })
			return st
		})
	})
	t.Run("postgres", func(t *testing.T) {
		scoped := TestPostgres(t)
		test(t, func() Backend {
			pg, err := OpenPostgres(context.Background(), scoped)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pg.Close() })
			return pg
		})
	})
}

// TestPostgres returns the DSN of a new schema of the test server. Without a TestDSN
// it skips the test or benchmark.
func TestPostgres(t testing.TB) string {
	dsn := os.Getenv(TestDSN)
	if dsn == "" {
		t.Skip(TestDSN + " not set")
	}
	return testSchema(t, dsn)
}

// testSchema creates a schema that lasts as long as the test and returns the DSN
// of a database in it.
func testSchema(t testing.TB, dsn string) string {
	ctx := context.Background()
	exec := func(sql string) error {
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close(ctx) }()
		_, err = conn.Exec(ctx, sql)
		return err
	}
	schema := fmt.Sprintf("seigo_test_%d", time.Now().UnixNano())
	if err := exec("CREATE SCHEMA " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec("DROP SCHEMA " + schema + " CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema
}

// AgeClaim makes the claim of a run d older, as if that much time had passed since:
// the clock that counts can be that of a server. It works only in a test binary.
func AgeClaim(t testing.TB, be Backend, runID string, d time.Duration) {
	t.Helper()
	ctx := context.Background()
	run, err := be.GetRunByID(ctx, runID)
	if err != nil || !testing.Testing() {
		t.Fatal(err)
	}
	earlier := func(at string) string {
		was, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return at
		}
		return was.Add(-d).UTC().Format(time.RFC3339Nano)
	}
	if err := be.(interface {
		shadowWrite(context.Context, func(shadowTx) error) error
	}).shadowWrite(ctx, func(tx shadowTx) error {
		_, err := tx.exec(ctx, `UPDATE runs SET lease_expires_at = $1, attempt_deadline_at = $2 WHERE id = $3`, earlier(run.LeaseExpiresAt), earlier(run.AttemptDeadlineAt), runID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// PassTime lets d pass for the clock of the store, after a test moved the clock of its
// server by d. SQLite has that clock, and on PostgreSQL every open claim gets older.
func PassTime(t testing.TB, be Backend, d time.Duration) {
	t.Helper()
	if _, own := be.(*Store); own {
		return
	}
	runs, err := be.ListRuns(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if run.State == StateDispatched {
			AgeClaim(t, be, run.ID, d)
		}
	}
}

// PruneTestRuns prunes these runs without a bundle, as if now were later. On PostgreSQL
// the clock of the database counts.
func PruneTestRuns(ctx context.Context, be Backend, id *proof.Identity, now time.Time, runs ...string) error {
	if !testing.Testing() {
		return errNotATest
	}
	scope, _, err := CutEpochs(ctx, be, id, now)
	if err != nil {
		return err
	}
	r := PruneRequest{Scope: scope, Bundle: strings.Repeat("a", 64), MinAge: MinPruneAge, Now: now}
	for _, run := range runs {
		evs, err := be.ListEvents(ctx, run)
		if err != nil {
			return err
		}
		p := PruneRun{ID: run, Events: len(evs)}
		for _, ev := range evs {
			p.Root = ev.EventHash
		}
		r.Runs = append(r.Runs, p)
	}
	res, err := be.(Pruner).PruneRuns(ctx, r)
	if err == nil && res.Pruned != len(runs) {
		err = fmt.Errorf("not pruned: %v", res.Kept)
	}
	return err
}
