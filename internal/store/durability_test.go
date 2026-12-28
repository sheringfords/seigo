package store

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	sqlite3 "modernc.org/sqlite/lib"

	"github.com/sheringfords/seigo/internal/proof"
)

func pragma(t *testing.T, s *Store, name string) (v int) {
	t.Helper()
	if err := s.db.QueryRow("PRAGMA " + name).Scan(&v); err != nil {
		t.Fatal(name, err)
	}
	return v
}

// The settings hold on the connection that database/sql opens in place of one
// that it gave up, not only on the first.
func TestPragmasSurviveAReconnect(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	want := map[string]int{"synchronous": 2, "fullfsync": 1, "foreign_keys": 1, "busy_timeout": 15000}
	check := func(when string) {
		t.Helper()
		for name, v := range want {
			if got := pragma(t, st, name); got != v {
				t.Errorf("%s: %s = %d, want %d", when, name, got, v)
			}
		}
		var mode string
		if err := st.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
			t.Errorf("%s: journal mode %q %v", when, mode, err)
		}
	}
	check("first connection")
	if _, err := st.db.Exec("CREATE TEMP TABLE mark (x)"); err != nil {
		t.Fatal(err)
	}
	conn, err := st.db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()
	if _, err := st.db.Exec("INSERT INTO mark VALUES (1)"); err == nil {
		t.Fatal("the connection was not replaced, so this test shows nothing")
	}
	check("second connection")
}

// ioError has the code of an error of the driver, whose type cannot be made
// outside of it.
type ioError int

func (e ioError) Error() string { return "disk I/O error" }
func (e ioError) Code() int     { return int(e) }

// After a sync has failed, nothing goes through this handle again, although the
// next sync would succeed, and a new process finds every commit that was
// acknowledged and not the one that failed.
func TestStorePoisonsHandleOnFsyncEIO(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	put := func(st *Store, key string) error {
		return st.UpdateKV(ctx, "durability", key, func([]byte, bool) ([]byte, error) { return []byte(`1`), nil })
	}
	if err := put(st, "before"); err != nil {
		t.Fatal(err)
	}
	syncs := 0
	st.testHookCommit = func() error {
		if syncs++; syncs > 1 {
			return nil // the kernel has dropped the pages, so the next sync succeeds
		}
		return ioError(sqlite3.SQLITE_IOERR_FSYNC)
	}
	err = put(st, "lost")
	if !errors.Is(err, ErrPoisoned) || !isSyncFailure(err) {
		t.Fatalf("a commit whose sync failed: %v", err)
	}
	select {
	case <-st.Poisoned():
	default:
		t.Fatal("nobody is told")
	}
	ran := false
	err = st.UpdateKV(ctx, "durability", "after", func([]byte, bool) ([]byte, error) { ran = true; return []byte(`1`), nil })
	if !errors.Is(err, ErrPoisoned) || ran {
		t.Fatalf("a write after it: %v, ran %v", err, ran)
	}
	if err := st.Ping(ctx); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("the health check: %v", err)
	}
	if _, _, err := st.GetKV(ctx, "durability", "before"); err == nil {
		t.Fatal("a read after it succeeded")
	}
	before, _ := os.ReadFile(filepath.Join(dir, DBFilename))
	if err := st.Close(); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("close: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, DBFilename)); string(after) != string(before) {
		t.Fatal("closing the handle wrote to the database")
	}

	st2, err := Open(dir) // what a new process does
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	for key, want := range map[string]bool{"before": true, "lost": false, "after": false} {
		if _, ok, err := st2.GetKV(ctx, "durability", key); err != nil || ok != want {
			t.Errorf("%s: found %v %v, want %v", key, ok, err, want)
		}
	}
	if err := put(st2, "after"); err != nil {
		t.Fatal(err)
	}
	if syncs != 1 {
		t.Fatalf("%d commits after the failed sync", syncs-1)
	}
}

// Other errors do not end the use of the database.
func TestOnlyASyncFailurePoisons(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, e := range []error{errors.New("no"), fs.ErrPermission, context.Canceled} {
		if err := st.UpdateKV(context.Background(), "n", "k", func([]byte, bool) ([]byte, error) { return nil, e }); !errors.Is(err, e) || errors.Is(err, ErrPoisoned) {
			t.Errorf("%v became %v", e, err)
		}
	}
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The driver reports extended codes, by which a failed sync is recognized.
	_, err = st.AppendEvent(context.Background(), id, proof.Event{RunID: "no such run", EventType: "x"})
	var coded interface{ Code() int }
	if !errors.As(err, &coded) || coded.Code() != sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY || errors.Is(err, ErrPoisoned) {
		t.Errorf("a violated foreign key: %v", err)
	}
	for code, sync := range map[int]bool{
		sqlite3.SQLITE_IOERR_FSYNC: true, sqlite3.SQLITE_IOERR_DIR_FSYNC: true,
		sqlite3.SQLITE_IOERR_WRITE: false, sqlite3.SQLITE_FULL: false, sqlite3.SQLITE_BUSY: false,
	} {
		if isSyncFailure(fmt.Errorf("commit: %w", ioError(code))) != sync {
			t.Errorf("code %d: want %v", code, sync)
		}
	}
	if err := st.Ping(context.Background()); err != nil {
		t.Fatal(err)
	}
}
