package store

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func sqliteSchema(t *testing.T, st *Store) (schema []string, synchronous int) {
	t.Helper()
	rows, err := st.db.Query(`SELECT type || ' ' || name || ' ' || COALESCE(sql, '') FROM sqlite_master
		UNION ALL SELECT 'version ' || version FROM schema_migrations`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		schema = append(schema, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	if err := st.db.QueryRow(`PRAGMA synchronous`).Scan(&synchronous); err != nil {
		t.Fatal(err)
	}
	slices.Sort(schema)
	return schema, synchronous
}

// TestOpenTestCopyEqualsOpen: a copy differs from a new database in the syncs
// only, two copies share nothing, and Open keeps every commit on the disk.
func TestOpenTestCopyEqualsOpen(t *testing.T) {
	open := func(f func(string) (*Store, error), dir string) *Store {
		t.Helper()
		st, err := f(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return st
	}
	dir := t.TempDir()
	fresh, a, b := open(Open, t.TempDir()), open(OpenTestCopy, dir), open(OpenTestCopy, t.TempDir())
	want, full := sqliteSchema(t, fresh)
	got, off := sqliteSchema(t, a)
	if len(want) < 20 || !slices.Equal(got, want) {
		t.Errorf("schema of the copy:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if full != 2 || off != 0 {
		t.Errorf("synchronous is %d for Open, want 2 (FULL), and %d for the copy, want 0 (OFF)", full, off)
	}
	if err := a.CreateRun(t.Context(), RunRecord{ID: "r", ActionName: "a", IdempotencyKey: "k", State: StatePending, CreatedAt: "2026-12-28T00:00:00Z", UpdatedAt: "2026-12-28T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetRunByID(t.Context(), "r"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the copies share a run: %v", err)
	}
	if _, err := OpenTestCopy(dir); !errors.Is(err, fs.ErrExist) {
		t.Errorf("a database that exists was replaced: %v", err)
	}
}

// TestOpenTestCopyNeedsATest runs a program that is no test.
func TestOpenTestCopyNeedsATest(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	out, err := exec.Command("go", "run", "./testdata/notatest", dir).CombinedOutput()
	if err != nil || string(out) != strings.Repeat(errNotATest.Error()+"\n", 2) {
		t.Fatalf("%v: %s", err, out)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("it left something behind: %v", err)
	}
}
