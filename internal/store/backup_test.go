package store

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// The PostgreSQL part of docs/operations.md, with the real pg_dump and
// pg_restore: the copy opens without a migration, its signed events verify, and
// it still knows which keys were used.
func TestPostgresBackupAndRestore(t *testing.T) {
	dsn := pgSchemaDSN(t)
	bin := os.Getenv("SEIGO_SHADOW_PG_BIN")
	tool := func(name string) string {
		path, err := exec.LookPath(filepath.Join(bin, name))
		if err != nil {
			t.Skipf("%s is not installed (or set SEIGO_SHADOW_PG_BIN)", name)
		}
		return path
	}
	dump, restore := tool("pg_dump"), tool("pg_restore")
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	schema := q.Get("search_path")
	plain := func(database string) string { // libpq has no search_path parameter
		v := *u
		p := v.Query()
		p.Del("search_path")
		v.RawQuery = p.Encode()
		if database != "" {
			v.Path = "/" + database
		}
		return v.String()
	}

	ctx := context.Background()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runs := make([]RunRecord, 3)
	for i := range runs {
		runs[i] = atomicRun(i, "backup")
		if _, created, err := st.CreateRunWithEventIfNotExists(ctx, id, runs[i], AdmittedEvent(runs[i], "t")); err != nil || !created {
			t.Fatal(created, err)
		}
	}

	file := filepath.Join(t.TempDir(), "seigo.dump")
	if out, err := exec.Command(dump, "--format=custom", "--schema="+schema, "--file="+file, plain("")).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	copyDB := fmt.Sprintf("seigo_restore_%d", time.Now().UnixNano())
	if _, err := st.pool.Exec(ctx, `CREATE DATABASE `+copyDB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin, err := OpenPostgres(ctx, os.Getenv("SEIGO_TEST_PG_DSN"))
		if err == nil {
			_, err = admin.pool.Exec(ctx, `DROP DATABASE `+copyDB)
			_ = admin.Close()
		}
		if err != nil {
			t.Error(err)
		}
	})
	if out, err := exec.Command(restore, "--exit-on-error", "--no-owner", "--dbname="+plain(copyDB), file).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	v := *u
	v.Path = "/" + copyDB
	restored, err := OpenPostgres(ctx, v.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restored.Close() }()
	if n := assertEveryRunHasAdmittedFirst(t, ctx, restored, id); n != len(runs) {
		t.Fatalf("%d runs after the restore, want %d", n, len(runs))
	}
	for _, r := range runs {
		again := r
		again.ID = r.ID + "-again"
		got, created, err := restored.CreateRunWithEventIfNotExists(ctx, id, again, AdmittedEvent(again, "t"))
		if err != nil || created || got.ID != r.ID {
			t.Errorf("a used key after the restore: %+v %v %v", got, created, err)
		}
	}
}
