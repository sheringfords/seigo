package shadow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

func TestShadowStrictMaskingFailsClosed(t *testing.T) {
	// Unlabelled database in strict mode -> refused.
	unlabelled := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db"}
	if err := unlabelled.CheckMaskingStrict(); err == nil || !strings.Contains(err.Error(), "allow_unmasked") {
		t.Fatalf("expected strict masking refusal on unlabelled db, got %v", err)
	}

	// Explicit allow_unmasked: true -> allowed.
	optedOut := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db", AllowUnmasked: true}
	if err := optedOut.CheckMaskingStrict(); err != nil {
		t.Fatalf("expected allow_unmasked: true to pass, got %v", err)
	}

	// allow_unmasked: true combined with sensitive: true -> refused.
	conflict := &config.ShadowDatabase{Driver: "sqlite", Path: "/tmp/prod.db", Sensitive: true, AllowUnmasked: true}
	if err := conflict.CheckMasking(); err == nil || !strings.Contains(err.Error(), "allow_unmasked") {
		t.Fatalf("expected conflict error for allow_unmasked + sensitive, got %v", err)
	}

	// Surface driver is exempt (the surface masks its own copies).
	surf := &config.ShadowDatabase{Driver: config.DriverSurface, Surface: "custom"}
	if err := surf.CheckMaskingStrict(); err != nil {
		t.Fatalf("expected surface driver to pass strict masking, got %v", err)
	}
}

// TestDumpBranchesPostgresStableBaselineAndImmediateDumpCleanup verifies:
// (a) the temporary raw pg_dump file is deleted immediately after Prepare, and
// (b) two copies created from the same BranchBase after a live production write
// see identical baseline rows (neither re-dumps live production).
func TestDumpBranchesPostgresStableBaselineAndImmediateDumpCleanup(t *testing.T) {
	dsn := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	ctx := context.Background()
	t.Setenv("SEIGO_P2_DUMP_PG_DSN", dsn)

	// Set up a dedicated test table in production and clean it up afterward.
	prodConn, err := openConn(ctx, "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer prodConn.close()
	suffix, err := randomHex(4)
	if err != nil {
		t.Fatal(err)
	}
	table := "seigo_p2_baseline_" + suffix
	if err := prodConn.exec(ctx, "CREATE TABLE "+ident(table)+" (id int PRIMARY KEY, val text)"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = prodConn.exec(context.Background(), "DROP TABLE IF EXISTS "+ident(table))
	})
	if err := prodConn.exec(ctx, "INSERT INTO "+ident(table)+" (id, val) VALUES (1, 'before')"); err != nil {
		t.Fatal(err)
	}

	cfg := &config.ShadowDatabase{
		Driver:        "postgres",
		DSNEnv:        "SEIGO_P2_DUMP_PG_DSN",
		PGBinDir:      os.Getenv("SEIGO_SHADOW_PG_BIN"),
		AllowUnmasked: true,
	}
	snapshotPath := filepath.Join(t.TempDir(), "snapshot")
	p, err := openDump(cfg, snapshotPath, copiesBase("p2"+suffix))
	if err != nil {
		t.Fatal(err)
	}

	base, err := p.Prepare(ctx)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if base.Source == "" {
		t.Fatal("expected Prepare to record a session base database in BranchBase.Source")
	}
	t.Cleanup(func() {
		_ = p.Drop(context.Background(), base.Source)
	})

	// (a) Raw pg_dump file must already be deleted immediately after Prepare.
	if _, err := os.Stat(snapshotPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw pg_dump file %s still exists after Prepare (stat err=%v)", snapshotPath, err)
	}

	copy1Name := "seigo_p2_c1_" + suffix
	copy2Name := "seigo_p2_c2_" + suffix
	t.Cleanup(func() {
		_ = p.Drop(context.Background(), copy1Name)
		_ = p.Drop(context.Background(), copy2Name)
	})

	b1, err := p.Create(ctx, copy1Name, base)
	if err != nil {
		t.Fatalf("Create copy1 failed: %v", err)
	}
	if _, err := os.Stat(snapshotPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw pg_dump file %s exists after copy1 (stat err=%v)", snapshotPath, err)
	}

	// Mutate live production AFTER Prepare and copy1.
	if err := prodConn.exec(ctx, "INSERT INTO "+ident(table)+" (id, val) VALUES (2, 'after')"); err != nil {
		t.Fatal(err)
	}

	// Create copy2 from the exact same BranchBase.
	b2, err := p.Create(ctx, copy2Name, base)
	if err != nil {
		t.Fatalf("Create copy2 failed: %v", err)
	}
	if _, err := os.Stat(snapshotPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("raw pg_dump file %s exists after copy2 (stat err=%v)", snapshotPath, err)
	}

	readRows := func(access dbAccess) []string {
		t.Helper()
		c, err := access.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		rows, err := c.strings(ctx, "SELECT id::text || ':' || val FROM "+ident(table)+" ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	rows1 := readRows(b1.Access)
	rows2 := readRows(b2.Access)
	if len(rows1) != 1 || rows1[0] != "1:before" {
		t.Fatalf("copy1 rows = %v, want [1:before]", rows1)
	}
	if len(rows2) != 1 || rows2[0] != "1:before" {
		t.Fatalf("copy2 rows = %v, want [1:before] (copy2 re-dumped live production!)", rows2)
	}

	// Dropping the session base database removes it cleanly.
	if err := p.Drop(ctx, base.Source); err != nil {
		t.Fatalf("Drop base failed: %v", err)
	}
	info, err := p.Inspect(ctx, base.Source)
	if err != nil || info != nil {
		t.Fatalf("expected base %s to be gone after Drop, got info=%+v err=%v", base.Source, info, err)
	}
}

// TestSessionBasePostgres follows the source of a session's copies through the
// manager: it is masked before any copy is made of it, nobody can connect to it,
// a session of an earlier version gets it from the dump that it kept and never
// from production as it is now, and a removal finds it without the record.
func TestSessionBasePostgres(t *testing.T) {
	root := openCluster(t)
	ctx := t.Context()
	root.drops("SELECT 'x'", "DROP DATABASE IF EXISTS baseprod WITH (FORCE)")
	root.run("CREATE DATABASE baseprod", "REVOKE CONNECT ON DATABASE baseprod FROM PUBLIC")
	prod := root.connect(root.address("", "", "baseprod"))
	prod.run("CREATE TABLE people (id int PRIMARY KEY, email text NOT NULL)", "INSERT INTO people VALUES (1, 'ada@corp.test')")
	t.Setenv("BASE_DSN", root.address("", "", "baseprod"))
	t.Setenv("MASK_KEY", strings.Repeat("k", minMaskingKey))

	m := NewManager(Options{Dir: t.TempDir(), Now: time.Now})
	start := func(id string, masked bool) (config.ShadowApp, *Session) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(m.dir(id), "server"), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &config.ShadowDatabase{Driver: "postgres"}
		if masked {
			cfg = maskDB("postgres", "people.email", "email")
		}
		cfg.DSNEnv, cfg.PGBinDir = "BASE_DSN", os.Getenv("SEIGO_SHADOW_PG_BIN")
		app, s := config.ShadowApp{Database: cfg}, &Session{ID: id, DatabaseDriver: "postgres"}
		var err error
		if s.Copies, err = m.copiesOf(app, s); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := m.dropClones(context.Background(), app, s); err != nil {
				t.Error(err)
			}
		})
		return app, s
	}
	rows := func(app config.ShadowApp, s *Session, use string) string {
		t.Helper()
		b, err := m.copyDatabase(ctx, app, s, m.dbName(app, s.ID, use))
		if err != nil {
			t.Fatal(err)
		}
		if app.Database.Masking != nil && b.Masking == nil {
			t.Error("the copy does not say that it is masked")
		}
		if _, err := os.Stat(m.snapshot(s.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the dump of production is still there: %v", err)
		}
		c, err := b.Access.open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		got, err := c.strings(ctx, "SELECT id||':'||email FROM people ORDER BY id")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, " ")
	}

	t.Run("masked", func(t *testing.T) {
		app, s := start("basemasked", true)
		first := rows(app, s, "shadow")
		base := copiesBase(s.ID)
		if got := root.text("SELECT datallowconn FROM pg_database WHERE datname='" + base + "'"); got != "false" {
			t.Errorf("connections to the source of the copies: %s", got)
		}
		root.run("ALTER DATABASE " + base + " ALLOW_CONNECTIONS true")
		in := root.connect(root.address("", "", base))
		if got := in.text("SELECT count(*) FROM people WHERE email LIKE '%corp.test'"); got != "0" {
			t.Errorf("the source of the copies has %s raw rows", got)
		}
		in.close()
		root.run("ALTER DATABASE " + base + " ALLOW_CONNECTIONS false")
		prod.run("INSERT INTO people VALUES (2, 'bob@corp.test')")
		defer prod.run("DELETE FROM people WHERE id=2")
		if second := rows(app, s, "verify"); second != first || strings.Contains(first, "corp.test") {
			t.Errorf("the copies differ or are raw: %s, then %s", first, second)
		}
		// The rows are masked already, so other rules cannot be met any more.
		for name, cfg := range map[string]*config.ShadowDatabase{
			"changed rules": maskDB("postgres", "people.email", "hash"),
			"no masking":    {Driver: "postgres", AllowUnmasked: true},
		} {
			cfg.DSNEnv, cfg.PGBinDir = "BASE_DSN", os.Getenv("SEIGO_SHADOW_PG_BIN")
			other := "seigo_other_" + s.ID
			b, err := m.copyDatabase(ctx, config.ShadowApp{Database: cfg}, s, other)
			if err == nil || !strings.Contains(err.Error(), "other masking") {
				t.Errorf("a copy with %s: %v", name, err)
			}
			if b != nil {
				root.run("DROP DATABASE "+other+" WITH (FORCE)", "DROP ROLE "+other)
			}
		}
	})
	t.Run("earlier version", func(t *testing.T) {
		app, s := start("baseold", false)
		db, err := openDatabase(app.Database)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.snapshot(ctx, m.snapshot(s.ID)); err != nil {
			t.Fatal(err)
		}
		s.Copies = nil
		s.Destinations = map[string]string{}
		if s.Destinations["database"], err = db.identity(); err != nil {
			t.Fatal(err)
		}
		prod.run("INSERT INTO people VALUES (2, 'bob@corp.test')")
		defer prod.run("DELETE FROM people WHERE id=2")
		for _, use := range []string{"shadow", "verify"} {
			if got := rows(app, s, use); got != "1:ada@corp.test" {
				t.Errorf("%s: %s", use, got)
			}
		}
		s.Copies.Source = "" // and the dump is gone
		if _, err := m.copyDatabase(ctx, app, s, "seigo_other_"+s.ID); err == nil || !strings.Contains(err.Error(), "snapshot of this session is gone") {
			t.Errorf("a copy without the snapshot: %v", err)
		}
	})
	t.Run("crash", func(t *testing.T) {
		app, s := start("basecrash", false)
		before := *s.Copies
		rows(app, s, "shadow")
		s.Copies = &before // what the store has if the server died here
		if err := m.dropClones(ctx, app, s); err != nil {
			t.Fatal(err)
		}
		if got := root.text("SELECT (SELECT count(*) FROM pg_database WHERE datname LIKE 'seigo%basecrash')+(SELECT count(*) FROM pg_roles WHERE rolname LIKE 'seigo%basecrash')"); got != "0" {
			t.Errorf("%s databases and roles are left", got)
		}
	})
}
