package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func TestV13LineageMigrationAndRevocation(t *testing.T) {
	for _, kind := range []string{"sqlite", "postgres"} {
		t.Run(kind, func(t *testing.T) {
			var db migrationDB
			if kind == "postgres" {
				db = postgresMigrationDB(t)
			} else {
				db = sqliteMigrationDB(t)
			}
			// Recreate a populated v12 database, then reopen through the real migrator.
			for _, q := range []string{`DROP TABLE memory_derivations`, `DROP TABLE memory_origins`, `DROP TABLE memory_revocations`, `DROP TABLE memory_reads`, `DELETE FROM schema_migrations WHERE version=13`,
				`INSERT INTO memory_entries(id,principal,session_id,branch_id,epoch,entry_kind,provenance,content,sequence,created_at,meta_json) VALUES('old-root','old-agent','A','main',1,'fact','untrusted_web','old',1,'2026-01-01T00:00:00Z','{"origin":"old-source","origins":["old-source"]}')`,
				`INSERT INTO memory_entries(id,principal,session_id,branch_id,epoch,entry_kind,provenance,content,sequence,created_at,meta_json) VALUES('old-summary','old-agent','B','main',1,'fact','untrusted_web','derived',2,'2026-01-01T00:00:00Z','{"derived_from":["old-root"],"origins":["summarizer"]}')`,
			} {
				if err := db.exec(q); err != nil {
					t.Fatal(err)
				}
			}
			be, err := db.reopen()
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			rel := be.(RelationalStore)
			audit := be.(MemoryAuditStore)
			ctx := context.Background()
			if err := rel.AddMemoryTxFence(ctx, "", "old-agent", "tx", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := audit.RevokeMemoryOrigin(ctx, "", "old-source", id, "steward", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				t.Fatal(err)
			}
			rows, err := rel.QueryMemoryEntries(ctx, "old-agent", false)
			if err != nil || len(rows) != 0 {
				t.Fatal("migrated summary readable", rows, err)
			}
			if n := db.count(`SELECT COUNT(*) FROM memory_derivations WHERE child='old-summary' AND parent='old-root'`); n != 1 {
				t.Fatal("missing migrated edge", n)
			}
			// Both a direct relational read and a later insertion honor revocation.
			row := MemoryEntryRow{ID: "new-root", Principal: "old-agent", SessionID: "C", BranchID: "main", Epoch: 1, EntryKind: "fact", Provenance: "untrusted_web", Content: "new", CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), MetaJSON: `{"origin":"old-source"}`}
			if _, err := rel.InsertMemoryEntry(ctx, row, 256, 64, 16); !errors.Is(err, ErrMemoryRolledBack) {
				t.Fatal("revoked source inserted", err)
			}
		})
	}
}

// M1: propagation materializes transitive quarantine once and never rewrites
// rows that are already quarantined.
func TestV13PropagationDoesNotRewriteQuarantinedRows(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx := context.Background()
		rel := db.b.(RelationalStore)
		principal := "prop-" + time.Now().Format("150405.000000000")
		insert := func(id, meta string) {
			t.Helper()
			row := MemoryEntryRow{ID: principal + id, Principal: principal, SessionID: id, BranchID: "main", Epoch: 1, EntryKind: "fact", Provenance: "untrusted_web", Content: id, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), MetaJSON: meta, Evictable: true}
			if _, err := rel.InsertMemoryEntry(ctx, row, 256, 64, 16); err != nil {
				t.Fatal(id, err)
			}
		}
		insert("a", `{"origin":"src"}`)
		insert("b", `{"origin":"src","derived_from":["`+principal+`a"]}`)
		insert("c", `{"origin":"src","derived_from":["`+principal+`b"]}`)
		for i := 0; i < 20; i++ {
			insert(fmt.Sprint("q", i), `{"origin":"src"}`)
		}
		ids := []string{principal + "a"}
		for i := 0; i < 20; i++ {
			ids = append(ids, fmt.Sprint(principal, "q", i))
		}
		if err := rel.QuarantineMemoryEntries(ctx, principal, ids); err != nil {
			t.Fatal(err)
		}
		if n := db.count(`SELECT COUNT(*) FROM memory_entries WHERE quarantined=1 AND principal='` + principal + `'`); n != 23 {
			t.Fatal("transitive quarantine not materialized", n)
		}
		affected := func(sc memoryScope) int64 {
			t.Helper()
			q, args := propagateMemorySQL(sc)
			switch b := db.b.(type) {
			case *Store:
				res, err := b.db.ExecContext(ctx, q, args...)
				if err != nil {
					t.Fatal(err)
				}
				n, _ := res.RowsAffected()
				return n
			case *PostgresStore:
				tag, err := b.pool.Exec(ctx, pgPlaceholders(q), args...)
				if err != nil {
					t.Fatal(err)
				}
				return tag.RowsAffected()
			}
			t.Fatalf("unexpected backend %T", db.b)
			return 0
		}
		for _, sc := range []memoryScope{allMemory, principalMemory(principal), tenantMemory("")} {
			if n := affected(sc); n != 0 {
				t.Fatalf("repeat propagation rewrote %d rows in scope %+v", n, sc)
			}
		}
	})
}

// M2: PostgreSQL memory locks are per principal. Another principal's write
// and read-set records proceed while one principal writes; a revocation in
// the tenant waits for that writer, and a read waits for a revocation.
func TestPostgresMemoryLockScopes(t *testing.T) {
	db := postgresMigrationDB(t)
	pg := db.b.(*PostgresStore)
	ctx := context.Background()
	tenant := fmt.Sprint("locks-", time.Now().UnixNano())
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := func() string { return time.Now().UTC().Format(time.RFC3339Nano) }
	within := func(d time.Duration, fn func(context.Context) error) error {
		c, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		return fn(c)
	}
	// The holder is released on every exit: an open transaction would keep
	// its connection, and closing the pool waits for it.
	hold := func(l memoryLock) func() {
		tx, err := pg.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		release := sync.OnceFunc(func() { _ = tx.Rollback(ctx) })
		t.Cleanup(release)
		if err := l.acquire(ctx, tx); err != nil {
			t.Fatal(err)
		}
		return release
	}
	row := MemoryEntryRow{ID: tenant + "-p2", Principal: "p2", SessionID: "S", BranchID: "main", Epoch: 1, EntryKind: "fact", Provenance: "untrusted_web", Content: "x", CreatedAt: now(), MetaJSON: `{"tenant":"` + tenant + `","origin":"src"}`}

	release := hold(lockMemoryPrincipal(tenant, "p1"))
	if err := within(5*time.Second, func(c context.Context) error { _, err := pg.InsertMemoryEntry(c, row, 256, 64, 16); return err }); err != nil {
		t.Fatal("another principal's write waited:", err)
	}
	if err := within(5*time.Second, func(c context.Context) error {
		return pg.RecordMemoryRead(c, tenant, "p2", "S", []string{row.ID}, now())
	}); err != nil {
		t.Fatal("read-set record waited for a writer:", err)
	}
	if err := within(300*time.Millisecond, func(c context.Context) error {
		_, err := pg.RevokeMemoryOrigin(c, tenant, "src", id, "steward", now())
		return err
	}); err == nil {
		t.Fatal("revocation did not wait for the tenant's writer")
	}
	release()

	release = hold(lockMemoryTenant(tenant))
	if err := within(300*time.Millisecond, func(c context.Context) error {
		return pg.RecordMemoryRead(c, tenant, "p2", "S", []string{row.ID}, now())
	}); err == nil {
		t.Fatal("read-set record did not wait for a revocation")
	}
	release()
	if _, err := pg.RevokeMemoryOrigin(ctx, tenant, "src", id, "steward", now()); err != nil {
		t.Fatal(err)
	}
}
