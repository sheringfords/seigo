package store

import (
	"context"
	"errors"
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
