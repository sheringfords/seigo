package store

// Migration v9: a memory rollback touches one tenant's rows. Both backends
// are upgraded from a v8 database that holds rows of several tenants under
// the same bare session and transaction IDs, as versions before tenant-scoped
// IDs wrote them.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

var v9Downgrade = []string{
	`ALTER TABLE memory_entries DROP COLUMN tenant_id`,
	`ALTER TABLE memory_fences DROP COLUMN tenant_id`,
	`DELETE FROM schema_migrations WHERE version = 9`,
	`INSERT INTO memory_fences (id, fence_kind, session_id, branch_id, from_epoch, created_at) VALUES ('epoch::old:main', 'epoch', 'old', 'main', 1, 't')`,
}

// v9LegacyRows: id, principal, session, tx, meta_json.
var v9LegacyRows = [][5]string{
	{"dflt", "p", "s", "tx", ``},
	{"dflt-named", "p", "s", "tx", `{"tenant":"default"}`},
	{"dflt-meta", "p", "s", "tx", `{"origin":"web:x"}`},
	{"acme", "p", "s", "tx", `{"tenant":"acme","origin":"web:x"}`},
	{"globex", "p2", "s", "tx", `{"tenant":"glo\"bex"}`},
	{"nul", "p", "s", "tx", `{"tenant":"acme","origin":"\u0000"}`},
}

func v9InsertSQL(r [5]string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	return `INSERT INTO memory_entries (id, principal, session_id, branch_id, epoch, tx_id, entry_kind, provenance, content, sequence, created_at, meta_json) VALUES (` +
		q(r[0]) + `,` + q(r[1]) + `,` + q(r[2]) + `,'main',1,` + q(r[3]) + `,'fact','trusted_user','c',1,'t',` + q(r[4]) + `)`
}

func runMemoryTenantSuite(t *testing.T, be RelationalStore, exec func(string) error) {
	t.Helper()
	ctx := context.Background()
	quarantined := func() string {
		t.Helper()
		var ids []string
		for _, p := range []string{"p", "p2"} {
			rows, err := be.QueryMemoryEntries(ctx, p, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.Quarantined {
					ids = append(ids, r.ID)
				}
			}
		}
		sort.Strings(ids)
		return strings.Join(ids, " ")
	}
	reset := func() {
		t.Helper()
		if err := exec(`UPDATE memory_entries SET quarantined = 0`); err != nil {
			t.Fatal(err)
		}
	}
	const deflt = "dflt dflt-meta dflt-named"
	for _, c := range []struct {
		name string
		do   func() error
		want string
	}{
		{"default tenant epoch", func() error { return be.AddMemoryEpochFence(ctx, "", "", "s", "main", 1, "t") }, deflt},
		{"default tenant tx", func() error { return be.AddMemoryTxFence(ctx, "", "", "tx", "t") }, deflt},
		{"default by name", func() error { return be.AddMemoryTxFence(ctx, "default", "", "tx", "t") }, deflt},
		{"default epoch, principal", func() error { return be.AddMemoryEpochFence(ctx, "", "p", "s", "main", 1, "t") }, deflt},
		{"default tx, principal", func() error { return be.AddMemoryTxFence(ctx, "", "p2", "tx", "t") }, ""},
		{"control: other tenant epoch", func() error { return be.AddMemoryEpochFence(ctx, `glo"bex`, "", "s", "main", 1, "t") }, "globex"},
		{"control: other tenant tx, principal", func() error { return be.AddMemoryTxFence(ctx, `glo"bex`, "p2", "tx", "t") }, "globex"},
	} {
		if err := c.do(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := quarantined(); got != c.want {
			t.Fatalf("%s quarantined %q, want %q", c.name, got, c.want)
		}
		reset()
	}
	// The fences left behind refuse later writes of their own tenant only.
	n := 0
	write := func(tenant, session, tx string) error {
		n++
		_, err := be.InsertMemoryEntry(ctx, MemoryEntryRow{ID: fmt.Sprintf("w%d", n), Principal: "p3", SessionID: session, BranchID: "main", Epoch: 1, TxID: tx,
			EntryKind: "fact", Provenance: "trusted_user", Content: "c", TaintLabelsJSON: `[]`, CreatedAt: "t", Partition: "trusted:", MetaJSON: fmt.Sprintf(`{"tenant":%q}`, tenant)}, 16, 16, 4)
		return err
	}
	for _, c := range []struct {
		tenant, session, tx string
		fenced              bool
	}{
		{"", "s", "", true}, {"", "s9", "tx", true}, {"acme", "s", "tx", false},
		{"", "old", "", true}, {"acme", "old", "", true}, // a fence from before v9 covers everyone
	} {
		if err := write(c.tenant, c.session, c.tx); errors.Is(err, ErrMemoryRolledBack) != c.fenced || (!c.fenced && err != nil) {
			t.Fatalf("write %+v: %v", c, err)
		}
	}
}

func TestMemoryRollbackTenantSQLite(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	stmts := v9Downgrade
	for _, r := range v9LegacyRows {
		stmts = append(stmts, v9InsertSQL(r))
	}
	for _, q := range stmts {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatalf("reopen applies v9: %v", err)
	}
	defer func() { _ = st.Close() }()
	runMemoryTenantSuite(t, st, func(q string) error { _, err := st.db.Exec(q); return err })
}

func TestMemoryRollbackTenantPostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	admin, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close() }()
	schema := fmt.Sprintf("seigo_v9_%d", time.Now().UnixNano())
	if _, err := admin.pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.pool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`) }()
	sep := "?"
	if containsQuery(dsn) {
		sep = "&"
	}
	pg, err := OpenPostgres(ctx, dsn+sep+"search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	stmts := v9Downgrade
	for _, r := range v9LegacyRows {
		stmts = append(stmts, v9InsertSQL(r))
	}
	for _, q := range stmts {
		if _, err := pg.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = pg.Close()
	if pg, err = OpenPostgres(ctx, dsn+sep+"search_path="+schema); err != nil {
		t.Fatalf("reopen applies v9: %v", err)
	}
	defer func() { _ = pg.Close() }()
	runMemoryTenantSuite(t, pg, func(q string) error { _, err := pg.pool.Exec(ctx, q); return err })
}
