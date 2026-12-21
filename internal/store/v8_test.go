package store

// Migration v8: semantic snapshot column and resource frontiers, on SQLite
// and PostgreSQL, including the upgrade of a database whose rows predate v8.

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func v8Run(id, snap string) RunRecord {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return RunRecord{ID: id, ActionName: "v8", IdempotencyKey: "k-" + id, State: StatePending, CreatedAt: now, UpdatedAt: now, SemanticSnapshot: snap}
}

func runFrontierSuite(t *testing.T, b Backend, tenant string) {
	t.Helper()
	ctx := context.Background()
	res := "acct:" + tenant
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := b.ClaimResourceFrontier(ctx, tenant, res, 3, "r3", now); err != nil {
		t.Fatal(err)
	}
	f, err := b.ClaimResourceFrontier(ctx, tenant, res, 2, "r2", now)
	if !errors.Is(err, ErrStaleResourceFrontier) || f.Epoch != 3 || f.RunID != "r3" {
		t.Fatalf("stale claim: frontier=%+v err=%v", f, err)
	}
	if _, err := b.ClaimResourceFrontier(ctx, tenant, res, 3, "r3b", now); err != nil {
		t.Fatalf("same-epoch claim: %v", err)
	}
	if _, err := b.ClaimResourceFrontier(ctx, tenant, res, 5, "r5", now); err != nil {
		t.Fatal(err)
	}
	// Tenants are independent.
	if _, err := b.ClaimResourceFrontier(ctx, tenant+"-other", res, 1, "o1", now); err != nil {
		t.Fatalf("other tenant: %v", err)
	}
	got, ok, err := b.GetResourceFrontier(ctx, tenant, res)
	if err != nil || !ok || got.Epoch != 5 || got.RunID != "r5" {
		t.Fatalf("frontier = %+v ok=%v err=%v", got, ok, err)
	}
	for _, bad := range []struct {
		res string
		ep  uint64
	}{{"", 1}, {res, 0}, {res, 1 << 63}} {
		if _, err := b.ClaimResourceFrontier(ctx, tenant, bad.res, bad.ep, "x", now); err == nil || errors.Is(err, ErrStaleResourceFrontier) {
			t.Fatalf("invalid claim %+v accepted: %v", bad, err)
		}
	}
	// Concurrent claims: the frontier never moves backwards and ends at the
	// highest epoch; every claim that succeeded saw a frontier <= its epoch.
	cres := res + ":concurrent"
	var wg sync.WaitGroup
	var mu sync.Mutex
	maxOK := uint64(0)
	for i := 0; i < 40; i++ {
		ep := uint64(rand.Intn(20) + 1)
		wg.Add(1)
		go func(i int, ep uint64) {
			defer wg.Done()
			f, err := b.ClaimResourceFrontier(ctx, tenant, cres, ep, fmt.Sprint(i), now)
			if err != nil && !errors.Is(err, ErrStaleResourceFrontier) {
				t.Error(err)
				return
			}
			if err == nil {
				mu.Lock()
				if ep > maxOK {
					maxOK = ep
				}
				mu.Unlock()
			} else if f.Epoch <= ep {
				t.Errorf("stale reported with frontier %d <= epoch %d", f.Epoch, ep)
			}
		}(i, ep)
	}
	wg.Wait()
	if got, _, _ := b.GetResourceFrontier(ctx, tenant, cres); got.Epoch != maxOK {
		t.Fatalf("final frontier %d, highest successful claim %d", got.Epoch, maxOK)
	}
}

func TestV8SQLiteUpgradePreservesLegacyRowsAndFrontiers(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Roll the database back to v7: no snapshot column, no frontier table.
	for _, q := range []string{
		`ALTER TABLE runs DROP COLUMN semantic_snapshot`,
		`DROP TABLE resource_frontiers`,
		`DELETE FROM schema_migrations WHERE version = 8`,
		`INSERT INTO runs (id, action_name, idempotency_key, input_json, input_hash, state, created_at, updated_at) VALUES ('legacy', 'old', 'k-legacy', '{}', 'h', 'PENDING', 't', 't')`,
	} {
		if _, err := st.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = st.Close()
	st, err = Open(dir)
	if err != nil {
		t.Fatalf("reopen applies v8: %v", err)
	}
	defer func() { _ = st.Close() }()
	legacy, err := st.GetRunByID(ctx, "legacy")
	if err != nil || legacy.SemanticSnapshot != "" || legacy.IdempotencyKey != "k-legacy" {
		t.Fatalf("legacy row after v8: %+v %v", legacy, err)
	}
	id, _, _ := proof.LoadOrCreateIdentity(dir)
	r := v8Run("new", `{"v":1}`)
	if _, _, err := st.CreateRunWithEventIfNotExists(ctx, id, r, AdmittedEvent(r, "t")); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetRunByID(ctx, "new"); got.SemanticSnapshot != `{"v":1}` {
		t.Fatalf("snapshot round trip: %q", got.SemanticSnapshot)
	}
	runFrontierSuite(t, st, "acme")
}

func TestV8PostgresUpgradePreservesLegacyRowsAndFrontiers(t *testing.T) {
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
	schema := fmt.Sprintf("seigo_v8_%d", time.Now().UnixNano())
	if _, err := admin.pool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.pool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`) }()
	sep := "?"
	if containsQuery(dsn) {
		sep = "&"
	}
	scoped := dsn + sep + "search_path=" + schema
	pg, err := OpenPostgres(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE runs DROP COLUMN semantic_snapshot`,
		`DROP TABLE resource_frontiers`,
		`DELETE FROM schema_migrations WHERE version = 8`,
		`INSERT INTO runs (id, action_name, idempotency_key, input_json, input_hash, state, created_at, updated_at) VALUES ('legacy', 'old', 'k-legacy', '{}', 'h', 'PENDING', 't', 't')`,
	} {
		if _, err := pg.pool.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = pg.Close()
	pg, err = OpenPostgres(ctx, scoped)
	if err != nil {
		t.Fatalf("reopen applies v8: %v", err)
	}
	defer func() { _ = pg.Close() }()
	legacy, err := pg.GetRunByID(ctx, "legacy")
	if err != nil || legacy.SemanticSnapshot != "" {
		t.Fatalf("legacy row after v8: %+v %v", legacy, err)
	}
	id, _, _ := proof.LoadOrCreateIdentity(t.TempDir())
	r := v8Run("new", `{"v":1}`)
	if _, _, err := pg.CreateRunWithEventIfNotExists(ctx, id, r, AdmittedEvent(r, "t")); err != nil {
		t.Fatal(err)
	}
	if got, _ := pg.GetRunByID(ctx, "new"); got.SemanticSnapshot != `{"v":1}` {
		t.Fatalf("snapshot round trip: %q", got.SemanticSnapshot)
	}
	runFrontierSuite(t, pg, "acme")
}

func containsQuery(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '?' {
			return true
		}
	}
	return false
}
