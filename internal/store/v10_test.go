package store

// Migration v10: recorded traffic, disengagements and rules, on both backends
// and after an upgrade from a v9 database.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

var v10Downgrade = []string{`DROP TABLE shadow_traffic`, `DROP TABLE shadow_disengagements`, `DROP TABLE shadow_rules`,
	`DROP TABLE shadow_rule_catches`, `DROP TABLE shadow_rule_stats`, `DELETE FROM schema_migrations WHERE version IN (10, 14)`}

func runShadowStoreSuite(t *testing.T, st ShadowStore) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	put := func(tenant, app, id, by string, at int, pinned bool, body string) error {
		return st.PutShadowTraffic(ctx, ShadowTraffic{Tenant: tenant, App: app, ID: id, Pinned: pinned, RecordedBy: by, RecordedAt: fmt.Sprintf("t%03d", at), JSON: body}, 4, 2)
	}
	ids := func(tenant, app string) []string {
		t.Helper()
		all, err := st.ListShadowTraffic(ctx, tenant, app)
		must(err)
		out := []string{}
		for _, x := range all {
			out = append(out, x.ID)
		}
		return out
	}
	expect := func(got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}

	// Retention: a flood by one principal displaces only its own samples.
	must(put("a", "app", "good1", "alice", 1, false, `{}`))
	must(put("a", "app", "good2", "alice", 2, false, `{}`))
	must(put("a", "app", "pin", "steward", 0, true, `{"v":1}`))
	for i := range 20 {
		must(put("a", "app", fmt.Sprintf("spam%02d", i), "mallory", 10+i, false, `{}`))
	}
	expect(ids("a", "app"), "good1", "good2", "pin", "spam18", "spam19")

	// A captured answer replaces the older one, but never a pinned one.
	must(put("a", "app", "good1", "mallory", 40, false, `{"new":true}`)) // it stays alice's
	must(put("a", "app", "pin", "alice", 41, false, `{"v":2}`))
	all, err := st.ListShadowTraffic(ctx, "a", "app")
	must(err)
	if all[0].JSON != `{"new":true}` || all[0].RecordedAt != "t040" || all[0].RecordedBy != "alice" || all[2].JSON != `{"v":1}` || !all[2].Pinned || all[2].RecordedBy != "steward" {
		t.Fatalf("%+v", all)
	}
	must(put("a", "app", "pin", "steward", 42, true, `{"v":3}`)) // a steward may correct it
	must(put("a", "app", "pin2", "steward", 43, true, `{}`))
	if err := put("a", "app", "pin3", "steward", 44, true, `{}`); !errors.Is(err, ErrShadowPinnedFull) {
		t.Fatalf("third pinned fixture: %v", err)
	}
	expect(ids("a", "app"), "good1", "good2", "pin", "pin2", "spam18", "spam19")

	// Other tenants and apps share nothing, even under equal IDs.
	must(put("b", "app", "good1", "bob", 1, false, `{"b":1}`))
	must(put("a", "other", "good1", "alice", 1, false, `{"o":1}`))
	expect(ids("b", "app"), "good1")
	if ok, err := st.DeleteShadowTraffic(ctx, "b", "app", "pin"); ok || err != nil {
		t.Fatalf("deleted another tenant's fixture: %v %v", ok, err)
	}
	if ok, err := st.DeleteShadowTraffic(ctx, "a", "app", "good1"); !ok || err != nil {
		t.Fatalf("delete: %v %v", ok, err)
	}
	expect(ids("b", "app"), "good1")
	expect(ids("a", "other"), "good1")

	rec := func(tenant, app, id, body string) ShadowRecord {
		return ShadowRecord{Tenant: tenant, App: app, ID: id, CreatedAt: "t1", JSON: body}
	}
	must(st.AddShadowDisengagement(ctx, rec("a", "app", "d1", `{"a":1}`)))
	must(st.AddShadowDisengagement(ctx, rec("b", "app", "d1", `{"b":1}`)))
	if d, err := st.GetShadowDisengagement(ctx, "a", "d1"); err != nil || d != rec("a", "app", "d1", `{"a":1}`) {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := st.GetShadowDisengagement(ctx, "c", "d1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign tenant: %v", err)
	}
	if ds, err := st.ListShadowDisengagements(ctx, "b", "app"); err != nil || len(ds) != 1 || ds[0].JSON != `{"b":1}` {
		t.Fatalf("%+v %v", ds, err)
	}

	for _, want := range []bool{true, false} { // the second time nothing changes
		if added, err := st.AddShadowRule(ctx, rec("a", "app", "r1", fmt.Sprintf(`{"first":%v}`, want))); err != nil || added != want {
			t.Fatalf("added %v %v, want %v", added, err, want)
		}
	}
	if ok, err := st.RetireShadowRule(ctx, "b", "r1", "mallory", "t9"); ok || err != nil {
		t.Fatalf("another tenant retired a rule: %v %v", ok, err)
	}
	if r, err := st.GetShadowRule(ctx, "a", "r1"); err != nil || r.JSON != `{"first":true}` || r.RetiredAt != "" {
		t.Fatalf("%+v %v", r, err)
	}
	for _, want := range []bool{true, false} {
		if ok, err := st.RetireShadowRule(ctx, "a", "r1", fmt.Sprintf("s-%v", want), "t9"); ok != want || err != nil {
			t.Fatalf("retire: %v %v, want %v", ok, err, want)
		}
	}
	if rs, err := st.ListShadowRules(ctx, "a", "app"); err != nil || len(rs) != 1 || rs[0].RetiredBy != "s-true" || rs[0].RetiredAt != "t9" {
		t.Fatalf("%+v %v", rs, err)
	}
	if rs, err := st.ListShadowRules(ctx, "b", "app"); err != nil || len(rs) != 0 {
		t.Fatalf("another tenant's rules: %+v %v", rs, err)
	}
}

func TestShadowStoreSQLite(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range v10Downgrade {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	runShadowStoreSuite(t, st)
	runRuleStoreSuite(t, st)
	_ = st.Close()
	if st, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if all, err := st.ListShadowTraffic(context.Background(), "a", "app"); err != nil || len(all) != 5 {
		t.Fatalf("after reopening: %d %v", len(all), err)
	}
}

func TestShadowStorePostgres(t *testing.T) {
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
	schema := fmt.Sprintf("seigo_v10_%d", time.Now().UnixNano())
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
	for _, q := range v10Downgrade {
		if _, err := pg.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	_ = pg.Close()
	if pg, err = OpenPostgres(ctx, dsn+sep+"search_path="+schema); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	runShadowStoreSuite(t, pg)
	runRuleStoreSuite(t, pg)
	_ = pg.Close()
	if pg, err = OpenPostgres(ctx, dsn+sep+"search_path="+schema); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Close() }()
	if all, err := pg.ListShadowTraffic(ctx, "a", "app"); err != nil || len(all) != 5 {
		t.Fatalf("after reopening: %d %v", len(all), err)
	}
}
