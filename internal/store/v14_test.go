package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
)

// runRuleStoreSuite covers migration v14 on a store that was upgraded.
func runRuleStoreSuite(t *testing.T, st ShadowStore) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(tenant, app, id, mode string) {
		t.Helper()
		_, err := st.AddShadowRule(ctx, ShadowRecord{Tenant: tenant, App: app, ID: id, CreatedAt: "t0", JSON: `{}`, Mode: mode})
		must(err)
	}
	add("v14-a", "app", "r1", "observe")
	add("v14-a", "app2", "r2", "")
	add("v14-b", "app", "r1", "enforce")
	modes := func(tenant string) string {
		t.Helper()
		all, err := st.ListActiveShadowRules(ctx, tenant)
		must(err)
		out := ""
		for _, r := range all {
			if r.Tenant != tenant {
				t.Fatalf("a rule of tenant %s", r.Tenant)
			}
			out += r.ID + "=" + r.Mode + " "
		}
		return out
	}
	expect := func(got, want string) {
		t.Helper()
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	expect(modes("v14-a"), "r1=observe r2=enforce ") // no mode means enforce
	expect(modes("v14-b"), "r1=enforce ")
	expect(modes("v14-c"), "")

	for _, c := range []struct {
		tenant, id string
		ok         bool
	}{{"v14-a", "r1", true}, {"v14-c", "r1", false}, {"v14-a", "none", false}} {
		if ok, err := st.SetShadowRuleMode(ctx, c.tenant, c.id, "enforce", "s2", "t1"); err != nil || ok != c.ok {
			t.Fatalf("%+v: %v %v", c, ok, err)
		}
	}
	expect(modes("v14-a"), "r1=enforce r2=enforce ")
	if ok, err := st.RetireShadowRule(ctx, "v14-a", "r2", "steward", "t2"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := st.SetShadowRuleMode(ctx, "v14-a", "r2", "observe", "s2", "t3"); ok || err != nil {
		t.Fatalf("the mode of a retired rule changed: %v %v", ok, err)
	}
	expect(modes("v14-a"), "r1=enforce ")

	catch := func(tenant, rule, id, mode string, keep int) {
		t.Helper()
		must(st.RecordRuleCatch(ctx, RuleCatch{Tenant: tenant, App: "app", RuleID: rule, ID: id, Mode: mode, Surface: "proxy", Principal: "agent", CaughtAt: "t" + id}, keep))
	}
	stats := func(tenant string) string {
		t.Helper()
		all, err := st.ListRuleStats(ctx, tenant, "app")
		must(err)
		out := ""
		for _, s := range all {
			out += fmt.Sprintf("%s:%d/%d=%d f%d ", s.RuleID, s.Blocked, s.Observed, s.CatchCount, s.FalseRejects)
		}
		return out
	}
	// The same thing counts once. A refusal replaces an observation, and never
	// the other way round.
	catch("v14-a", "r1", "run1", "observe", 10)
	catch("v14-a", "r1", "run1", "observe", 10)
	expect(stats("v14-a"), "r1:0/1=1 f0 ")
	catch("v14-a", "r1", "run1", "enforce", 10)
	catch("v14-a", "r1", "run1", "enforce", 10)
	catch("v14-a", "r1", "run1", "observe", 10)
	expect(stats("v14-a"), "r1:1/0=1 f0 ")
	expect(stats("v14-b"), "")
	// Another tenant cannot mark it, while nobody has marked it yet.
	if _, err := st.MarkRuleFalseReject(ctx, "v14-b", "r1", "run1", "eve", "t9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another tenant marked a catch: %v", err)
	}
	expect(stats("v14-a"), "r1:1/0=1 f0 ")

	// Many writers at once lose nothing, also when some mark false rejects.
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for i := range 40 {
		wg.Go(func() {
			c := RuleCatch{Tenant: "v14-a", App: "app", RuleID: "r1", ID: fmt.Sprintf("c%02d", i/2), Mode: "observe", CaughtAt: fmt.Sprintf("u%02d", i/2)}
			errs <- st.RecordRuleCatch(ctx, c, 1000)
			_, err := st.MarkRuleFalseReject(ctx, "v14-a", "r1", "run1", "steward", "t9")
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(err)
	}
	expect(stats("v14-a"), "r1:1/20=21 f1 ")

	// Another tenant cannot see it.
	if all, err := st.ListRuleCatches(ctx, "v14-b", "r1", 100); err != nil || len(all) != 0 {
		t.Fatalf("another tenant's catches: %v %v", all, err)
	}
	all, err := st.ListRuleCatches(ctx, "v14-a", "r1", 100)
	must(err)
	if len(all) != 21 || all[0].ID != "c19" || all[20].ID != "run1" || all[20].FalseBy != "steward" || all[20].Mode != "enforce" {
		t.Fatalf("%+v", all)
	}
	// The list is bounded, the counters are not.
	catch("v14-a", "r1", "zz", "enforce", 5)
	if all, err = st.ListRuleCatches(ctx, "v14-a", "r1", 100); err != nil || len(all) != 5 {
		t.Fatalf("%d catches are kept, %v", len(all), err)
	}
	expect(stats("v14-a"), "r1:2/20=22 f1 ")
	// A catch that is gone cannot be marked, and counts again if it comes back.
	if _, err := st.MarkRuleFalseReject(ctx, "v14-a", "r1", "run1", "steward", "t9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a catch that is gone: %v", err)
	}
	catch("v14-a", "r1", "run1", "observe", 5)
	expect(stats("v14-a"), "r1:2/21=23 f1 ")
	if st.RecordRuleCatch(ctx, RuleCatch{App: "app", RuleID: "r1", ID: "x"}, 5) == nil {
		t.Fatal("a catch without a tenant was stored")
	}
}

// A rule that was made before v14 goes on refusing after the upgrade.
func TestUpgradeKeepsRulesEnforced(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE shadow_rule_catches`, `DROP TABLE shadow_rule_stats`, `ALTER TABLE shadow_rules DROP COLUMN mode`,
		`ALTER TABLE shadow_rules DROP COLUMN mode_by`, `ALTER TABLE shadow_rules DROP COLUMN mode_at`, `DELETE FROM schema_migrations WHERE version = 14`,
		`INSERT INTO shadow_rules (tenant_id, id, app, created_at, rule_json) VALUES ('default', 'old', 'app', 't', '{}')`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	_ = st.Close()
	if st, err = Open(filepath.Clean(dir)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if all, err := st.ListActiveShadowRules(context.Background(), "default"); err != nil || len(all) != 1 || all[0].Mode != "enforce" {
		t.Fatalf("%+v %v", all, err)
	}
}
