package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/shadow"
)

func TestShadowRefreshTemplateCommand(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("CLI_TEST_SHOP", "postgres://u:CANARY@127.0.0.1:1/shop?sslmode=disable")
	t.Setenv("CLI_TEST_COPIES", "postgres://u:CANARY@127.0.0.1:1/copies?sslmode=disable")
	path := filepath.Join(t.TempDir(), "seigo.yaml")
	if err := os.WriteFile(path, []byte(`version: 1
shadow:
  apps:
    plain: { stewards: [ops], verify_command: ["true"], database: { driver: postgres, dsn_env: CLI_TEST_SHOP } }
    gold: { stewards: [ops], verify_command: ["true"], database: { driver: postgres, dsn_env: CLI_TEST_SHOP, branch: { provider: pg_template, dsn_env: CLI_TEST_COPIES, template: shop_golden } } }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"refresh-template"}, 2, "usage:"},
		{[]string{"refresh-template", "--config", path, "--app", "other"}, 1, "no shadow app other"},
		{[]string{"refresh-template", "--config", path, "--app", "plain"}, 1, "no branch provider pg_template"},
		{[]string{"refresh-template", "--config", path, "--app", "gold"}, 1, "error:"}, // nobody listens there
		{[]string{"refresh-template", "--config", path + "x", "--app", "gold"}, 1, "error:"},
	} {
		var out, errs bytes.Buffer
		if code := runShadowCmd(c.args, &out, &errs); code != c.code || !strings.Contains(errs.String(), c.want) || strings.Contains(errs.String(), "CANARY") || out.Len() != 0 {
			t.Errorf("%v: exit %d, %s%s", c.args, code, out.String(), errs.String())
		}
	}
}

func TestShowTellsAboutTheCopy(t *testing.T) {
	show := func(r *shadow.Report) string {
		var out strings.Builder
		printSession(&out, &shadow.Session{Report: r}, func(name, value string) { out.WriteString(name + "=" + value + "\n") })
		return out.String()
	}
	got := show(&shadow.Report{DatabaseCopy: &shadow.DatabaseCopy{Made: true, Base: &shadow.BranchBase{Provider: "pg_template", Source: "gold"}},
		Migration: &shadow.MigrationTelemetry{Locks: []shadow.RelationLock{{RelationChange: shadow.RelationChange{Relation: "public.t", Kind: "table"}, Mode: "ACCESS EXCLUSIVE"},
			{RelationChange: shadow.RelationChange{Relation: "public.fresh", Kind: "table"}, Mode: "SHARE", New: true}},
			Rewrites: []shadow.RelationChange{{Relation: "public.t", Kind: "table"}}, Rows: []shadow.RowDelta{{Relation: "public.t", Updated: 7}}, NotObserved: []string{"something"}, Omitted: 2}})
	for _, want := range []string{"Database copy=made by pg_template gold", "Lock=ACCESS EXCLUSIVE on table public.t", "Rewrites=table public.t", "Rows=public.t: 0 inserted, 7 updated, 0 deleted", "Not observed=something", "Omitted=2 more entries"} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "fresh") {
		t.Error("a new table is shown as locked")
	}
	if got := show(&shadow.Report{DatabaseCopy: &shadow.DatabaseCopy{Skipped: "nothing to do"}}); !strings.Contains(got, "Database copy=skipped: nothing to do\n") {
		t.Errorf("%s", got)
	}
}
