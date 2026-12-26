package shadow

import (
	"context"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// cluster is a connection to the throwaway cluster of the tests. See
// server.TestShadowProductionPostgres for the setup.
type cluster struct {
	*dbConn
	t   *testing.T
	dsn string
}

func openCluster(t *testing.T) cluster {
	t.Helper()
	dsn := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	c := cluster{t: t, dsn: dsn}.connect(dsn)
	open, err := c.strings(t.Context(), "SELECT quote_ident(datname) FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range open {
		c.run("REVOKE CONNECT ON DATABASE " + name + " FROM PUBLIC")
	}
	return c
}

func (c cluster) connect(dsn string) cluster {
	c.t.Helper()
	conn, err := openConn(context.Background(), "postgres", dsn)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(conn.close)
	return cluster{conn, c.t, c.dsn}
}

// address is another database of the cluster, for the superuser if user is "".
func (c cluster) address(user, password, database string) string {
	u, err := url.Parse(c.dsn)
	if err != nil {
		c.t.Fatal("bad DSN")
	}
	if u.Path = "/" + database; user != "" {
		u.User = url.UserPassword(user, password)
	}
	return u.String()
}

func (c cluster) run(qs ...string) {
	c.t.Helper()
	for _, q := range qs {
		if err := c.exec(context.Background(), q); err != nil {
			c.t.Fatalf("%s: %v", q, err)
		}
	}
}

// drops runs qs now, for what an earlier run left, and at the end.
func (c cluster) drops(qs ...string) {
	c.t.Helper()
	c.run(qs...)
	c.t.Cleanup(func() {
		last := cluster{t: c.t, dsn: c.dsn}.connect(c.dsn)
		defer last.close()
		last.run(qs...)
	})
}

func (c cluster) text(q string) string {
	c.t.Helper()
	s, err := c.scalar(context.Background(), "SELECT ("+q+")::text")
	if err != nil {
		c.t.Fatalf("%s: %v", q, err)
	}
	return s
}

// inTemplate changes a frozen template, as nobody should.
func (c cluster) inTemplate(name string, qs ...string) {
	c.t.Helper()
	c.run("ALTER DATABASE " + name + " ALLOW_CONNECTIONS true")
	in := c.connect(c.address("", "", name))
	in.run(qs...)
	in.close()
	c.run("ALTER DATABASE " + name + " ALLOW_CONNECTIONS false")
}

// Without a word of the operator, only cloned files will do.
func TestCopyMethod(t *testing.T) {
	for _, c := range []struct {
		version    int
		configured string
		want       string
		ok         bool
	}{{180000, "", "clone", true}, {180003, "clone", "clone", true}, {180000, "copy", "copy", true}, {170005, "", "", false}, {150000, "", "", false}, {170005, "clone", "", false},
		{170005, "copy", "", true}, {150000, "copy", "", true}, {140018, "copy", "", false}, {140018, "", "", false}} {
		if got, err := copyMethod(c.version, c.configured); got != c.want || (err == nil) != c.ok {
			t.Errorf("%+v: %q %v", c, got, err)
		}
	}
}

func TestShadowTemplatePostgres(t *testing.T) {
	root := openCluster(t)
	ctx := t.Context()
	root.drops("SELECT 'x'", "DROP DATABASE IF EXISTS gold_shop WITH (FORCE)", "DROP DATABASE IF EXISTS gold_home WITH (FORCE)", "DROP DATABASE IF EXISTS seigo_shadow_gold WITH (FORCE)",
		"DROP DATABASE IF EXISTS seigo_verify_gold WITH (FORCE)", "DROP ROLE IF EXISTS seigo_shadow_gold", "DROP ROLE IF EXISTS seigo_verify_gold")
	// Neither production's login nor the one that makes the copies is a superuser.
	for _, role := range []string{"gold_owner", "gold_admin"} {
		if root.text("SELECT count(*) FROM pg_roles WHERE rolname='"+role+"'") == "0" {
			root.run("CREATE ROLE " + role)
		}
	}
	golden := func() []string {
		names, err := root.strings(ctx, `SELECT datname FROM pg_database WHERE datname='gold_tpl' OR datname LIKE 'seigo\_golden\_%' UNION ALL SELECT rolname FROM pg_roles WHERE rolname LIKE 'seigo\_golden\_%' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	sweep := func() {
		c := cluster{t: t, dsn: root.dsn}.connect(root.dsn)
		defer c.close()
		names, _ := c.strings(context.Background(), `SELECT datname FROM pg_database WHERE datname='gold_tpl' OR datname LIKE 'seigo\_golden\_%'`)
		for _, n := range names {
			c.run("ALTER DATABASE "+n+" IS_TEMPLATE false", "DROP DATABASE "+n)
		}
		roles, _ := c.strings(context.Background(), `SELECT rolname FROM pg_roles WHERE rolname LIKE 'seigo\_golden\_%'`)
		for _, n := range append(roles, "gold_admin", "gold_owner") {
			c.run("DROP ROLE IF EXISTS " + n)
		}
	}
	sweep()
	t.Cleanup(func() {
		c := cluster{t: t, dsn: root.dsn}.connect(root.dsn)
		c.run("DROP DATABASE IF EXISTS gold_shop WITH (FORCE)", "DROP DATABASE IF EXISTS gold_home WITH (FORCE)")
		c.close()
		sweep()
	})
	root.run("CREATE ROLE gold_owner LOGIN PASSWORD 'CANARYprod'", "CREATE DATABASE gold_shop OWNER gold_owner", "REVOKE CONNECT ON DATABASE gold_shop FROM PUBLIC",
		"CREATE ROLE gold_admin LOGIN CREATEDB CREATEROLE PASSWORD 'CANARYadmin'", "CREATE DATABASE gold_home OWNER gold_admin", "REVOKE CONNECT ON DATABASE gold_home FROM PUBLIC")
	shop := root.connect(root.address("gold_owner", "CANARYprod", "gold_shop")) // stays connected
	shop.run("CREATE TABLE invoices (id serial PRIMARY KEY, cents int)", "INSERT INTO invoices (cents) SELECT g FROM generate_series(1, 1000) g",
		"CREATE FUNCTION total() RETURNS bigint LANGUAGE sql AS 'SELECT sum(cents) FROM invoices'")
	t.Setenv("GOLD_SHOP", root.address("gold_owner", "CANARYprod", "gold_shop"))
	t.Setenv("GOLD_ADMIN", root.address("gold_admin", "CANARYadmin", "gold_home"))
	method := "copy"
	if v, _ := strconv.Atoi(root.text("current_setting('server_version_num')")); v >= 180000 {
		method = "" // clone
	}
	cfg := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "GOLD_SHOP", PGBinDir: os.Getenv("SEIGO_SHADOW_PG_BIN"),
		Branch: &config.ShadowBranch{Provider: "pg_template", DSNEnv: "GOLD_ADMIN", Template: "gold_tpl", FileCopyMethod: method}}
	p, err := openBranches(cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	const shadow, verify = "seigo_shadow_gold", "seigo_verify_gold"
	refused := func(why string) {
		t.Helper()
		if _, err := p.Create(ctx, shadow, BranchBase{}); err == nil || !strings.Contains(err.Error(), why) || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%v, want %q", err, why)
		}
		if left, err := p.Inspect(ctx, shadow); err != nil || left != nil {
			t.Errorf("%s: left behind %+v, %v", why, left, err)
		}
	}

	// Without a template there is no copy, and no other way is tried.
	if _, err := p.Prepare(ctx); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("%v", err)
	}
	refused("does not exist")
	// A database under that name that Seigo did not make is not replaced.
	root.run("CREATE DATABASE gold_tpl OWNER gold_admin", "REVOKE CONNECT ON DATABASE gold_tpl FROM PUBLIC")
	oid := root.text("SELECT oid FROM pg_database WHERE datname='gold_tpl'")
	if _, err := RefreshTemplate(ctx, cfg); err == nil || !strings.Contains(err.Error(), "not made by") || root.text("SELECT oid FROM pg_database WHERE datname='gold_tpl'") != oid {
		t.Errorf("a foreign database: %v", err)
	}
	refused("no golden template") // it takes connections
	root.run("DROP DATABASE gold_tpl")

	first, err := RefreshTemplate(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := root.text("SELECT concat_ws(' ', datistemplate, datallowconn, pg_get_userbyid(datdba)) FROM pg_database WHERE datname='gold_tpl'"); got != "t f gold_admin" {
		t.Errorf("the template is %s", got)
	}
	if got := root.text(`SELECT string_agg(concat_ws(' ', rolcanlogin, rolsuper, rolpassword IS NULL), ',') FROM pg_authid WHERE rolname LIKE 'seigo\_golden\_%'`); got != "f f t" {
		t.Errorf("the owner of the template's tables is %s", got)
	}
	base, err := p.Prepare(ctx)
	if err != nil || base != (BranchBase{Source: "gold_tpl", Point: first}) {
		t.Fatalf("%+v %v", base, err)
	}
	a, err := p.Create(ctx, shadow, base)
	if err != nil {
		t.Fatal(err)
	}
	agent := root.connect(a.Access.Database)
	if got := agent.text("total()"); got != "500500" {
		t.Errorf("the copy has %s", got)
	}
	agent.run("UPDATE invoices SET cents = 0", "ALTER TABLE invoices ADD COLUMN mine int", "DROP FUNCTION total()", "CREATE TABLE more (id int)")
	if got := agent.text("SELECT concat_ws(' ', rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolconnlimit, (SELECT datconnlimit FROM pg_database WHERE datname=current_database())) FROM pg_roles WHERE rolname=current_user"); got != "f f f f 16 16" {
		t.Errorf("the login of the copy is %s", got)
	}
	for _, name := range []string{"gold_shop", "gold_home", "gold_tpl", "postgres", "template1"} {
		u, _ := url.Parse(a.Access.Database)
		u.Path = "/" + name
		if c, err := openConn(ctx, "postgres", u.String()); err == nil {
			c.close()
			t.Errorf("the login of the copy opens %s", name)
		}
	}
	// The second copy is made of the template and not of the first one.
	b, err := p.Create(ctx, verify, a.Base)
	if err != nil {
		t.Fatal(err)
	}
	second := root.connect(b.Access.Database)
	if got := second.text("SELECT total()||' '||(SELECT count(*) FROM information_schema.columns WHERE table_name='invoices')"); got != "500500 2" {
		t.Errorf("the second copy has %s", got)
	}
	if got := shop.text("total()"); got != "500500" {
		t.Errorf("production has %s", got)
	}
	u, _ := url.Parse(b.Access.Database)
	u.Path = "/" + shadow
	if c, err := openConn(ctx, "postgres", u.String()); err == nil {
		c.close()
		t.Error("one copy's login opens the other copy")
	}

	// The agent's copy still has production's schema after a refresh, and new
	// copies have the new one.
	shop.run("ALTER TABLE invoices ADD COLUMN note text")
	next, err := RefreshTemplate(ctx, cfg)
	if err != nil || next == first {
		t.Fatalf("generation %s after %s, %v", next, first, err)
	}
	if got := golden(); len(got) != 2 { // the template, and the owner of its tables
		t.Errorf("after a refresh there are %v", got)
	}
	if got := agent.text("SELECT count(*) FROM more"); got != "0" {
		t.Error("a refresh broke a copy")
	}
	second.close()
	if err := dropBranch(ctx, p, verify); err != nil {
		t.Fatal(err)
	}
	if b, err = p.Create(ctx, verify, a.Base); err != nil || b.Base.Point != next {
		t.Fatalf("%+v %v", b, err)
	}
	for _, name := range []string{shadow, verify} { // with an open connection
		if err := dropBranch(ctx, p, name); err != nil {
			t.Error(err)
		}
	}
	if n := root.text("SELECT (SELECT count(*) FROM pg_database WHERE datname LIKE '%gold' AND datname LIKE 'seigo%')+(SELECT count(*) FROM pg_roles WHERE rolname LIKE 'seigo%\\_gold')"); n != "0" {
		t.Errorf("%s databases and roles left", n)
	}

	// What makes a template unsafe.
	root.run("ALTER DATABASE gold_tpl ALLOW_CONNECTIONS true")
	refused("no golden template")
	root.run("ALTER DATABASE gold_tpl ALLOW_CONNECTIONS false")
	root.inTemplate("gold_tpl", "CREATE EXTENSION IF NOT EXISTS postgres_fdw", "CREATE SERVER way_out FOREIGN DATA WRAPPER postgres_fdw")
	refused("foreign server way_out")
	root.inTemplate("gold_tpl", "DROP SERVER way_out", "CREATE FUNCTION as_superuser() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
	refused("as_superuser")
	root.inTemplate("gold_tpl", "DROP FUNCTION as_superuser()", "GRANT CREATE ON SCHEMA public TO gold_admin", "CREATE TABLE of_admin (id int)", "ALTER TABLE of_admin OWNER TO gold_admin")
	refused("owns no database")

	// A refresh that fails leaves the old template.
	t.Setenv("GOLD_SHOP", root.address("gold_owner", "CANARYwrong", "gold_shop"))
	if _, err := RefreshTemplate(ctx, cfg); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("%v", err)
	}
	if now, err := p.Prepare(ctx); err != nil || now.Point != next {
		t.Errorf("%+v %v", now, err)
	}
}
