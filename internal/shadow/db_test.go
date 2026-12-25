package shadow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestDSNNamesOneHost(t *testing.T) {
	for dsn, ok := range map[string]bool{
		"postgres://u:p@db1/app":                              true,
		"postgres://u:p@db1:5433/app?sslmode=prefer":          true, // pgx lists it twice, with and without TLS
		"postgres://u:p@db1,db2/app":                          false,
		"postgres://u:p@db1:5432,db1:5433/app":                false,
		"postgres://u:p@db1,db2/app?sslmode=disable":          false,
		"postgres://u:p@/app?host=db1,db2&sslmode=disable":    false,
		"postgres://u:p@db1/app?host=db1,db2&sslmode=disable": false,
	} {
		t.Setenv("ONE_HOST_DSN", dsn)
		if _, _, _, err := readDSN("ONE_HOST_DSN"); (err == nil) != ok {
			t.Errorf("%s: %v", dsn, err)
		} else if err != nil && strings.Contains(err.Error(), "u:p") {
			t.Error("the error shows the password")
		}
	}
}

// Nothing listens at these addresses: a mismatch must be found before any
// connection is made, and must not count as cleaned up.
func TestCleanupRefusesAnotherDatabase(t *testing.T) {
	t.Setenv("MOVED_DSN", "postgres://u:p@127.0.0.1:1/app?sslmode=disable")
	pg := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "MOVED_DSN"}
	here, err := openDatabase(pg)
	if err != nil {
		t.Fatal(err)
	}
	same, _ := here.identity()
	for name, c := range map[string]struct {
		db    *config.ShadowDatabase
		dest  string
		moved bool
	}{
		"same": {pg, same, false}, "other": {pg, "other", true}, "unknown": {pg, "", true},
		"removed": {nil, same, true}, "now SQLite": {&config.ShadowDatabase{Driver: "sqlite", Path: "/x"}, same, true},
	} {
		m := &Manager{Options: Options{Dir: t.TempDir()}}
		s := &Session{ID: "s", Surfaces: Surfaces{Database: true}, DatabaseDriver: "postgres", Destinations: map[string]string{"database": c.dest}}
		err := m.removeResources(context.Background(), config.ShadowApp{Database: c.db}, s)
		if err == nil || errors.Is(err, errMovedDatabase) != c.moved { // "same" fails to connect
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestPostgresDigests changes one property at a time that decides how code in
// the database runs. See server.TestShadowProductionPostgres for the setup.
func TestPostgresDigests(t *testing.T) {
	dsn := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	ctx := context.Background()
	c, err := openConn(ctx, "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.begin(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.rollback() // the cluster stays as it was
	exec := func(q string) {
		t.Helper()
		if err := c.exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	read := func() (schema, content, owners string) {
		t.Helper()
		st, err := c.state(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if owners, err = c.owners(ctx); err != nil {
			t.Fatal(err)
		}
		return must(st.schemaDigest()), must(st.digest()), owners
	}
	for _, q := range []string{"CREATE ROLE digest_role", "CREATE TABLE digest_t (id serial)", "CREATE SEQUENCE digest_s",
		"CREATE POLICY p ON digest_t USING (true)", "CREATE FUNCTION digest_f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"CREATE FUNCTION digest_e() RETURNS event_trigger LANGUAGE plpgsql AS 'BEGIN END'",
		"CREATE EVENT TRIGGER digest_ev ON ddl_command_end WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION digest_e()"} {
		exec(q)
	}
	for _, x := range []struct {
		q                      string
		schema, content, owner bool // what must change
	}{
		{"SELECT 1", false, false, false},
		{"ALTER POLICY p ON digest_t TO digest_role", true, true, false},
		{"ALTER FUNCTION digest_f() SECURITY DEFINER", true, true, false},
		{"ALTER FUNCTION digest_f() OWNER TO digest_role", false, false, true},
		{"ALTER TABLE digest_t OWNER TO digest_role", false, false, true},
		{"DROP EVENT TRIGGER digest_ev; CREATE EVENT TRIGGER digest_ev ON ddl_command_end WHEN TAG IN ('CREATE VIEW') EXECUTE FUNCTION digest_e()", true, true, false},
		{"ALTER SEQUENCE digest_s INCREMENT 5", true, true, false},
		{"ALTER SEQUENCE digest_s MAXVALUE 1000", true, true, false},
		{"ALTER SEQUENCE digest_s CYCLE", true, true, false},
		{"ALTER SEQUENCE digest_s START 2", true, true, false}, // the position stays
		{"ALTER SEQUENCE digest_s MINVALUE -5", true, true, false},
		{"ALTER SEQUENCE digest_s AS integer", true, true, false},
		{"SELECT nextval('digest_s')", false, true, false}, // 1, not called -> 1, called
		{"SELECT nextval('digest_s')", false, true, false},
		{"INSERT INTO digest_t DEFAULT VALUES; DELETE FROM digest_t", false, true, false}, // only the serial moved
	} {
		s0, c0, o0 := read()
		exec(x.q)
		s1, c1, o1 := read()
		if (s0 != s1) != x.schema || (c0 != c1) != x.content || (o0 != o1) != x.owner {
			t.Errorf("%s: schema %v, content %v, owners %v", x.q, s0 != s1, c0 != c1, o0 != o1)
		}
	}
}

// TestCloneRoleIsLimited clones a throwaway production and looks at what its
// login may do. See server.TestShadowProductionPostgres for the setup.
func TestCloneRoleIsLimited(t *testing.T) {
	admin := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	ctx := t.Context()
	root, err := openConn(ctx, "postgres", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	exec := func(qs ...string) {
		t.Helper()
		for _, q := range qs {
			if err := root.exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	exec("DROP DATABASE IF EXISTS limits", "CREATE DATABASE limits")
	t.Cleanup(func() { _ = root.exec(context.Background(), "DROP DATABASE IF EXISTS limits WITH (FORCE)") })
	open, err := root.strings(ctx, "SELECT quote_ident(datname) FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range open {
		exec("REVOKE CONNECT ON DATABASE " + name + " FROM PUBLIC")
	}
	dsn, u, cfg, err := parseDSN("test", strings.Replace(admin, "/postgres?", "/limits?", 1))
	if err != nil {
		t.Fatal(err)
	}
	db := pgDB{dsn: dsn, url: u, cfg: cfg, binDir: os.Getenv("SEIGO_SHADOW_PG_BIN")}
	file, name := filepath.Join(t.TempDir(), "snapshot"), "seigo_shadow_limits"
	if err := db.snapshot(ctx, file); err != nil {
		t.Fatal(err)
	}
	access, err := db.clone(ctx, file, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.drop(context.Background(), name) })
	attrs, err := root.scalar(ctx, `SELECT concat_ws(' ', rolconnlimit, rolbypassrls, rolsuper, (SELECT datconnlimit FROM pg_database WHERE datname = rolname),
		(SELECT rolpassword LIKE 'SCRAM-SHA-256$4096:%' FROM pg_authid a WHERE a.oid = r.oid)) FROM pg_roles r WHERE rolname = '`+name+`'`)
	if err != nil || attrs != "16 f f 16 t" {
		t.Fatalf("role: %q, %v", attrs, err)
	}
	// The password that the agent gets opens the clone, up to the limit.
	var last error
	for i := range cloneConnections + 1 {
		c, err := access.open(ctx)
		if last = err; err != nil {
			if i != cloneConnections {
				t.Fatalf("connection %d: %v", i+1, err)
			}
			break
		}
		defer c.close()
		if got, err := c.scalar(ctx, "SELECT concat_ws(' ', current_setting('statement_timeout'), current_setting('lock_timeout'), current_setting('idle_in_transaction_session_timeout'))"); err != nil || got != "2min 10s 1min" {
			t.Fatalf("settings: %q, %v", got, err)
		}
	}
	if last == nil {
		t.Fatal("the clone took more connections than its limit")
	}
}

func TestScramVerifierHidesThePassword(t *testing.T) {
	a, err1 := scramVerifier("secret-password")
	b, err2 := scramVerifier("secret-password")
	if err1 != nil || err2 != nil || a == b || strings.Contains(a, "secret-password") || !strings.HasPrefix(a, "SCRAM-SHA-256$4096:") {
		t.Fatal(a, b, err1, err2)
	}
}
