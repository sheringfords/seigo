package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"fmt"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// TestShadowProductionPostgres needs a throwaway cluster that authenticates by
// password: SEIGO_SHADOW_PG_DSN is a superuser URL and SEIGO_SHADOW_PG_BIN the
// directory of psql, pg_dump and pg_restore.
func TestShadowProductionPostgres(t *testing.T) {
	admin, bin := os.Getenv("SEIGO_SHADOW_PG_DSN"), os.Getenv("SEIGO_SHADOW_PG_BIN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	open := func(dsn string) *sql.DB {
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal("open PostgreSQL")
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	exec := func(db *sql.DB, qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	text := func(db *sql.DB, q string) string {
		t.Helper()
		var s string
		if err := db.QueryRow(q).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	root := open(admin)
	exec(root, "DROP DATABASE IF EXISTS shop", "DROP ROLE IF EXISTS shop_owner",
		"CREATE ROLE shop_owner LOGIN CREATEDB CREATEROLE PASSWORD 'prod-password'", "CREATE DATABASE shop OWNER shop_owner")
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal("bad DSN")
	}
	u.User, u.Path = url.UserPassword("shop_owner", "prod-password"), "/shop"
	t.Setenv("SHADOW_TEST_PG_DSN", u.String())
	prod := open(u.String()) // stays connected throughout, like a live application
	exec(prod, `CREATE TYPE status AS ENUM ('open','paid')`,
		`CREATE TABLE customers (id int PRIMARY KEY, name text NOT NULL)`,
		`CREATE TABLE invoices (id serial PRIMARY KEY, customer_id int NOT NULL REFERENCES customers DEFERRABLE INITIALLY DEFERRED, amount_cents int NOT NULL CHECK (amount_cents >= 0), status status NOT NULL DEFAULT 'open', created timestamptz NOT NULL DEFAULT now())`,
		`CREATE VIEW owed AS SELECT customer_id, sum(amount_cents) AS cents FROM invoices GROUP BY 1`,
		`INSERT INTO customers VALUES (1,'Ada'),(2,'Lin')`, `INSERT INTO invoices (customer_id, amount_cents) VALUES (1,10000),(1,2500),(2,7000)`)
	state := func() string {
		return text(prod, `SELECT (SELECT string_agg(column_name, ',' ORDER BY table_name, ordinal_position) FROM information_schema.columns WHERE table_schema='public' AND table_name<>'seigo_shadow_promotions')
			||' '||(SELECT string_agg(id||':'||amount_cents, ',' ORDER BY id) FROM invoices)`)
	}

	w := newShadowWorld(t)
	db := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "SHADOW_TEST_PG_DSN", PGBinDir: bin, Invariants: []config.ShadowInvariant{
		{Name: "every invoice has a customer", Query: "SELECT count(*) FROM invoices LEFT JOIN customers c ON c.id = customer_id WHERE c.id IS NULL", Equals: "0"}}}
	app := w.cfg.Shadow.Apps["billing"]
	app.Database = db
	app.VerifyCommand = []string{"sh", "-c", `test -f migrations/001_init.sql && test "$(` + filepath.Join(bin, "psql") + ` "$SEIGO_SHADOW_DATABASE" -Atc "SELECT count(*) FROM invoices WHERE refunded_cents IS NULL")" = 0`}
	w.cfg.Shadow.Apps["billing"] = app
	support := w.cfg.Shadow.Apps["support"]
	support.Database = db
	w.cfg.Shadow.Apps["support"] = support
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.cfg.RegisterBrokerEnv()
	leftovers := func() string {
		return text(root, `SELECT coalesce((SELECT string_agg(datname, ',') FROM pg_database WHERE datname ~ '^seigo_(shadow|verify|base)_'),'')||coalesce((SELECT string_agg(rolname, ',') FROM pg_roles WHERE rolname ~ '^seigo_(shadow|verify|base)_'),'')`)
	}

	// No database of the cluster may be open to every role.
	exec(root, "REVOKE CONNECT ON DATABASE shop FROM PUBLIC", "GRANT CONNECT ON DATABASE postgres TO PUBLIC") // also after an earlier run
	w.takeLog()
	res := w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`)
	logged := w.takeLog()
	if res.code != 500 || !strings.Contains(res.Det, "The server log has the reason under reference ") || !strings.Contains(logged, "REVOKE CONNECT") || strings.Contains(logged, "shop") {
		t.Fatalf("clone in a cluster with open databases: %d %s (log: %s)", res.code, res.raw, logged)
	}
	if l := leftovers(); l != "" {
		t.Fatalf("a failed creation left %s", l)
	}
	rows, err := root.Query("SELECT quote_ident(datname) FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	var revokes []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		revokes = append(revokes, "REVOKE CONNECT ON DATABASE "+n+" FROM PUBLIC")
	}
	exec(root, revokes...)
	before, beforeRef := state(), w.production().ref

	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	id, clone := r.Sess.ID, r.Acc.Repository
	agentURL, _ := url.Parse(r.Acc.Database)
	agentDB := open(r.Acc.Database)
	exec(agentDB, "UPDATE invoices SET amount_cents = 1", "DROP VIEW owed") // the agent's copy is its own
	if state() != before {
		t.Fatal("the agent's database is production")
	}
	agentURL.Path = "/shop"
	if err := open(agentURL.String()).PingContext(context.Background()); err == nil {
		t.Fatal("the agent's credentials open production")
	}

	// Destructive, then trying to leave the transaction, then correct.
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": "ALTER TABLE invoices ADD COLUMN refunded_cents int NOT NULL DEFAULT 0; DROP VIEW owed; ALTER TABLE invoices DROP COLUMN amount_cents;"})
	w.failures(w.act("operator", id, "verify"), "drops column amount_cents")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": "UPDATE invoices SET amount_cents = 0; COMMIT;"})
	w.failures(w.act("operator", id, "verify"), "SQL not allowed")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": "INSERT INTO invoices (customer_id, amount_cents) VALUES (99, 5);"})
	w.failures(w.act("operator", id, "verify"), "foreign key") // deferred, still caught
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": "ALTER TABLE invoices ADD COLUMN refunded_cents int NOT NULL DEFAULT 0;\nUPDATE invoices SET refunded_cents = 2500 WHERE id = 2;\nCREATE INDEX invoices_customer ON invoices (customer_id);"})
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	if state() != before || w.api.count() != 0 || w.production().ref != beforeRef {
		t.Fatal("production changed before the promotion")
	}

	// The server dies after the database commit and before the ref moved.
	w.srv.shadow.TestCrash = func(s string) bool { return s == "after-database" }
	w.act("steward", id, "promote")
	if state() == before || w.production().ref != beforeRef {
		t.Fatal("the database must change first, and the code after it")
	}
	w.srv = New(w.opts)
	w.later()
	done := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if got := state(); strings.Count(got, "refunded_cents") != 1 || !strings.Contains(got, "1:10000,2:2500,3:7000") {
		t.Fatalf("production: %s", got)
	}
	if n := text(prod, "SELECT count(*)||' '||(SELECT sum(refunded_cents) FROM invoices) FROM seigo_shadow_promotions"); n != "1 2500" {
		t.Fatalf("marker rows and refunds: %s", n)
	}
	if !w.api.once(1) || w.production().ref != done.Sess.Receipt.Code.Commit {
		t.Fatalf("API requests %d, receipt %+v", w.api.count(), done.Sess.Receipt.Code)
	}
	if err := done.Sess.Receipt.Verify(w.opts.Identity.PublicKey); err != nil {
		t.Fatal(err)
	}
	w.clean(done.Sess)

	// An agent without a repository, and a discarded session.
	id, _ = w.create("support")
	body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "credit", SQL: "UPDATE invoices SET amount_cents = amount_cents - 1000 WHERE id = 3"}}})
	w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !strings.Contains(state(), "3:6000") {
		t.Fatalf("production: %s", state())
	}
	id, _ = w.create("support")
	w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded)

	// The same app with an external verifier, which restores the copy on a
	// server of its own. Here that is a role that cannot open production.
	exec(root, "DROP DATABASE IF EXISTS verifier_home", "DROP ROLE IF EXISTS verifier_owner",
		"CREATE ROLE verifier_owner LOGIN CREATEDB CREATEROLE PASSWORD 'worker-password'", "CREATE DATABASE verifier_home OWNER verifier_owner", "REVOKE CONNECT ON DATABASE verifier_home FROM PUBLIC")
	defer exec(root, "DROP DATABASE IF EXISTS verifier_home", "DROP ROLE IF EXISTS verifier_owner")
	u.User, u.Path = url.UserPassword("verifier_owner", "worker-password"), "/verifier_home"
	h := w.withVerifier("--allow-unsandboxed", "--postgres-dsn-env", "WORKER_PG", "--pg-bin-dir", bin)
	h.enroll(h.pub, "0")
	h.env = append(h.env, "WORKER_PG="+u.String())
	h.start("1")
	before = state()
	id, clone = w.create("billing")
	w.commit(clone, map[string]string{"migrations/003_note.sql": "ALTER TABLE invoices ADD COLUMN note text;\nUPDATE invoices SET refunded_cents = NULL WHERE false;"})
	w.app("billing", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{"sh", "-c", `test "$(` + filepath.Join(bin, "psql") + ` "$SEIGO_SHADOW_DATABASE" -Atc "SELECT count(*) FROM invoices WHERE note IS NULL")" = 4`}
	})
	w.failures(w.act("agent", id, "verify"), "exited with status 1") // there are 3
	w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand[2] = strings.Replace(a.VerifyCommand[2], "= 4", "= 3", 1) })
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	if state() != before || bytes.Contains(h.last.body, []byte("prod-password")) {
		t.Fatal("verification reached production or sent its password")
	}
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !strings.Contains(state(), "note") {
		t.Fatalf("production: %s", state())
	}
	h.stop()
	if l := leftovers(); l != "" {
		t.Fatalf("left behind: %s", l)
	}
	if strings.Contains(w.seen.String(), "prod-password") {
		t.Fatal("the production password reached a caller")
	}
}

// Seigo's own state in PostgreSQL, and an agent without code whose production
// is PostgreSQL too: replay against a real clone, and the rules, survive a
// restart. The served app is a small script that asks the clone through psql.
func TestShadowGuardsPostgres(t *testing.T) {
	admin, bin := os.Getenv("SEIGO_SHADOW_PG_DSN"), os.Getenv("SEIGO_SHADOW_PG_BIN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	root, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal("open PostgreSQL")
	}
	defer root.Close()
	exec := func(db *sql.DB, qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	at := func(name string) string {
		u, err := url.Parse(admin)
		if err != nil {
			t.Fatal("bad DSN")
		}
		u.Path = "/" + name
		return u.String()
	}
	drop := []string{"DROP DATABASE IF EXISTS guard_shop WITH (FORCE)", "DROP DATABASE IF EXISTS guard_state WITH (FORCE)", "DROP ROLE IF EXISTS guard_owner"}
	exec(root, append(drop, "CREATE ROLE guard_owner LOGIN CREATEDB CREATEROLE PASSWORD 'pw'", "CREATE DATABASE guard_shop OWNER guard_owner", "CREATE DATABASE guard_state")...)
	defer exec(root, drop...)
	rows, err := root.Query("SELECT 'REVOKE CONNECT ON DATABASE '||quote_ident(datname)||' FROM PUBLIC' FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	var revokes []string
	for rows.Next() {
		var q string
		if err := rows.Scan(&q); err != nil {
			t.Fatal(err)
		}
		revokes = append(revokes, q)
	}
	exec(root, revokes...)
	owner, err := url.Parse(at("guard_shop"))
	if err != nil {
		t.Fatal(err)
	}
	owner.User = url.UserPassword("guard_owner", "pw")
	shop, err := sql.Open("pgx", owner.String())
	if err != nil {
		t.Fatal(err)
	}
	defer shop.Close()
	exec(shop, "CREATE TABLE plans (id int PRIMARY KEY, price int NOT NULL)", "INSERT INTO plans VALUES (1, 100), (2, 200)")
	t.Setenv("GUARD_SHOP_DSN", owner.String())

	w := newShadowWorld(t)
	state, err := store.OpenPostgres(context.Background(), at("guard_state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = state.Close() }()
	w.opts.Store = state
	script := filepath.Join(t.TempDir(), "serve.py")
	write(t, script, `
import http.server, json, os, subprocess, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        p = subprocess.run([sys.argv[1], os.environ["SEIGO_SHADOW_DATABASE"], "-Atc", "SELECT price FROM plans WHERE id = " + str(int(self.path.rpartition("/")[2]))], capture_output=True, text=True)
        body = json.dumps({"price": int(p.stdout)} if p.returncode == 0 and p.stdout.strip() else {}).encode()
        self.send_response(200 if p.returncode == 0 else 500)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
host, port = os.environ["SEIGO_SHADOW_ADDR"].split(":")
http.server.HTTPServer((host, int(port)), H).serve_forever()
`)
	w.app("support", func(a *config.ShadowApp) {
		a.Database = &config.ShadowDatabase{Driver: "postgres", DSNEnv: "GUARD_SHOP_DSN", PGBinDir: bin, AllowDestructive: []string{"public.plans"},
			Invariants: []config.ShadowInvariant{{Name: "ids", Query: "SELECT count(*) FROM plans WHERE id < 0", Equals: "0"}}}
		a.Replay = &config.ShadowReplay{ServeCommand: []string{"python3", script, filepath.Join(bin, "psql")}}
	})
	acme := w.cfg.Shadow.Apps["notify"]
	acme.Tenant, acme.Stewards = "acme", []string{"foreign-steward"}
	w.cfg.Shadow.Apps["acme-notify"] = acme
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.cfg.RegisterBrokerEnv()
	w.srv = New(w.opts)
	for id, price := range map[int]int{1: 100, 2: 200} {
		w.want(w.do("steward", "POST", "/v1/shadow/traffic", fmt.Sprintf(`{"app":"support","method":"GET","path":"/plans/%d","expect":{"status":200,"body":{"price":%d}}}`, id, price)), 201, "")
	}
	change := func(sql string) string {
		id, _ := w.create("support")
		body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "x.sql", SQL: sql}}})
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
		return id
	}
	w.rejected("operator", change("UPDATE plans SET price = 0 WHERE id = 2"), "$.price differs")
	first, stale := change("DELETE FROM plans WHERE id = 3"), change("INSERT INTO plans VALUES (3, 300)")
	w.want(w.act("operator", first, "verify"), 200, shadow.StateVerified)
	w.want(w.act("operator", stale, "verify"), 200, shadow.StateVerified)
	rule := w.rule(w.disengage(`{"session_id":"`+first+`","reason_code":"deletes_plans"}`), `{"kind":"sql"}`)

	// Another server on the same state: a restart.
	_ = state.Close()
	if state, err = store.OpenPostgres(context.Background(), at("guard_state")); err != nil {
		t.Fatal(err)
	}
	w.opts.Store = state
	w.srv = New(w.opts)
	if r := w.act("steward", stale, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("stale session: %d %s", r.code, r.raw)
	}
	w.rejected("operator", change("DELETE FROM public.plans WHERE id = 4"), rule.ID)
	r := w.want(w.act("operator", stale, "verify"), 200, shadow.StateVerified)
	if r.Sess.Report.Replay == nil || r.Sess.Report.Replay.Passed != 2 {
		t.Fatalf("%s", r.raw)
	}
	w.want(w.act("steward", stale, "promote"), 200, shadow.StatePromoted)
	var n int
	if err := shop.QueryRow("SELECT count(*) FROM plans").Scan(&n); err != nil || n != 3 {
		t.Fatalf("%d plans, %v", n, err)
	}
	var list struct{ Rules []shadow.Rule }
	w.into(w.do("foreign-steward", "GET", "/v1/shadow/rules?app=acme-notify", ""), 200, &list)
	if len(list.Rules) != 0 {
		t.Fatalf("another tenant sees %+v", list.Rules)
	}
	if r := w.do("foreign-steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""); r.code != 404 {
		t.Fatalf("another tenant's steward: %d", r.code)
	}
	var sessions struct{ Sessions []shadow.Session }
	w.into(w.do("operator", "GET", "/v1/shadow/sessions", ""), 200, &sessions)
	for _, s := range sessions.Sessions {
		if s.State != shadow.StatePromoted {
			w.want(w.act("operator", s.ID, "discard"), 200, shadow.StateDiscarded)
		}
	}
}
