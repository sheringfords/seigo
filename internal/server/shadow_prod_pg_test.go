package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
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
		return text(root, `SELECT coalesce((SELECT string_agg(datname, ',') FROM pg_database WHERE datname ~ '^seigo_(shadow|verify)_'),'')||coalesce((SELECT string_agg(rolname, ',') FROM pg_roles WHERE rolname ~ '^seigo_(shadow|verify)_'),'')`)
	}

	// No database of the cluster may be open to every role.
	exec(root, "REVOKE CONNECT ON DATABASE shop FROM PUBLIC", "GRANT CONNECT ON DATABASE postgres TO PUBLIC") // also after an earlier run
	if r := w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`); r.code != 500 || !strings.Contains(r.Det, "REVOKE CONNECT") || strings.Contains(r.Det, "shop") {
		t.Fatalf("clone in a cluster with open databases: %d %s", r.code, r.raw)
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

	// The server dies after the ref moved and before the database commit.
	w.srv.shadow.TestCrash = func(s string) bool { return s == "after-code" }
	w.act("steward", id, "promote")
	if state() != before {
		t.Fatal("the database committed too early")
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
	if l := leftovers(); l != "" {
		t.Fatalf("left behind: %s", l)
	}
	if strings.Contains(w.seen.String(), "prod-password") {
		t.Fatal("the production password reached a caller")
	}
}
