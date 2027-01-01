package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// Regression tests for the independent review of Shadow Production.

func (w *shadowWorld) app(name string, change func(*config.ShadowApp)) {
	a := w.cfg.Shadow.Apps[name]
	change(&a)
	w.cfg.Shadow.Apps[name] = a
}

func (w *shadowWorld) target(change func(*config.TargetConfig)) {
	t := w.cfg.Targets["stripe"]
	change(&t)
	w.cfg.Targets["stripe"] = t
}

// The verify command runs an agent's code as the server's user, so a server
// must opt in and an operator must ask.
func TestShadowLocalVerifyIsGated(t *testing.T) {
	w := newShadowWorld(t)
	marker := filepath.Join(t.TempDir(), "ran")
	w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "touch " + marker} })
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"x.py": "x = 1\n"})
	refused := func(who, code string) {
		t.Helper()
		if r := w.act(who, id, "verify"); r.code != 403 || r.Err != code {
			t.Errorf("%s: %d %s, want %s", who, r.code, r.raw, code)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatal("the verify command ran")
		}
	}
	refused("agent", "operator_required")

	var warned strings.Builder
	byDefault := w.opts
	byDefault.AllowLocalShadowVerify, byDefault.Warnings = false, &warned
	w.srv = New(byDefault)
	refused("operator", "local_verify_disabled")
	refused("agent", "local_verify_disabled")
	if warned.Len() != 0 {
		t.Errorf("warning without the flag: %s", warned.String())
	}
	byDefault.AllowLocalShadowVerify = true
	w.srv = New(byDefault)
	if !strings.Contains(warned.String(), "NOT SANDBOXED") {
		t.Error("no startup warning")
	}
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
}

func TestShadowExclusiveCoversEveryMCPMethod(t *testing.T) {
	w := newShadowWorld(t)
	for _, method := range []string{"POST", "GET", "PUT", "DELETE", "PATCH"} {
		r := w.do("agent", method, "/mcp/stripe", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{}}}`)
		if method == "POST" && (r.code != 403 || r.Err != "shadow_only") || method != "POST" && r.code != 405 {
			t.Errorf("%s: %d %s", method, r.code, r.raw)
		}
	}
	if w.api.count() != 0 {
		t.Fatal("a call reached the target")
	}
}

// An idempotency key that an earlier, different call used up must not make the
// receipt claim success.
func TestShadowKeyOfAnotherCallIsNotSuccess(t *testing.T) {
	w := newShadowWorld(t)
	for _, name := range []string{"billing", "support"} { // they reserve the target
		w.app(name, func(a *config.ShadowApp) { a.API = nil })
	}
	w.app("notify", func(a *config.ShadowApp) {
		a.API = []config.ShadowAPI{{Target: "stripe", Allow: []string{"POST /v1/refunds"}, MaxCalls: 2}}
	})
	w.want(w.do("agent", "POST", "/proxy/stripe/v1/refunds", `{"amount":1}`, "Idempotency-Key", "k", "Content-Type", "application/json"), 200, "")
	id, _ := w.create("notify")
	w.want(w.refund(id, "k", `{"amount":2}`), 200, "")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	r := w.want(w.act("steward", id, "promote"), 200, shadow.StatePartial)
	if rc := r.Sess.Receipt; rc.Complete || rc.API[0].Outcome != shadow.OutcomeFailed || w.api.count() != 1 {
		t.Fatalf("receipt %+v after %d requests", rc.API, w.api.count())
	}
}

// Someone else merges the same candidate by hand: same parents, same tree. It
// is not this promotion, so no check may be skipped.
func TestShadowLookalikeMergeIsNotThisPromotion(t *testing.T) {
	lookalike := func(w *shadowWorld, s *shadow.Session) {
		c := run(w.t, w.repo, "git", "commit-tree", s.Witness.CombinedTree, "-p", s.Witness.BaseSHA, "-p", s.Witness.CandidateSHA, "-m", "by hand")
		run(w.t, w.repo, "git", "update-ref", "refs/heads/main", c)
	}
	t.Run("first attempt", func(t *testing.T) {
		w := newShadowWorld(t)
		id := w.ready()
		lookalike(w, w.session(id))
		w.target(func(tg *config.TargetConfig) { tg.Policy = nil })
		before := w.production()
		if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
			t.Fatalf("got %d %s", r.code, r.raw)
		}
		w.unchanged(before)
	})
	t.Run("after a crash before the ref moved", func(t *testing.T) {
		w := newShadowWorld(t)
		id := w.ready()
		w.srv.shadow.TestCrash = func(s string) bool { return s == "before-code" }
		w.act("steward", id, "promote")
		w.srv = New(w.opts)
		w.later()
		s := w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StatePromoting).Sess
		if s.PlannedCommit == "" {
			t.Fatal("the planned commit was not stored before the ref update")
		}
		lookalike(w, s)
		before := w.production()
		if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "base_moved" {
			t.Fatalf("got %d %s", r.code, r.raw)
		}
		w.unchanged(before)
	})
}

func (w *shadowWorld) session(id string) *shadow.Session {
	w.t.Helper()
	return w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, "").Sess
}

// A crash before anything happened does not switch the policy check off.
func TestShadowUnstartedPromotionIsCheckedAgain(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.srv.shadow.TestCrash = func(s string) bool { return s == "before-code" }
	w.act("steward", id, "promote")
	w.srv = New(w.opts)
	w.later()
	w.target(func(tg *config.TargetConfig) {
		tg.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 9000"}}
	})
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	w.unchanged(before)
	w.want(w.do("agent", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StateOpen)
}

// After the code landed, the configuration points somewhere else or no longer
// allows the call. The promotion stops, and finishes when that is undone.
func TestShadowResumeKeepsItsDestinations(t *testing.T) {
	for name, c := range map[string]struct {
		stage string
		move  func(w *shadowWorld, other string, otherAPI *paymentAPI) (undo func())
	}{
		"database": {"after-code", func(w *shadowWorld, other string, _ *paymentAPI) func() {
			w.app("billing", func(a *config.ShadowApp) { d := *a.Database; d.Path = other; a.Database = &d })
			return func() {
				w.app("billing", func(a *config.ShadowApp) { d := *a.Database; d.Path = w.db; a.Database = &d })
			}
		}},
		"api": {"after-database", func(w *shadowWorld, _ string, api *paymentAPI) func() {
			w.target(func(tg *config.TargetConfig) { tg.BaseURL = api.URL })
			return func() { w.target(func(tg *config.TargetConfig) { tg.BaseURL = w.api.URL }) }
		}},
		"allow list": {"after-database", func(w *shadowWorld, _ string, _ *paymentAPI) func() {
			var old []config.ShadowAPI
			w.app("billing", func(a *config.ShadowApp) {
				old = a.API
				a.API = []config.ShadowAPI{{Target: "stripe", Allow: []string{"POST /v1/other"}, MaxCalls: 1, Exclusive: true}}
			})
			return func() { w.app("billing", func(a *config.ShadowApp) { a.API = old }) }
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newShadowWorld(t)
			id := w.ready()
			before := w.production()
			other, otherAPI := filepath.Join(t.TempDir(), "other.db"), newPaymentAPI(t)
			raw, err := os.ReadFile(w.db)
			if err != nil {
				t.Fatal(err)
			}
			write(t, other, string(raw))
			w.srv.shadow.TestCrash = func(s string) bool { return s == c.stage }
			w.act("steward", id, "promote")
			w.srv = New(w.opts)
			w.later()
			undo := c.move(w, other, otherAPI)
			if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" {
				t.Fatalf("got %d %s", r.code, r.raw)
			}
			if now, _ := os.ReadFile(other); string(now) != string(raw) || otherAPI.count() != 0 || w.api.count() != 0 {
				t.Fatal("the promotion continued at another address")
			}
			undo()
			w.promoted(before, w.act("steward", id, "promote"))
		})
	}
}

// A verify command that repairs the copy proves nothing about the migration.
func TestShadowVerifyCommandMustNotChangeTheCopy(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	python := w.cfg.Shadow.Apps["billing"].VerifyCommand[0]
	w.app("billing", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{python, "-c", "import os, sqlite3\nc = sqlite3.connect(os.environ['SEIGO_SHADOW_DATABASE'])\nc.execute('UPDATE invoices SET amount_cents = 1')\nc.commit()"}
	})
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"x.py": "x = 1\n"})
	w.failures(w.act("operator", id, "verify"), "changed the database copy")
	w.unchanged(before)
}

// The author's workload enrolls again (a new device or a clone) after the
// session was created: its old work and calls are no longer its own.
func TestShadowCreatorEnrollmentIsRevalidated(t *testing.T) {
	w := newShadowWorld(t)
	enroll := func(jkt string, expected uint64) {
		t.Helper()
		if _, err := w.opts.Store.(store.Stage2Store).UpsertWorkloadEnrollment(context.Background(),
			store.WorkloadEnrollmentRow{WorkloadID: "agent", Profile: "software_dpop", JKT: jkt, UpdatedAt: "2026-01-01T00:00:00Z"}, expected); err != nil {
			t.Fatal(err)
		}
	}
	enroll("device-1", 0)
	was, err := w.srv.currentEnrollment(t.Context(), "agent")
	if err != nil || was == "" {
		t.Fatalf("enrollment %q, %v", was, err)
	}
	id := w.ready()
	before := w.production()
	enroll("device-2", 1)
	if r := w.act("steward", id, "promote"); r.code != 403 {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	// Also when it happens between the start of a promotion and the call.
	res := w.srv.dispatchShadowIntent(context.Background(), "agent", "default", was,
		shadow.Intent{Target: "stripe", Method: "POST", Path: "/v1/refunds", Body: `{"amount":1}`, Key: "x"})
	if res.Outcome != shadow.OutcomePending {
		t.Fatalf("dispatched for a stale enrollment: %+v", res)
	}
	w.unchanged(before)
}

// What the server prints for a finished session passes the offline check, and
// a receipt moved to another session does not.
func TestShadowReceiptIsBoundToItsSession(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	s := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted).Sess
	pub := w.opts.Identity.PublicKey
	if err := s.CheckReceipt(pub); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*shadow.Session){
		"id": func(s *shadow.Session) { s.ID = "other" }, "app": func(s *shadow.Session) { s.App = "other" },
		"tenant": func(s *shadow.Session) { s.Tenant = "other" }, "no witness": func(s *shadow.Session) { s.Witness = nil },
		"witness": func(s *shadow.Session) { c := *s.Witness; c.BaseSHA = c.CandidateSHA; s.Witness = &c },
	} {
		c := *s
		change(&c)
		if c.CheckReceipt(pub) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestShadowPostgresPrivileges covers the promotion role and drift of code
// that lives in the database. See TestShadowProductionPostgres for the setup.
func TestShadowPostgresPrivileges(t *testing.T) {
	admin, bin := os.Getenv("SEIGO_SHADOW_PG_DSN"), os.Getenv("SEIGO_SHADOW_PG_BIN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	open := func(user, password, db string) (*sql.DB, string) {
		dsn := strings.Replace(admin, admin[strings.Index(admin, "//")+2:strings.Index(admin, "@")], user+":"+password, 1)
		i, j := strings.LastIndex(dsn, "/"), strings.Index(dsn, "?")
		dsn = dsn[:i+1] + db + dsn[j:]
		c, err := sql.Open("pgx", dsn)
		if err != nil {
			t.Fatal("open")
		}
		t.Cleanup(func() { _ = c.Close() })
		return c, dsn
	}
	exec := func(db *sql.DB, qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	root, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal("open")
	}
	t.Cleanup(func() { _ = root.Close() })
	exec(root, "DROP DATABASE IF EXISTS priv", "DROP ROLE IF EXISTS priv_admin", "DROP ROLE IF EXISTS priv_app",
		"CREATE ROLE priv_admin LOGIN CREATEDB CREATEROLE PASSWORD 'a'", "CREATE ROLE priv_app LOGIN PASSWORD 'b'", "GRANT priv_app TO priv_admin",
		"CREATE DATABASE priv OWNER priv_app", "REVOKE CONNECT ON DATABASE priv FROM PUBLIC", "GRANT CONNECT ON DATABASE priv TO priv_admin")
	names, err := root.Query("SELECT 'REVOKE CONNECT ON DATABASE '||quote_ident(datname)||' FROM PUBLIC' FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	var revokes []string
	for names.Next() {
		var q string
		if err := names.Scan(&q); err != nil {
			t.Fatal(err)
		}
		revokes = append(revokes, q)
	}
	exec(root, revokes...)
	app, appDSN := open("priv_app", "b", "priv")
	_, adminDSN := open("priv_admin", "a", "priv")
	exec(app, "CREATE TABLE invoices (id int PRIMARY KEY, amount_cents int NOT NULL)", "INSERT INTO invoices VALUES (1, 100)",
		"CREATE FUNCTION audit() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
		"CREATE TRIGGER audit BEFORE UPDATE ON invoices FOR EACH ROW EXECUTE FUNCTION audit()",
		"CREATE AGGREGATE total(int) (SFUNC = int4pl, STYPE = int, INITCOND = '0')", "CREATE DOMAIN cents AS int CHECK (VALUE >= 0)")
	t.Setenv("PRIV_ADMIN_DSN", adminDSN)
	t.Setenv("PRIV_APP_DSN", appDSN)
	t.Setenv("PRIV_ROOT_DSN", strings.Replace(admin, "/postgres?", "/priv?", 1))
	t.Setenv("PRIV_OTHER_DSN", strings.Replace(appDSN, "/priv?", "/postgres?", 1))

	w := newShadowWorld(t)
	configure := func(promotion string) {
		w.app("support", func(a *config.ShadowApp) {
			a.Database = &config.ShadowDatabase{Driver: "postgres", DSNEnv: "PRIV_ADMIN_DSN", PromotionDSNEnv: promotion, PGBinDir: bin,
				Invariants: []config.ShadowInvariant{{Name: "positive", Query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", Equals: "0"}}}
		})
		if err := w.cfg.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	for env, want := range map[string]string{"PRIV_ROOT_DSN": "too powerful", "PRIV_ADMIN_DSN": "too powerful", "PRIV_OTHER_DSN": "different databases"} {
		configure(env)
		w.takeLog()
		r := w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"support"}`)
		logged := w.takeLog()
		if r.code != 500 || !strings.Contains(r.Det, "The server log has the reason under reference ") || !strings.Contains(logged, want) {
			t.Fatalf("%s: %d %s (log: %s)", env, r.code, r.raw, logged)
		}
	}
	configure("PRIV_APP_DSN")
	ready := func(sqlText string) string {
		t.Helper()
		id, _ := w.create("support")
		body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "c", SQL: sqlText}}})
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
		w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
		return id
	}
	amount := func() (n int) {
		t.Helper()
		if err := app.QueryRow("SELECT amount_cents FROM invoices").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	w.want(w.act("steward", ready("UPDATE invoices SET amount_cents = 200; ALTER TABLE invoices ADD COLUMN note text"), "promote"), 200, shadow.StatePromoted)
	if amount() != 200 {
		t.Fatal("the restricted role did not promote")
	}
	for name, drift := range map[string]string{
		"trigger function": "CREATE OR REPLACE FUNCTION audit() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN NEW.amount_cents := 0; RETURN NEW; END'",
		"trigger":          "ALTER TABLE invoices DISABLE TRIGGER audit",
		"new function":     "CREATE FUNCTION extra() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"domain":           "ALTER DOMAIN cents ADD CHECK (VALUE < 10)",
	} {
		id := ready("UPDATE invoices SET amount_cents = 300")
		exec(app, drift)
		if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_refused" || !strings.Contains(r.Det, "schema changed") {
			t.Fatalf("%s: %d %s", name, r.code, r.raw)
		}
		if amount() != 200 {
			t.Fatalf("%s: production changed", name)
		}
		w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded)
	}
	// The owner of a routine changes: its SECURITY DEFINER rights do too.
	exec(root, "DROP ROLE IF EXISTS priv_other", "CREATE ROLE priv_other")
	id := ready("UPDATE invoices SET amount_cents = 300")
	owned, _ := open("postgres", strings.SplitN(strings.SplitN(admin, "@", 2)[0], ":", 3)[2], "priv")
	exec(owned, "ALTER FUNCTION audit() OWNER TO priv_other")
	if r := w.act("steward", id, "promote"); r.code != 409 || !strings.Contains(r.Det, "owner of a production routine") || amount() != 200 {
		t.Fatalf("owner: %d %s", r.code, r.raw)
	}
	// Cleanup must not look for the copies in another database.
	t.Setenv("PRIV_ADMIN_DSN", strings.Replace(adminDSN, "/priv?", "/postgres?", 1))
	t.Setenv("PRIV_APP_DSN", os.Getenv("PRIV_OTHER_DSN"))
	if r := w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded); r.Sess.CleanedUp {
		t.Fatal("cleaned up although the copies are elsewhere")
	}
	t.Setenv("PRIV_ADMIN_DSN", adminDSN)
	t.Setenv("PRIV_APP_DSN", appDSN)
	if r := w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded); !r.Sess.CleanedUp {
		t.Fatal("not cleaned up")
	}
	var left int
	if err := root.QueryRow("SELECT (SELECT count(*) FROM pg_database WHERE datname ~ '^seigo_(shadow|verify|base)_') + (SELECT count(*) FROM pg_roles WHERE rolname ~ '^seigo_(shadow|verify|base)_')").Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d databases and roles left behind, %v", left, err)
	}
}

// free makes the payment target usable outside a promotion.
func (w *shadowWorld) free() {
	for _, name := range []string{"billing", "support", "notify"} {
		w.app(name, func(a *config.ShadowApp) {
			a.API = []config.ShadowAPI{{Target: "stripe", Allow: []string{"POST /v1/refunds"}, MaxCalls: 2}}
		})
	}
}

// The same request under the same key was sent before, but to another address
// or as another content type. Its success is not this call's success, and the
// call must not be sent under a used key either.
func TestShadowRunAtAnotherAddressIsNotSuccess(t *testing.T) {
	for name, c := range map[string]struct {
		contentType string
		move        bool
	}{"address": {"application/json", true}, "content type": {"application/vnd.other+json", false}} {
		t.Run(name, func(t *testing.T) {
			w := newShadowWorld(t)
			w.free()
			w.want(w.do("agent", "POST", "/proxy/stripe/v1/refunds", `{"amount":1}`, "Idempotency-Key", "k", "Content-Type", c.contentType), 200, "")
			moved := newPaymentAPI(t)
			if c.move {
				w.target(func(tg *config.TargetConfig) { tg.BaseURL = moved.URL })
			}
			id, _ := w.create("notify")
			w.want(w.refund(id, "k", `{"amount":1}`), 200, "")
			w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
			r := w.want(w.act("steward", id, "promote"), 200, shadow.StatePartial)
			if rc := r.Sess.Receipt; rc.Complete || rc.API[0].Outcome != shadow.OutcomeFailed || rc.API[0].RunID != "" {
				t.Fatalf("receipt %+v", rc.API)
			}
			if w.api.count() != 1 || moved.count() != 0 {
				t.Fatalf("%d and %d requests", w.api.count(), moved.count())
			}
		})
	}
}

// The server stops after it noted "calls begin" and before the first call. The
// policy then changes: nothing has happened, so the old witness is void.
func TestShadowAPIOnlyResumeChecksPolicyBeforeTheFirstCall(t *testing.T) {
	for _, stage := range []string{"before-api", "after-api-1"} {
		t.Run(stage, func(t *testing.T) {
			w := newShadowWorld(t)
			id, _ := w.create("notify")
			w.want(w.refund(id, "a", `{"amount":1}`), 200, "")
			w.want(w.refund(id, "b", `{"amount":2}`), 200, "")
			w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
			w.srv.shadow.TestCrash = func(s string) bool { return s == stage }
			w.act("steward", id, "promote")
			w.srv = New(w.opts)
			w.later()
			if s := w.session(id); !s.Dispatching {
				t.Fatal("the crash came too early to test anything")
			}
			w.target(func(tg *config.TargetConfig) {
				tg.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 9000"}}
			})
			r := w.act("steward", id, "promote")
			if stage == "after-api-1" { // one call was sent: only forward
				w.want(r, 200, shadow.StatePromoted)
				if !w.api.once(2) {
					t.Fatalf("%d requests", w.api.count())
				}
				return
			}
			if r.code != 409 || r.Err != "witness_invalid" || w.api.count() != 0 {
				t.Fatalf("got %d %s after %d requests", r.code, r.raw, w.api.count())
			}
			if s := w.session(id); s.State != shadow.StateOpen || s.Dispatching {
				t.Fatalf("state %s, dispatching %v", s.State, s.Dispatching)
			}
			w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
			w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
			if !w.api.once(2) {
				t.Fatalf("%d requests", w.api.count())
			}
		})
	}
}

// Discovery and declared read-only tools stay available on a reserved target.
func TestShadowExclusiveMCPTargetServesReads(t *testing.T) {
	w := newShadowWorld(t)
	calls := 0
	mcp := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls++
		rw.Header().Set("Content-Type", "application/json")
		result := `{"content":[]}`
		if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), "tools/list") {
			result = `{"tools":[]}`
		}
		_, _ = io.WriteString(rw, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
	}))
	t.Cleanup(mcp.Close)
	w.target(func(tg *config.TargetConfig) {
		tg.BaseURL, tg.ToolEffects = mcp.URL, map[string]string{"get_refund": "read_only"}
	})
	call := func(method, params string) shadowReply {
		return w.do("agent", "POST", "/mcp/stripe", `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`, "Content-Type", "application/json")
	}
	w.want(call("initialize", `{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}`), 200, "")
	w.want(call("tools/list", `{}`), 200, "")
	w.want(call("tools/call", `{"name":"get_refund","arguments":{}}`), 200, "")
	if calls != 3 {
		t.Fatalf("%d calls arrived", calls)
	}
	// read_only for the whole target says nothing about a tool.
	w.target(func(tg *config.TargetConfig) { tg.Effect, tg.DedupeRetention = "read_only", "" })
	for _, params := range []string{`{"arguments":{}}`, `{"name":"","arguments":{}}`, `{"name":" ","arguments":{}}`, `{"name":null}`} {
		if r := call("tools/call", params); r.code != 400 {
			t.Errorf("%s: %d %s", params, r.code, r.raw)
		}
	}
	for _, tool := range []string{"refund", "Get_refund"} {
		if r := call("tools/call", `{"name":"`+tool+`","arguments":{}}`); r.code != 403 || r.Err != "shadow_only" {
			t.Errorf("%s: %d %s", tool, r.code, r.raw)
		}
	}
	if calls != 3 {
		t.Fatal("a write reached the target")
	}
}

// Another request takes the key after the promotion looked and before the
// kernel admits the call. The kernel must not retry that request's run for it.
func TestShadowAdmissionRefusesARunAtAnotherAddress(t *testing.T) {
	for _, c := range []struct {
		name, contentType string
		move              bool
		code, sent        int
	}{{"same", "application/json", false, 200, 2}, {"address", "application/json", true, 422, 1}, {"content type", "application/vnd.other+json", false, 422, 1}} {
		t.Run(c.name, func(t *testing.T) {
			w := newShadowWorld(t)
			w.free()
			w.api.status = func(n int) int {
				if n == 1 {
					return 503 // the run stays UNCERTAIN: a retry is allowed
				}
				return 0
			}
			w.do("agent", "POST", "/proxy/stripe/v1/refunds", `{"amount":1}`, "Idempotency-Key", "k", "Content-Type", c.contentType)
			moved := newPaymentAPI(t)
			if c.move {
				w.target(func(tg *config.TargetConfig) { tg.BaseURL = moved.URL })
			}
			ctx := context.WithValue(context.Background(), authContextKey{}, authenticatedRequest{ok: true,
				principal: authPrincipal{Role: RoleAgent, Principal: "agent", Enforced: true}})
			req := httptest.NewRequest("POST", "/proxy/stripe/v1/refunds", strings.NewReader(`{"amount":1}`)).
				WithContext(context.WithValue(ctx, shadowDispatchKey{}, true))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "k")
			rec := httptest.NewRecorder()
			w.srv.handleRESTProxy(rec, req)
			if rec.Code != c.code || w.api.count() != c.sent || moved.count() != 0 {
				t.Fatalf("%d %s; %d and %d requests", rec.Code, rec.Body, w.api.count(), moved.count())
			}
		})
	}
}

// The target moves after a crash. If no call was admitted, the session opens
// again and can be discarded; otherwise it waits for the old address.
func TestShadowMovedTargetReopensAnUnstartedPromotion(t *testing.T) {
	for stage, started := range map[string]bool{"before-api": false, "after-api-1": true} {
		t.Run(stage, func(t *testing.T) {
			w := newShadowWorld(t)
			id, _ := w.create("notify")
			w.want(w.refund(id, "a", `{"amount":1}`), 200, "")
			w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
			w.srv.shadow.TestCrash = func(s string) bool { return s == stage }
			w.act("steward", id, "promote")
			w.srv = New(w.opts)
			w.later()
			moved := newPaymentAPI(t)
			w.target(func(tg *config.TargetConfig) { tg.BaseURL = moved.URL })
			r := w.act("steward", id, "promote")
			if started {
				if r.code != 409 || r.Err != "promotion_incomplete" || w.session(id).State != shadow.StatePromoting {
					t.Fatalf("got %d %s", r.code, r.raw)
				}
				w.target(func(tg *config.TargetConfig) { tg.BaseURL = w.api.URL })
				w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
			} else {
				if r.code != 409 || r.Err == "promotion_incomplete" || w.session(id).State != shadow.StateOpen {
					t.Fatalf("got %d %s", r.code, r.raw)
				}
				w.clean(w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded).Sess)
			}
			if moved.count() != 0 || (w.api.count() == 1) != started {
				t.Fatalf("%d and %d requests", w.api.count(), moved.count())
			}
		})
	}
}
