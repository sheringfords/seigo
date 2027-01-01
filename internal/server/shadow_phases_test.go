package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// crash promotes, dies at stage, and starts the server again.
func (w *shadowWorld) crash(id, stage string) {
	w.t.Helper()
	w.srv.shadow.TestCrash = func(s string) bool { return s == stage }
	w.want(w.act("steward", id, "promote"), 500, "")
	w.srv = New(w.opts)
	w.later()
}

// settled checks a receipt that says something is missing.
func (w *shadowWorld) settled(r shadowReply, missing ...string) *shadow.Receipt {
	w.t.Helper()
	w.want(r, 200, shadow.StatePartial)
	rc := r.Sess.Receipt
	if rc.Complete || !rc.Settled || rc.Steward != "steward" || len(rc.NotApplied) != len(missing) {
		w.t.Fatalf("receipt %+v", rc)
	}
	for i, m := range missing {
		if !strings.Contains(rc.NotApplied[i], m) {
			w.t.Errorf("not applied: %q, want %q", rc.NotApplied[i], m)
		}
	}
	if err := r.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		w.t.Fatal(err)
	}
	forged := *r.Sess
	hidden := *rc
	hidden.NotApplied, forged.Receipt = nil, &hidden
	if forged.CheckReceipt(w.opts.Identity.PublicKey) == nil {
		w.t.Fatal("a receipt that hides what is missing was accepted")
	}
	return rc
}

// The database committed, the server died, and somebody else moved the branch.
// The code can never land, and the change of the database stays.
func TestShadowSettleAfterTheBranchMoved(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.crash(id, "after-database")
	if now := w.production(); now.ref != before.ref || !strings.Contains(now.data, "refunded_cents") {
		t.Fatalf("the crash came at the wrong place: %+v", now)
	}
	run(t, w.repo, "git", "commit", "-q", "--allow-empty", "-m", "somebody else")
	other := run(t, w.repo, "git", "rev-parse", "main")
	for range 2 {
		if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" {
			t.Fatalf("got %d %s", r.code, r.raw)
		}
	}
	w.want(w.act("agent", id, "discard"), 409, "")
	for who, code := range map[string]int{"agent": 403, "operator": 403, "foreign-steward": 404} {
		if r := w.act(who, id, "settle"); r.code != code {
			t.Errorf("%s: %d %s", who, r.code, r.raw)
		}
	}
	r := w.act("steward", id, "settle")
	rc := w.settled(r, "code: refs/heads/main")
	if rc.Code != nil || rc.Database == nil || len(rc.API) != 1 || rc.API[0].Outcome != shadow.OutcomeNotSent || w.api.count() != 0 {
		t.Fatalf("receipt %+v, %d calls", rc, w.api.count())
	}
	if run(t, w.repo, "git", "rev-parse", "main") != other {
		t.Fatal("settling moved the branch")
	}
	w.clean(r.Sess)
	if r := w.act("steward", id, "settle"); r.code != 409 {
		t.Errorf("a finished session was settled again: %d %s", r.code, r.raw)
	}
}

// An older version moved the ref before the database committed. The server died
// between the two, and production's schema then changed for another reason.
func TestShadowSettleAfterTheSchemaDrifted(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	w.crash(id, "before-code")
	planned := w.session(id).PlannedCommit
	run(t, w.repo, "git", "update-ref", "refs/heads/main", planned)
	w.exec("CREATE TABLE unrelated (x)")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" || !strings.Contains(r.Det, "schema changed") {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	w.want(w.act("agent", id, "discard"), 409, "")
	rc := w.settled(w.act("steward", id, "settle"), "database: no change was applied")
	if rc.Database != nil || rc.Code == nil || rc.Code.Commit != planned {
		t.Fatalf("receipt %+v", rc)
	}
}

// The same crash without the drift still finishes.
func TestShadowOldOrderStillResumes(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.crash(id, "before-code")
	run(t, w.repo, "git", "update-ref", "refs/heads/main", w.session(id).PlannedCommit)
	w.promoted(before, w.act("steward", id, "promote"))
}

func TestShadowSettleOpensAnUnstartedPromotion(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.want(w.act("steward", id, "settle"), 409, "") // nothing to settle
	w.crash(id, "before-code")
	s := w.want(w.act("steward", id, "settle"), 200, shadow.StateOpen).Sess
	if s.Witness != nil || s.PlannedCommit != "" || s.Committing || s.Receipt != nil {
		t.Fatalf("session %+v", s)
	}
	w.unchanged(before)
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.promoted(before, w.act("steward", id, "promote"))
}

// Everything had landed, and only the record of it was missing.
func TestShadowSettleOfAFinishedPromotionIsComplete(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.crash(id, "after-api-1")
	r := w.act("steward", id, "settle")
	w.promoted(before, r)
	if !r.Sess.Receipt.Settled || len(r.Sess.Receipt.NotApplied) != 0 {
		t.Fatalf("receipt %+v", r.Sess.Receipt)
	}
	if err := r.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Fatal(err)
	}
}

// A database that cannot be read says nothing, so nothing is settled.
func TestShadowSettleNeedsTheSameDatabase(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	w.crash(id, "after-database")
	w.app("billing", func(a *config.ShadowApp) { d := *a.Database; d.Path = w.db + ".other"; a.Database = &d })
	write(t, w.db+".other", "")
	if r := w.act("steward", id, "settle"); r.code != 409 || r.Err != "promotion_incomplete" || w.session(id).State != shadow.StatePromoting {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
}

func TestShadowReplacedColumnIsRefusedSQLite(t *testing.T) {
	w := newShadowWorld(t)
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_x.sql": "CREATE TABLE n (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), amount_cents INTEGER); INSERT INTO n (id, customer_id) SELECT id, customer_id FROM invoices; DROP TABLE invoices; ALTER TABLE n RENAME TO invoices;"})
	w.failures(w.act("operator", id, "verify"), "loses 3 values of column amount_cents")
}

// A rehearsed answer has an ID that the payment API never gave.
func TestShadowPlaceholderInALaterCall(t *testing.T) {
	w := newShadowWorld(t)
	id, _ := w.create("notify")
	first := w.want(w.refund(id, "a", `{"amount":1}`), 200, "")
	var made struct{ ID string }
	if err := json.Unmarshal(first.raw, &made); err != nil || !strings.HasPrefix(made.ID, "shadow_"+id) {
		t.Fatalf("%s", first.raw)
	}
	if r := w.refund(id, "b", `{"amount":1,"parent":"`+made.ID+`"}`); r.code != 403 {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	w.failures(w.act("agent", id, "verify"), "a rehearsal made up")
}

// lockWatch counts writes to Seigo's own store while a table of production is
// locked against everybody.
type lockWatch struct {
	*store.Store
	root   *sql.DB
	writes int
	locked int
}

func (l *lockWatch) UpdateShadowSession(ctx context.Context, id string, history bool, change func(store.ShadowSession) (store.ShadowSession, []store.ShadowEvent, error)) error {
	var n int
	if err := l.root.QueryRowContext(ctx, "SELECT count(*) FROM pg_locks WHERE mode = 'AccessExclusiveLock' AND locktype = 'relation' AND database = (SELECT oid FROM pg_database WHERE datname = 'phases')").Scan(&n); err != nil {
		return err
	}
	l.writes++
	if n > 0 {
		l.locked++
	}
	return l.Store.UpdateShadowSession(ctx, id, history, change)
}

// TestShadowPhasesPostgres covers what a change of a busy production needs:
// index builds that stop no write, and locks that are short and give way. See
// TestShadowProductionPostgres for the setup.
func TestShadowPhasesPostgres(t *testing.T) {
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
	root := open(admin)
	exec := func(db *sql.DB, qs ...string) {
		t.Helper()
		for _, q := range qs {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	text := func(db *sql.DB, q string) (s string) {
		t.Helper()
		if err := db.QueryRow(q).Scan(&s); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return s
	}
	exec(root, "DROP DATABASE IF EXISTS phases WITH (FORCE)", "DROP ROLE IF EXISTS phases_owner",
		"CREATE ROLE phases_owner LOGIN CREATEDB CREATEROLE PASSWORD 'p'", "CREATE DATABASE phases OWNER phases_owner")
	exec(root, strings.Split(text(root, "SELECT string_agg('REVOKE CONNECT ON DATABASE '||quote_ident(datname)||' FROM PUBLIC', ';') FROM pg_database WHERE datallowconn"), ";")...)
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal("bad DSN")
	}
	u.User, u.Path = url.UserPassword("phases_owner", "p"), "/phases"
	t.Setenv("PHASES_DSN", u.String())
	prod := open(u.String())
	exec(prod, "CREATE TABLE invoices (id int PRIMARY KEY, ref text, amount_cents int NOT NULL)", "CREATE INDEX by_amount ON invoices (amount_cents)",
		"INSERT INTO invoices VALUES (1,'a',100),(2,'b',200)")
	indexes := func() string {
		return text(prod, "SELECT coalesce(string_agg(indexrelid::regclass||':'||indisvalid, ' ' ORDER BY indexrelid::regclass::text), '') FROM pg_index WHERE indrelid = 'invoices'::regclass AND NOT indisprimary")
	}

	w := newShadowWorld(t)
	watch := &lockWatch{Store: w.opts.Store.(*store.Store), root: root}
	w.opts.Store = watch
	w.srv = New(w.opts)
	db := &config.ShadowDatabase{Driver: "postgres", DSNEnv: "PHASES_DSN", PGBinDir: bin, Invariants: []config.ShadowInvariant{
		{Name: "positive", Query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", Equals: "0"}}}
	w.app("support", func(a *config.ShadowApp) { a.Database = db })
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ready := func(sqlText string) string {
		t.Helper()
		id, _ := w.create("support")
		body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "c", SQL: sqlText}}})
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
		w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
		return id
	}

	// A trigger removes rows that came after the snapshot. No table is counted
	// in production, and it is still seen.
	exec(prod, "CREATE TABLE audit (id int)", "CREATE FUNCTION forget() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN DELETE FROM audit; RETURN NULL; END'",
		"CREATE TRIGGER forget AFTER UPDATE ON invoices EXECUTE FUNCTION forget()")
	lossy := ready("UPDATE invoices SET amount_cents = amount_cents + 1")
	exec(prod, "INSERT INTO audit VALUES (1)")
	if r := w.act("steward", lossy, "promote"); r.code != 409 || r.Err != "promotion_refused" || !strings.Contains(r.Det, "loses rows of public.audit") {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	if got := text(prod, "SELECT (SELECT count(*) FROM audit)||' '||(SELECT sum(amount_cents) FROM invoices)"); got != "1 300" {
		t.Fatalf("production changed: %s", got)
	}
	exec(prod, "DROP TRIGGER forget ON invoices", "DROP FUNCTION forget()", "DROP TABLE audit")
	w.want(w.act("agent", lossy, "discard"), 200, shadow.StateDiscarded)

	// Both phases in one session.
	id := ready("ALTER TABLE invoices ADD COLUMN note text; UPDATE invoices SET note = 'n'; CREATE UNIQUE INDEX CONCURRENTLY by_ref ON invoices (ref); DROP INDEX CONCURRENTLY by_amount")
	watch.writes = 0
	r := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if err := r.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Fatal(err)
	}
	if got := indexes(); got != "by_ref:true" {
		t.Fatalf("indexes: %s", got)
	}
	if watch.writes == 0 || watch.locked != 0 {
		t.Fatalf("%d of %d writes to Seigo's store happened under a lock in production", watch.locked, watch.writes)
	}

	// Production has duplicates that the snapshot had not. The build leaves an
	// invalid index; it is replaced once the rows are fixed.
	id = ready("CREATE UNIQUE INDEX CONCURRENTLY by_note ON invoices (note, amount_cents)")
	exec(prod, "INSERT INTO invoices VALUES (3,'c',100,'n')")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	if got := indexes(); got != "by_note:false by_ref:true" {
		t.Fatalf("indexes: %s", got)
	}
	exec(prod, "UPDATE invoices SET amount_cents = 300 WHERE id = 3")
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if got := indexes(); got != "by_note:true by_ref:true" {
		t.Fatalf("indexes: %s", got)
	}

	// Nobody fixes the rows, and a steward settles it.
	id = ready("ALTER TABLE invoices ADD COLUMN extra int; CREATE UNIQUE INDEX CONCURRENTLY by_extra ON invoices ((coalesce(extra, id)))")
	w.crash(id, "after-transaction")
	exec(prod, "UPDATE invoices SET extra = 1", "CREATE TABLE unrelated (x int)")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	r = w.act("steward", id, "settle")
	if rc := w.settled(r, "index public.by_extra was not created"); rc.Database.SchemaAfter != r.Sess.Witness.SchemaTx {
		t.Fatalf("receipt %+v", rc.Database)
	}
	exec(prod, "DROP INDEX by_extra", "DROP TABLE unrelated")

	// A crash between the phases, and drift that does not matter.
	id = ready("CREATE INDEX CONCURRENTLY by_id ON invoices (id, ref)")
	w.crash(id, "after-transaction")
	exec(prod, "CREATE TABLE unrelated (x int)")
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)

	// A long read holds the table. The change gives way and keeps its witness.
	id = ready("ALTER TABLE invoices ADD COLUMN late int")
	reader, err := prod.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := reader.QueryRow("SELECT count(*) FROM invoices").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "database_busy" || w.session(id).State != shadow.StateVerified {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	_ = reader.Rollback()
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)

	// An attempt whose server died still holds the session in the database.
	id = ready("ALTER TABLE invoices ADD COLUMN later int")
	earlier, err := prod.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := earlier.Exec("SELECT pg_advisory_xact_lock($1)", shadow.SessionLock(id)); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"promote", "settle"} {
		if r := w.act("steward", id, verb); r.code != 409 || r.Err != "promotion_incomplete" || !strings.Contains(r.Det, "earlier attempt") {
			t.Fatalf("%s: got %d %s", verb, r.code, r.raw)
		}
	}
	_ = earlier.Rollback()
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)

	// The same after its transaction: a session lock, held while it builds.
	id = ready("CREATE INDEX CONCURRENTLY by_late ON invoices (late)")
	w.crash(id, "after-transaction")
	zombie, err := prod.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zombie.ExecContext(context.Background(), "SELECT pg_advisory_lock($1)", shadow.SessionLock(id)); err != nil {
		t.Fatal(err)
	}
	refused := func(why string) {
		t.Helper()
		for _, verb := range []string{"promote", "settle"} {
			if r := w.act("steward", id, verb); r.code != 409 || r.Err != "promotion_incomplete" || !strings.Contains(r.Det, why) {
				t.Fatalf("%s: got %d %s", verb, r.code, r.raw)
			}
		}
	}
	refused("earlier attempt")
	if _, err := zombie.ExecContext(context.Background(), "SELECT pg_advisory_unlock($1)", shadow.SessionLock(id)); err != nil {
		t.Fatal(err)
	}
	_ = zombie.Close()

	// An older transaction keeps a build waiting, first one by hand.
	older := func() *sql.Tx {
		t.Helper()
		tx, err := prod.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("UPDATE invoices SET ref = ref WHERE id = 1"); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	building := func(index string) {
		t.Helper()
		for range 200 {
			if text(root, "SELECT count(*) FROM pg_stat_progress_create_index p JOIN pg_stat_activity a USING (pid) WHERE a.datname = 'phases' AND a.query LIKE '%"+index+"%'") == "1" {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("%s is not being built", index)
	}
	tx, built := older(), make(chan error, 1)
	go func() {
		_, err := prod.Exec("CREATE INDEX CONCURRENTLY by_late ON invoices (late)")
		built <- err
	}()
	building("by_late")
	refused("being built right now")
	_ = tx.Rollback()
	if err := <-built; err != nil {
		t.Fatalf("the build by hand was disturbed: %v", err)
	}
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)

	// A build takes longer than everything else in a promotion may.
	id = ready("CREATE INDEX CONCURRENTLY by_later ON invoices (later)")
	const limit = 3 * time.Second
	w.srv.shadow.TestLimit, w.srv.shadow.TestBeat = limit, 200*time.Millisecond
	tx = older()
	slow := make(chan shadowReply, 1)
	go func() { slow <- w.act("steward", id, "promote") }()
	building("by_later")
	first := w.stored(id).Op.Expires
	time.Sleep(2 * limit)
	select {
	case r := <-slow:
		t.Fatalf("the promotion did not wait for its index: %d %s", r.code, r.raw)
	default:
	}
	if now := w.stored(id).Op.Expires; now.Sub(first) < limit {
		t.Errorf("the claim was not renewed: %v, then %v", first, now)
	}
	if free := text(prod, fmt.Sprintf("SELECT pg_try_advisory_xact_lock(%d)", shadow.SessionLock(id))); free != "false" {
		t.Error("nothing in the database says that the build goes on")
	}
	_ = tx.Rollback()
	w.want(<-slow, 200, shadow.StatePromoted)
	if got := indexes(); !strings.Contains(got, "by_later:true") {
		t.Fatalf("indexes: %s", got)
	}
	if free := text(prod, fmt.Sprintf("SELECT pg_try_advisory_xact_lock(%d)", shadow.SessionLock(id))); free != "true" {
		t.Error("the lock outlived the promotion")
	}
	w.srv.shadow.TestLimit, w.srv.shadow.TestBeat = 0, 0

	// A column with its values replaced by an empty one, and rows that go.
	for sqlText, want := range map[string]string{
		"ALTER TABLE invoices DROP COLUMN note, ADD COLUMN note text":       "drops column note and adds a new one",
		"ALTER TABLE invoices ALTER COLUMN note TYPE int USING NULL":        "values of column note",
		"CREATE INDEX CONCURRENTLY x ON invoices (id); DROP TABLE invoices": "may follow",
	} {
		id, _ := w.create("support")
		body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "c", SQL: sqlText}}})
		if r := w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)); r.code != 200 {
			if !strings.Contains(r.Det, want) {
				t.Errorf("%s: %d %s", sqlText, r.code, r.raw)
			}
			w.want(w.act("agent", id, "discard"), 200, "")
			continue
		}
		w.failures(w.act("agent", id, "verify"), want)
		w.want(w.act("agent", id, "discard"), 200, "")
	}
	if left := text(root, "SELECT count(*) FROM pg_roles WHERE rolname ~ '^seigo_(shadow|verify|base)_'"); left != "0" {
		t.Errorf("%s copies left behind", left)
	}
}
