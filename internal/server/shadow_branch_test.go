package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
)

// noCopy is a verify command that succeeds only without a copy of the database.
var noCopy = []string{"sh", "-c", `test -z "$SEIGO_SHADOW_DATABASE"`}

func skipUnchanged(a *config.ShadowApp) {
	db := *a.Database
	db.SkipUnchanged = true
	a.Database = &db
}

func madeCopy(t *testing.T, r shadowReply, made bool) {
	t.Helper()
	if r.Sess == nil || r.Sess.Report == nil || r.Sess.Report.DatabaseCopy == nil {
		t.Fatalf("no word about the copy: %s", r.raw)
	}
	if c := r.Sess.Report.DatabaseCopy; c.Made != made || made == (c.Skipped != "") {
		t.Errorf("copy: %+v, want made=%v", c, made)
	}
	if w := r.Sess.Witness; w != nil && (w.DatabaseSkipped == "") != made {
		t.Errorf("the witness says %q", w.DatabaseSkipped)
	}
}

// A candidate without any sign of database work is verified without a copy,
// and the record says why.
func TestShadowSkipsTheCopy(t *testing.T) {
	w := newShadowWorld(t)
	w.app("billing", func(a *config.ShadowApp) { skipUnchanged(a); a.VerifyCommand = noCopy })
	before := w.production()
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "def refund():\n    return True\n"})
	r := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	madeCopy(t, r, false)
	if !strings.Contains(string(r.raw), "skipped: the candidate has no new migration") { // in the signed event
		t.Errorf("no event says so: %s", r.raw)
	}
	done := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if now := w.production(); now.data != before.data || now.ref == before.ref {
		t.Error("the promotion changed something else than the code")
	}
	w.clean(done.Sess)

	// Without the option there is always a copy.
	w.app("billing", func(a *config.ShadowApp) { a.Database.SkipUnchanged = false })
	id, clone = w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "x = 1\n"})
	r = w.act("operator", id, "verify")
	w.failures(r, "exited with status 1")
	madeCopy(t, r, true)
}

// Nothing that may be a database change is skipped.
func TestShadowNeverSkipsDatabaseWork(t *testing.T) {
	w := newShadowWorld(t)
	w.app("billing", func(a *config.ShadowApp) { skipUnchanged(a); a.VerifyCommand = []string{"true"} })
	for name, body := range map[string]string{
		"migrations/002_refunds.sql": goodMigration, "seed.sql": "SELECT 1;\n", "models.py": "x = 1\n", "schema.graphql": "x\n", "Migrate.sh": "true\n", "app_db.py": "x = 1\n",
	} {
		id, clone := w.create("billing")
		w.commit(clone, map[string]string{name: body})
		r := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
		t.Run(name, func(t *testing.T) { madeCopy(t, r, true) })
	}
	// A file that Seigo cannot place fails, and nothing is called skipped.
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_refunds.down.sql": goodMigration})
	r := w.want(w.act("operator", id, "verify"), 422, shadow.StateOpen)
	if c := r.Sess.Report.DatabaseCopy; c != nil && !c.Made {
		t.Errorf("an unclear migration was skipped: %+v", c)
	}
	// Nor does a deleted migration count as no change.
	id, clone = w.create("billing")
	run(t, clone, "git", "mv", "migrations/001_init.sql", "notes.txt")
	run(t, clone, "git", "commit", "-qm", "agent work")
	r = w.want(w.act("operator", id, "verify"), 422, shadow.StateOpen)
	if c := r.Sess.Report.DatabaseCopy; c != nil && !c.Made {
		t.Errorf("a removed migration was skipped: %+v", c)
	}
	// Migrations are not looked for, so nobody knows.
	w.app("billing", func(a *config.ShadowApp) { a.MigrationsDir = "" })
	id, clone = w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "x = 1\n"})
	madeCopy(t, w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified), true)

	// A session with an API call only, and then with SQL too.
	w.app("support", skipUnchanged)
	id, _ = w.create("support")
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	madeCopy(t, w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified), false)
	body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "x", SQL: "UPDATE invoices SET amount_cents = 1 WHERE id = 3"}}})
	w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
	madeCopy(t, w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified), true)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !strings.Contains(w.production().data, "3:2:1") {
		t.Error("the change after a skipped verification did not reach production")
	}
}

// Nobody gets the login of a pushed session's copy, so the push makes none.
func TestShadowPushMakesNoCopy(t *testing.T) {
	db := filepath.Join(t.TempDir(), "mono.db")
	conn, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1)"); err != nil {
		t.Fatal(err)
	}
	g := newGitWorld(t, func(a *config.ShadowApp) {
		if err := os.Mkdir(filepath.Join(a.Repository, "migrations"), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(a.Repository, "migrations", ".gitkeep"), "")
		run(t, a.Repository, "git", "add", ".")
		run(t, a.Repository, "git", "commit", "-qm", "migrations")
		a.MigrationsDir, a.Database = "migrations", &config.ShadowDatabase{Driver: "sqlite", Path: db, SkipUnchanged: true}
	})
	databases := func(id string) (n int) {
		_ = filepath.WalkDir(filepath.Join(g.opts.StateDir, "shadow", id), func(path string, d os.DirEntry, err error) error {
			if raw, err := os.ReadFile(path); err == nil && bytes.HasPrefix(raw, []byte("SQLite format 3")) {
				n++
			}
			return nil
		})
		return n
	}
	verify := func(id string, made bool) {
		t.Helper()
		r := g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", "")
		if err := expect(r, 200, shadow.StateVerified); err != nil {
			t.Fatal(err)
		}
		madeCopy(t, r, made)
	}
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // new\n", "work")
	id := g.push(dir, "work")
	if n := databases(id); n != 0 {
		t.Errorf("the push made %d copies of the database", n)
	}
	verify(id, false)
	if n := databases(id); n != 0 {
		t.Errorf("a verification without database work left %d copies", n)
	}
	// The same session then gets a migration, and its first copy.
	g.change(dir, "migrations/001_x.sql", "ALTER TABLE t ADD COLUMN x int;\n", "work")
	if again := g.push(dir, "work"); again != id {
		t.Fatal("another session")
	}
	verify(id, true)
	verify(id, true)
	if err := expect(g.call("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", ""), 200, shadow.StatePromoted); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec("SELECT x FROM t"); err != nil {
		t.Error(err)
	}
}

// pgWorld is a world whose billing app has a PostgreSQL database.
type pgWorld struct {
	*shadowWorld
	root, prod *sql.DB
	dsn        *url.URL // production, for its owner
}

func (p pgWorld) run(db *sql.DB, qs ...string) {
	p.t.Helper()
	for _, q := range qs {
		if _, err := db.Exec(q); err != nil {
			p.t.Fatalf("%s: %v", q, err)
		}
	}
}

func (p pgWorld) text(db *sql.DB, q string) (s string) {
	p.t.Helper()
	if err := db.QueryRow(q).Scan(&s); err != nil {
		p.t.Fatalf("%s: %v", q, err)
	}
	return s
}

func (p pgWorld) connect(dsn string) *sql.DB {
	p.t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		p.t.Fatal("open PostgreSQL")
	}
	p.t.Cleanup(func() { _ = db.Close() })
	return db
}

func newPGWorld(t *testing.T, name string) pgWorld {
	t.Helper()
	admin := os.Getenv("SEIGO_SHADOW_PG_DSN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	p := pgWorld{shadowWorld: newShadowWorld(t)}
	p.root = p.connect(admin)
	drop := []string{"DROP DATABASE IF EXISTS " + name + " WITH (FORCE)", "DROP ROLE IF EXISTS " + name + "_owner"}
	p.run(p.root, append(drop, "CREATE ROLE "+name+"_owner LOGIN CREATEDB CREATEROLE PASSWORD 'CANARYprod'", "CREATE DATABASE "+name+" OWNER "+name+"_owner")...)
	t.Cleanup(func() { p.run(p.connect(admin), drop...) })
	rows, err := p.root.Query("SELECT 'REVOKE CONNECT ON DATABASE '||quote_ident(datname)||' FROM PUBLIC' FROM pg_database WHERE datallowconn")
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
	p.run(p.root, revokes...)
	if p.dsn, err = url.Parse(admin); err != nil {
		t.Fatal("bad DSN")
	}
	p.dsn.User, p.dsn.Path = url.UserPassword(name+"_owner", "CANARYprod"), "/"+name
	t.Setenv("BRANCH_TEST_DSN", p.dsn.String())
	p.prod = p.connect(p.dsn.String())
	p.run(p.prod, "CREATE TABLE invoices (id int PRIMARY KEY, amount_cents int NOT NULL)", "INSERT INTO invoices SELECT g, g * 100 FROM generate_series(1, 50) g")
	return p
}

// use puts a branch provider into the configuration.
func (p pgWorld) use(branch *config.ShadowBranch) {
	p.t.Helper()
	p.app("billing", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{"true"}
		a.Database = &config.ShadowDatabase{Driver: "postgres", DSNEnv: "BRANCH_TEST_DSN", PGBinDir: os.Getenv("SEIGO_SHADOW_PG_BIN"), Branch: branch}
	})
	if err := p.cfg.Validate(); err != nil {
		p.t.Fatal(err)
	}
	p.cfg.RegisterBrokerEnv()
	p.srv = New(p.opts)
}

const bigMigration = "ALTER TABLE invoices ALTER COLUMN amount_cents TYPE bigint;\nUPDATE invoices SET amount_cents = 0 WHERE id <= 2;\n"

// story runs a session from its creation to the promotion.
func (p pgWorld) story(provider string) {
	t := p.t
	t.Helper()
	r := p.want(p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	id := r.Sess.ID
	agent := p.connect(r.Acc.Database)
	p.run(agent, "UPDATE invoices SET amount_cents = 1", "ALTER TABLE invoices ADD COLUMN mine int")
	if got := p.text(p.prod, "SELECT sum(amount_cents)::text FROM invoices"); got != "127500" {
		t.Fatalf("production has %s", got)
	}
	p.commit(r.Acc.Repository, map[string]string{"migrations/002_big.sql": bigMigration})
	r = p.want(p.act("operator", id, "verify"), 200, shadow.StateVerified)
	madeCopy(t, r, true)
	if b := r.Sess.Report.DatabaseCopy.Base; b == nil || !b.Ready || b.Provider != provider || r.Sess.Copies == nil || !r.Sess.Copies.Ready || b.Point != r.Sess.Copies.Point {
		t.Errorf("the copy is of %+v, the session's of %+v", b, r.Sess.Copies)
	}
	m := r.Sess.Report.Migration
	if m == nil || m.StrongestLock != "ACCESS EXCLUSIVE" || len(m.Rewrites) == 0 || len(m.Rows) != 1 || m.Rows[0].Updated != 2 {
		t.Errorf("telemetry: %+v", m)
	}
	if !strings.Contains(string(r.raw), "migration_telemetry_digest") {
		t.Error("no signed event names the telemetry")
	}
	done := p.want(p.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !done.Sess.CleanedUp {
		t.Error("not cleaned up")
	}
	if got := p.text(p.prod, "SELECT sum(amount_cents)::text||(SELECT data_type FROM information_schema.columns WHERE table_name='invoices' AND column_name='amount_cents') FROM invoices"); got != "127200bigint" {
		t.Errorf("production has %s", got)
	}
}

func (p pgWorld) leftovers() string {
	return p.text(p.root, `SELECT coalesce((SELECT string_agg(datname, ',') FROM pg_database WHERE datname ~ '^seigo_(shadow|verify|base)_'),'')||coalesce((SELECT string_agg(rolname, ',') FROM pg_roles WHERE rolname ~ '^seigo_(shadow|verify|base)_'),'')`)
}

func TestShadowTemplateStoryPostgres(t *testing.T) {
	p := newPGWorld(t, "tplshop")
	t.Setenv("BRANCH_TEST_ADMIN", os.Getenv("SEIGO_SHADOW_PG_DSN"))
	branch := &config.ShadowBranch{Provider: "pg_template", DSNEnv: "BRANCH_TEST_ADMIN", Template: "tplshop_golden"}
	if v := p.text(p.root, "SHOW server_version_num"); v < "180000" {
		branch.FileCopyMethod = "copy"
	}
	p.use(branch)
	t.Cleanup(func() {
		db := p.connect(os.Getenv("SEIGO_SHADOW_PG_DSN"))
		p.run(db, "ALTER DATABASE tplshop_golden IS_TEMPLATE false", "DROP DATABASE tplshop_golden")
		rows, err := db.Query(`SELECT 'DROP ROLE '||rolname FROM pg_roles WHERE rolname LIKE 'seigo\_golden\_%'`)
		if err != nil {
			t.Fatal(err)
		}
		var drops []string
		for rows.Next() {
			var q string
			_ = rows.Scan(&q)
			drops = append(drops, q)
		}
		p.run(db, drops...)
	})
	refused := func(why string) {
		t.Helper()
		p.takeLog()
		r := p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`)
		logged := p.takeLog()
		if r.code != 500 || !strings.Contains(r.Det, "The server log has the reason under reference ") || !strings.Contains(logged, why) {
			t.Errorf("%d %s (log: %s), want %q in server log", r.code, r.raw, logged, why)
			if r.Sess != nil { // later tests look for leftovers
				p.act("agent", r.Sess.ID, "discard")
			}
		}
		if l := p.leftovers(); l != "" {
			t.Errorf("left behind: %s", l)
		}
	}
	refresh := func() {
		t.Helper()
		if _, err := shadow.RefreshTemplate(context.Background(), p.cfg.Shadow.Apps["billing"].Database); err != nil {
			t.Fatal(err)
		}
	}
	refused("does not exist")
	refresh()
	p.story("pg_template")
	refused("another schema than production") // the promotion changed it
	refresh()

	// A template with another schema comes between the agent's copy and the
	// verification.
	r := p.want(p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	p.commit(r.Acc.Repository, map[string]string{"note.txt": "code only\n"})
	p.run(p.prod, "ALTER TABLE invoices ADD COLUMN passing int")
	refresh()
	p.run(p.prod, "ALTER TABLE invoices DROP COLUMN passing")
	p.takeLog()
	v := p.act("operator", r.Sess.ID, "verify")
	logged := p.takeLog()
	if v.code != 500 || !strings.Contains(v.Det, "The server log has the reason under reference ") || !strings.Contains(logged, "another schema than production") {
		t.Errorf("another template passed: %d %s (log: %s)", v.code, v.raw, logged)
	}
	if l := p.leftovers(); strings.Contains(l, "seigo_verify") {
		t.Errorf("left behind: %s", l)
	}
	refresh()
	p.want(p.act("operator", r.Sess.ID, "verify"), 200, shadow.StateVerified)
	p.want(p.act("agent", r.Sess.ID, "discard"), 200, shadow.StateDiscarded)

	// The copies are where the session says, whatever the file says later.
	id, _ := p.create("billing")
	p.use(nil)
	r = p.act("agent", id, "discard")
	if r.Sess == nil || r.Sess.CleanedUp || p.leftovers() == "" {
		t.Errorf("copies of another provider count as removed: %s", r.raw)
	}
	p.use(branch)
	if r := p.want(p.act("agent", id, "discard"), 200, shadow.StateDiscarded); !r.Sess.CleanedUp || p.leftovers() != "" {
		t.Errorf("left behind: %s", p.leftovers())
	}
	if strings.Contains(p.seen.String(), "CANARY") {
		t.Error("a password reached a caller")
	}
}

// branchAPI is a server on loopback that speaks the API of Neon. Each branch is
// a PostgreSQL cluster of its own with the parent's roles and passwords.
type branchAPI struct {
	t      *testing.T
	p      pgWorld
	bin    string
	mu     sync.Mutex
	made   map[string]map[string]any
	hide   bool // new branches come with an unreadable answer and are not listed
	number int
}

func (a *branchAPI) dir(id string) string { return filepath.Join(a.p.opts.WorkDir, "pg-"+id) }

func (a *branchAPI) port(id string) string {
	raw, _ := os.ReadFile(filepath.Join(a.dir(id), "port"))
	return string(raw)
}

func (a *branchAPI) start(id string) error {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		return err
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	dir := a.dir(id)
	do := func(name string, args ...string) error {
		cmd := exec.Command(filepath.Join(a.bin, name), args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		return nil
	}
	pw := dir + ".pw"
	if err := os.WriteFile(pw, []byte("branch"), 0o600); err != nil {
		return err
	}
	if err := do("initdb", "-D", dir, "-U", "postgres", "-A", "scram-sha-256", "--pwfile="+pw, "-E", "UTF8", "--locale=C", "-N"); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "port"), []byte(port), 0o600); err != nil {
		return err
	}
	if err := do("pg_ctl", "-D", dir, "-w", "-l", dir+".log", "-o", "-p "+port+" -c listen_addresses=::1 -c unix_socket_directories= -c fsync=off", "start"); err != nil {
		return err
	}
	super := "postgres://postgres:branch@[::1]:" + port + "/"
	db, err := sql.Open("pgx", super+"postgres?sslmode=disable")
	if err != nil {
		return err
	}
	defer db.Close()
	for _, q := range []string{"CREATE ROLE neonshop_owner LOGIN CREATEDB CREATEROLE BYPASSRLS PASSWORD 'CANARYprod'", "CREATE DATABASE neonshop OWNER neonshop_owner"} {
		if _, err := db.Exec(q); err != nil {
			return err
		}
	}
	file := dir + ".dump"
	if err := do("pg_dump", "-Fc", "-f", file, a.p.dsn.String()); err != nil {
		return err
	}
	return do("pg_restore", "--exit-on-error", "-d", super+"neonshop?sslmode=disable", file)
}

func (a *branchAPI) stop(id string) {
	_ = exec.Command(filepath.Join(a.bin, "pg_ctl"), "-D", a.dir(id), "-m", "immediate", "-w", "stop").Run()
	_ = os.RemoveAll(a.dir(id))
}

func (a *branchAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/projects/shop-1")
	id := strings.TrimPrefix(path, "/branches/")
	reply := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	b, known := a.made[id]
	switch {
	case r.Header.Get("Authorization") != "Bearer napi_CANARY":
		reply(401, map[string]string{})
	case r.Method == "POST" && path == "/branches":
		var in struct {
			Branch map[string]any `json:"branch"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		a.number++
		id := fmt.Sprintf("br-%d", a.number)
		in.Branch["id"] = id
		in.Branch["parent_lsn"] = "0/ABC"
		a.made[id] = in.Branch
		if err := a.start(id); err != nil {
			a.t.Errorf("start a branch: %v", err)
			reply(500, map[string]string{})
			return
		}
		if a.hide {
			_, _ = w.Write([]byte("{"))
			return
		}
		reply(201, map[string]any{"branch": in.Branch, "endpoints": []map[string]string{{"id": "ep-" + id, "host": "::1", "branch_id": id}}})
	case r.Method == "POST" && strings.HasSuffix(path, "/roles"):
		var in struct {
			Role struct {
				Name   string    `json:"name"`
				Groups *[]string `json:"membership_roles"`
			} `json:"role"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Role.Groups == nil || len(*in.Role.Groups) > 0 {
			a.t.Error("the login would be a neon_superuser")
		}
		db := a.p.connect("postgres://postgres:branch@[::1]:" + a.port(strings.TrimSuffix(id, "/roles")) + "/postgres?sslmode=disable")
		a.p.run(db, "CREATE ROLE "+in.Role.Name+" LOGIN PASSWORD 'own'")
		reply(201, map[string]any{"role": map[string]string{"name": in.Role.Name, "password": "own"}})
	case r.Method == "GET" && path == "/branches":
		list := []any{}
		for _, b := range a.made {
			if !a.hide {
				list = append(list, b)
			}
		}
		reply(200, map[string]any{"branches": list})
	case r.Method == "GET" && path == "/connection_uri":
		reply(200, map[string]string{"uri": "postgres://neonshop_owner:CANARYprod@[::1]:" + a.port(r.URL.Query().Get("branch_id")) + "/neonshop?sslmode=disable"})
	case r.Method == "GET" && known:
		reply(200, map[string]any{"branch": b})
	case r.Method == "DELETE" && known && id != "br-main":
		a.stop(id)
		delete(a.made, id)
		reply(200, map[string]any{})
	default:
		reply(404, map[string]string{})
	}
}

// TestNeonStory needs initdb besides what the other tests need, for the
// branches. They are on another address than production, as with Neon.
func TestNeonStory(t *testing.T) {
	bin := os.Getenv("SEIGO_SHADOW_PG_BIN")
	if _, err := os.Stat(filepath.Join(bin, "initdb")); bin == "" || err != nil {
		t.Skip("no initdb in SEIGO_SHADOW_PG_BIN")
	}
	p := newPGWorld(t, "neonshop")
	api := &branchAPI{t: t, p: p, bin: bin, made: map[string]map[string]any{"br-main": {"id": "br-main", "name": "main", "default": true}}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	t.Cleanup(func() {
		for id := range api.made {
			api.stop(id)
		}
	})
	t.Setenv("BRANCH_TEST_KEY", "napi_CANARY")
	p.use(&config.ShadowBranch{Provider: "neon", APIKeyEnv: "BRANCH_TEST_KEY", APIURL: srv.URL, ProjectID: "shop-1", ParentBranchID: "br-main"})
	p.story("neon")
	if len(api.made) != 1 || api.number != 2 {
		t.Errorf("%d branches made, left: %v", api.number, api.made)
	}
	if l := p.leftovers(); l != "" {
		t.Errorf("copies on production's server: %s", l)
	}

	// The same doubt in a verification: it is not repeated beside a copy that
	// may still turn up.
	id, clone := p.create("billing")
	p.commit(clone, map[string]string{"note.txt": "code only\n"})
	api.hide = true
	if r := p.act("operator", id, "verify"); r.code < 400 {
		t.Errorf("%d %s", r.code, r.raw)
	}
	if r := p.act("operator", id, "verify"); r.code != 409 || r.Err != "wrong_state" || len(api.made) != 3 {
		t.Errorf("%d %s, branches %v", r.code, r.raw, api.made)
	}
	api.hide = false
	p.want(p.act("operator", id, "verify"), 200, shadow.StateVerified)
	if r := p.want(p.act("agent", id, "discard"), 200, shadow.StateDiscarded); !r.Sess.CleanedUp || len(api.made) != 1 {
		t.Errorf("%s, branches %v", r.raw, api.made)
	}

	// Nobody knows whether the copy was made, so the session is not clean.
	api.hide = true
	if r := p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`); r.code < 400 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	var list struct {
		Sessions []*shadow.Session `json:"sessions"`
	}
	if err := json.Unmarshal(p.do("agent", "GET", "/v1/shadow/sessions", "").raw, &list); err != nil {
		t.Fatal(err)
	}
	var s *shadow.Session
	for _, x := range list.Sessions { // newest first
		if s == nil && x.State == shadow.StateDiscarded {
			s = x
		}
	}
	if s == nil || s.CleanedUp || len(s.Unsure) != 1 || len(api.made) != 2 {
		t.Fatalf("%+v, branches %v", s, api.made)
	}
	if r := p.act("agent", s.ID, "discard"); r.Sess == nil || r.Sess.CleanedUp {
		t.Errorf("not listed counts as removed: %s", r.raw)
	}
	api.hide = false
	if r := p.act("agent", s.ID, "discard"); r.Sess == nil || !r.Sess.CleanedUp || len(r.Sess.Unsure) != 0 || len(api.made) != 1 {
		t.Errorf("%s, branches %v", r.raw, api.made)
	}
	if strings.Contains(p.seen.String(), "CANARY") {
		t.Error("the key or a password reached a caller")
	}
}
