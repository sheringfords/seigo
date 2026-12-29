package server

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
)

const rawMail = "ada.lovelace@corp.test"

// customersMasking covers the table customers of the billing app.
func customersMasking() *config.ShadowMasking {
	return &config.ShadowMasking{KeyEnv: "SHADOW_TEST_MASKING_KEY", Transforms: map[string]config.MaskTransform{
		"customers.id": {Kind: config.MaskKeep}, "customers.name": {Kind: config.MaskEmail}}}
}

// mask changes the database of the billing app, without a check of the
// configuration.
func (w *shadowWorld) mask(change func(*config.ShadowDatabase)) {
	w.app("billing", func(a *config.ShadowApp) {
		db := *a.Database
		change(&db)
		a.Database = &db
	})
	w.srv = New(w.opts)
}

// noRawFile reports files of the session that hold needle, except for the
// snapshot, which only the server opens.
func (w *shadowWorld) noRawFile(id, needle string) {
	w.t.Helper()
	files := 0
	err := filepath.WalkDir(filepath.Join(w.opts.StateDir, "shadow", id), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path == filepath.Join(w.opts.StateDir, "shadow", id, "server", "snapshot") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil && bytes.Contains(raw, []byte(needle)) {
			w.t.Errorf("%s holds the raw value", path)
		}
		files++
		return err
	})
	if err != nil || files == 0 {
		w.t.Fatalf("%d files, %v", files, err)
	}
}

func (w *shadowWorld) refusedSession(why string) {
	w.t.Helper()
	w.takeLog()
	r := w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`)
	if logged := w.takeLog(); r.code != 500 || r.Acc != nil || !strings.Contains(logged, why) || strings.Contains(string(r.raw)+logged, "corp.test") {
		w.t.Errorf("%d %s (log: %s), want %q", r.code, r.raw, logged, why)
	}
	left, _ := filepath.Glob(filepath.Join(w.opts.StateDir, "shadow", "*"))
	if len(left) != 0 {
		w.t.Errorf("left behind: %v", left)
	}
}

// checkMasking compares what a session, its events and its witness say.
func checkMasking(t *testing.T, s *shadow.Session, column string) {
	t.Helper()
	for name, m := range map[string]*shadow.MaskingRecord{"session": s.Masking, "agent's copy": s.Witness.AgentMasking, "verified copy": s.Witness.Masking, "report": s.Report.DatabaseCopy.Masking} {
		if m == nil || len(m.Columns) != 1 || m.Columns[0].Column != column || m.Columns[0].Rows == 0 || m.RulesDigest == "" {
			t.Fatalf("%s: %+v", name, m)
		}
	}
	want, err := s.Masking.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range s.Events {
		if e.EventType == "shadow.opened" || strings.HasSuffix(e.EventType, "opened") {
			if e.Details["masking_digest"] != want {
				t.Errorf("the event of the creation says %v", e.Details)
			}
			return
		}
	}
	t.Error("no event of the creation")
}

// Neither the agent nor the verification command sees a raw value, and
// production keeps it.
func TestShadowMaskingStory(t *testing.T) {
	w := newShadowWorld(t)
	t.Setenv("SHADOW_TEST_MASKING_KEY", strings.Repeat("k", 40))
	w.exec("UPDATE customers SET name = '" + rawMail + "' WHERE id = 1")
	seen := filepath.Join(t.TempDir(), "seen")
	w.app("billing", func(a *config.ShadowApp) { // keeps the file that it gets
		a.VerifyCommand = []string{"sh", "-c", `cp "$SEIGO_SHADOW_DATABASE" ` + seen}
	})
	w.mask(func(db *config.ShadowDatabase) {
		db.SensitiveTables, db.Masking = []string{"customers"}, customersMasking()
	})
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	id := r.Sess.ID
	w.noRawFile(id, rawMail)
	if raw, err := os.ReadFile(r.Acc.Database); err != nil || !bytes.Contains(raw, []byte("@example.invalid")) {
		t.Fatalf("the agent's copy is not masked: %v", err)
	}
	w.commit(r.Acc.Repository, map[string]string{"migrations/002_refunds.sql": goodMigration})
	r = w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.noRawFile(id, rawMail)
	if raw, err := os.ReadFile(seen); err != nil || bytes.Contains(raw, []byte(rawMail)) || !bytes.Contains(raw, []byte("@example.invalid")) {
		t.Errorf("the verification command got a raw copy: %v", err)
	}
	checkMasking(t, r.Sess, "customers.name")
	done := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if err := done.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Error(err)
	}
	forged := *done.Sess
	forged.Masking = nil
	if forged.CheckReceipt(w.opts.Identity.PublicKey) == nil {
		t.Error("the masking of the session does not have to be that of the witness")
	}
	db := w.open()
	defer db.Close()
	var name string
	if err := db.QueryRow("SELECT name FROM customers WHERE id = 1").Scan(&name); err != nil || name != rawMail {
		t.Errorf("production has %q, %v", name, err)
	}
	if strings.Contains(w.seen.String(), rawMail) {
		t.Error("an answer holds the raw value")
	}
	w.clean(done.Sess)
}

// If a copy cannot be masked, there is no session and no copy.
func TestShadowMaskingFailsClosed(t *testing.T) {
	w := newShadowWorld(t)
	w.exec("UPDATE customers SET name = '" + rawMail + "' WHERE id = 1")
	key := strings.Repeat("k", 40)
	for _, x := range []struct {
		why, key string
		change   func(*config.ShadowDatabase)
	}{
		{"there is no masking", key, func(db *config.ShadowDatabase) { db.Sensitive, db.Masking = true, nil }},
		{"there is no masking", key, func(db *config.ShadowDatabase) {
			db.Sensitive, db.SensitiveTables, db.Masking = false, []string{"customers"}, nil
		}},
		{"does not cover sensitive data: say what happens to invoices.id", key, func(db *config.ShadowDatabase) {
			db.Sensitive, db.SensitiveTables, db.Masking = true, nil, customersMasking()
		}},
		{"no such column", key, func(db *config.ShadowDatabase) {
			db.Sensitive, db.Masking = false, customersMasking()
			db.Masking.Transforms["customers.mail"] = config.MaskTransform{Kind: config.MaskNull}
		}},
		{"no table clients", key, func(db *config.ShadowDatabase) {
			db.Masking = customersMasking()
			db.Masking.Transforms["clients.mail"] = config.MaskTransform{Kind: config.MaskNull}
		}},
		{"NOT NULL", key, func(db *config.ShadowDatabase) {
			db.Masking = customersMasking()
			db.Masking.Transforms["customers.name"] = config.MaskTransform{Kind: config.MaskNull}
		}},
		{"must hold the masking key", "short", func(db *config.ShadowDatabase) { db.Masking = customersMasking() }},
	} {
		t.Setenv("SHADOW_TEST_MASKING_KEY", x.key)
		w.mask(x.change)
		w.refusedSession(x.why)
	}
}

// The agent has seen its copy, so a masking that is added later does not make
// the session a masked one.
func TestShadowMaskingAddedLater(t *testing.T) {
	w := newShadowWorld(t)
	t.Setenv("SHADOW_TEST_MASKING_KEY", strings.Repeat("k", 40))
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": goodMigration})
	w.mask(func(db *config.ShadowDatabase) { db.Masking = customersMasking() })
	w.failures(w.act("operator", id, "verify"), "made with other masking")
}

// staticReplay records an answer that needs no database, and sets up its replay.
func (p pgWorld) staticReplay() {
	p.t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		p.t.Skip("python3 is needed")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	p.t.Cleanup(up.Close)
	const serve = `import http.server, os
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
host, port = os.environ["SEIGO_SHADOW_ADDR"].split(":")
s = http.server.HTTPServer((host, int(port)), H)
if "SEIGO_SHADOW_ADDR_FILE" in os.environ:
    with open(os.environ["SEIGO_SHADOW_ADDR_FILE"], "w") as f:
        f.write("%s:%d" % s.server_address)
s.serve_forever()
`
	p.cfg.Targets["billing-api"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}
	p.app("billing", func(a *config.ShadowApp) {
		a.Replay = &config.ShadowReplay{ServeCommand: []string{python, "-c", serve}, Capture: []string{"billing-api"}, MaxSamples: 5}
	})
	if err := p.cfg.Validate(); err != nil {
		p.t.Fatal(err)
	}
	p.srv = New(p.opts)
	p.read("agent", "/status")
	p.store() // has the record
}

func TestShadowMaskingStoryPostgres(t *testing.T) {
	p := newPGWorld(t, "maskshop")
	t.Setenv("SHADOW_TEST_MASKING_KEY", strings.Repeat("k", 40))
	p.run(p.prod, "CREATE TABLE people (id int PRIMARY KEY, email text NOT NULL UNIQUE)", "INSERT INTO people SELECT g, 'ada'||g||'@corp.test' FROM generate_series(1, 20) g")
	// A database that somebody else needs open, as on a managed server.
	p.run(p.root, "DROP DATABASE IF EXISTS maskneighbor", "CREATE DATABASE maskneighbor")
	t.Cleanup(func() { p.run(p.connect(os.Getenv("SEIGO_SHADOW_PG_DSN")), "DROP DATABASE maskneighbor WITH (FORCE)") })
	p.use(nil)
	psql := filepath.Join(os.Getenv("SEIGO_SHADOW_PG_BIN"), "psql")
	p.app("billing", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{"sh", "-c", `test "$(` + psql + ` "$SEIGO_SHADOW_DATABASE" -Atc "SELECT count(*)||':'||count(*) FILTER (WHERE email LIKE '%@example.invalid') FROM people")" = 20:20`}
	})
	p.mask(func(db *config.ShadowDatabase) {
		db.SensitiveTables = []string{"people"}
		db.Masking = &config.ShadowMasking{KeyEnv: "SHADOW_TEST_MASKING_KEY", Transforms: map[string]config.MaskTransform{"people.id": {Kind: config.MaskKeep}, "people.email": {Kind: config.MaskEmail}}}
	})
	p.refusedSession("maskneighbor") // isolation_mode is not chosen for the operator
	p.mask(func(db *config.ShadowDatabase) { db.IsolationMode = config.IsolationManaged })
	if err := p.cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	p.staticReplay()

	r := p.want(p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	id := r.Sess.ID
	if got := p.text(p.connect(r.Acc.Database), "SELECT count(*) FILTER (WHERE email LIKE '%corp.test')||':'||count(DISTINCT email) FROM people"); got != "0:20" {
		t.Fatalf("the agent's copy: %s", got)
	}
	p.commit(r.Acc.Repository, map[string]string{"migrations/002_big.sql": bigMigration})
	r = p.want(p.act("operator", id, "verify"), 200, shadow.StateVerified)
	checkMasking(t, r.Sess, "people.email")
	if w := r.Sess.Witness; w.DatabaseIsolation != config.IsolationManaged || strings.Join(r.Sess.Copies.OpenDatabases, ",") != "maskneighbor" {
		t.Errorf("isolation: %q, copies %+v", w.DatabaseIsolation, r.Sess.Copies)
	}
	if w := r.Sess.Witness; strings.Join(w.OpenDatabases, ",") != "maskneighbor" || strings.Join(w.AgentOpenDatabases, ",") != "maskneighbor" {
		t.Errorf("the witness names the open databases %q and, for the agent, %q", w.OpenDatabases, w.AgentOpenDatabases)
	}
	// A replay on its own makes another copy, and the witness stays about the
	// verified one.
	p.run(p.root, "CREATE DATABASE maskneighbor2")
	t.Cleanup(func() {
		p.run(p.connect(os.Getenv("SEIGO_SHADOW_PG_DSN")), "DROP DATABASE IF EXISTS maskneighbor2 WITH (FORCE)")
	})
	r = p.want(p.act("operator", id, "replay"), 200, shadow.StateVerified)
	if got := strings.Join(r.Sess.Copies.OpenDatabases, ","); got != "maskneighbor" {
		t.Errorf("after the replay the session names %s", got)
	}
	done := p.want(p.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !done.Sess.CleanedUp || p.leftovers() != "" {
		t.Errorf("left behind: %s", p.leftovers())
	}
	if err := done.Sess.CheckReceipt(p.opts.Identity.PublicKey); err != nil {
		t.Error(err)
	}
	for name, forge := range map[string]func(*shadow.Session){
		"the agent's copy": func(s *shadow.Session) { s.OpenDatabases = nil },
		"the last copy":    func(s *shadow.Session) { b := *s.Copies; b.OpenDatabases = nil; s.Copies = &b },
		"the isolation":    func(s *shadow.Session) { b := *s.Copies; b.Isolation = ""; s.Copies = &b },
		"the report": func(s *shadow.Session) {
			rep, c, b := *s.Report, *s.Report.DatabaseCopy, *s.Report.DatabaseCopy.Base
			b.OpenDatabases = []string{"other"}
			c.Base, rep.DatabaseCopy, s.Report = &b, &c, &rep
		},
	} {
		forged := *done.Sess
		if forge(&forged); forged.CheckReceipt(p.opts.Identity.PublicKey) == nil {
			t.Errorf("%s: the session does not have to say what the witness says", name)
		}
	}
	if got := p.text(p.prod, "SELECT count(*) FILTER (WHERE email LIKE 'ada%@corp.test')::text FROM people"); got != "20" {
		t.Errorf("production has %s raw rows", got)
	}

	// A transform that fails leaves neither a database nor a role.
	p.mask(func(db *config.ShadowDatabase) {
		m := *db.Masking
		m.Transforms = map[string]config.MaskTransform{"people.id": {Kind: config.MaskKeep}, "people.email": {Kind: config.MaskNull}}
		db.Masking = &m
	})
	p.refusedSession("SQLSTATE 23502")
	if l := p.leftovers(); l != "" {
		t.Errorf("left behind: %s", l)
	}
}

// A golden template is raw, and its statistics hold values of production.
func TestShadowMaskingTemplatePostgres(t *testing.T) {
	p := newPGWorld(t, "masktpl")
	if v := p.text(p.root, "SHOW server_version_num"); v < "150000" {
		t.Skip("pg_template needs PostgreSQL 15")
	}
	t.Setenv("SHADOW_TEST_MASKING_KEY", strings.Repeat("k", 40))
	t.Setenv("BRANCH_TEST_ADMIN", os.Getenv("SEIGO_SHADOW_PG_DSN"))
	p.run(p.prod, "CREATE TABLE people (id int PRIMARY KEY, email text NOT NULL)", "INSERT INTO people SELECT g, 'ada'||g%3||'@corp.test' FROM generate_series(1, 300) g")
	p.use(&config.ShadowBranch{Provider: "pg_template", DSNEnv: "BRANCH_TEST_ADMIN", Template: "masktpl_golden", FileCopyMethod: "copy"})
	p.mask(func(db *config.ShadowDatabase) {
		db.SensitiveTables = []string{"people"}
		db.Masking = &config.ShadowMasking{KeyEnv: "SHADOW_TEST_MASKING_KEY", Transforms: map[string]config.MaskTransform{"people.id": {Kind: config.MaskKeep}, "people.email": {Kind: config.MaskEmail}}}
	})
	if _, err := shadow.RefreshTemplate(t.Context(), p.cfg.Shadow.Apps["billing"].Database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		db := p.connect(os.Getenv("SEIGO_SHADOW_PG_DSN"))
		p.run(db, "ALTER DATABASE masktpl_golden IS_TEMPLATE false", "DROP DATABASE masktpl_golden")
		p.run(db, `DO $$ DECLARE r text; BEGIN FOR r IN SELECT rolname FROM pg_roles WHERE rolname LIKE 'seigo\_golden\_%' LOOP EXECUTE 'DROP ROLE '||quote_ident(r); END LOOP; END $$`)
	})
	r := p.want(p.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`), 201, shadow.StateOpen)
	agent := p.connect(r.Acc.Database)
	if got := p.text(agent, "SELECT count(*) FILTER (WHERE email LIKE '%corp.test')||':'||count(DISTINCT email) FROM people"); got != "0:3" {
		t.Errorf("the agent's copy: %s", got)
	}
	if got := p.text(agent, "SELECT most_common_vals::text FROM pg_stats WHERE tablename='people' AND attname='email'"); strings.Contains(got, "corp.test") || !strings.Contains(got, "example.invalid") {
		t.Errorf("the statistics of the agent's copy: %s", got)
	}
	if done := p.want(p.act("agent", r.Sess.ID, "discard"), 200, shadow.StateDiscarded); !done.Sess.CleanedUp {
		t.Error("not cleaned up")
	}
}
