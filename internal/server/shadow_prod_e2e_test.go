package server

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// These tests run the real server handlers, kernel, Git, SQLite (and, when
// configured, PostgreSQL) on the billing app in examples/shadow-prod. The
// payment API is an independent HTTP server that counts what reaches it.
// Crashes are simulated: the promotion stops at a stage and records nothing.

const shadowStripeKey = "live-key-only-the-server-has"

// paymentAPI counts requests. status, when set, answers the nth request.
type paymentAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	badKey   int
	keys     map[string]int
	status   func(n int) int
}

func newPaymentAPI(t *testing.T) *paymentAPI {
	p := &paymentAPI{keys: map[string]int{}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.requests++
		p.keys[r.Header.Get("Idempotency-Key")]++
		if r.Header.Get("Authorization") != "Bearer "+shadowStripeKey {
			p.badKey++
		}
		if p.status != nil {
			if code := p.status(p.requests); code != 0 {
				w.WriteHeader(code)
				return
			}
		}
		_, _ = io.WriteString(w, `{"id":"re_1"}`)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *paymentAPI) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests
}

// once reports whether exactly n requests arrived, each with its own
// idempotency key and with the real credential.
func (p *paymentAPI) once(n int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.requests == n && len(p.keys) == n && p.badKey == 0
}

type shadowLogWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *shadowLogWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *shadowLogWriter) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.buf.String()
	l.buf.Reset()
	return s
}

type shadowWorld struct {
	t       *testing.T
	srv     *Server
	cfg     *config.Config
	opts    Options
	api     *paymentAPI
	repo    string
	db      string
	seen    strings.Builder // everything the server ever answered
	log     *shadowLogWriter
	clockMu sync.Mutex
	skew    time.Duration
}

func (w *shadowWorld) takeLog() string {
	return w.log.take()
}

var shadowTokens = map[string]string{"agent": "tok-agent", "other-agent": "tok-agent2", "foreign-agent": "tok-foreign",
	"steward": "tok-steward", "operator": "tok-operator", "foreign-steward": "tok-foreign-op"}

func run(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	out, err := testCommand(dir, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func testCommand(dir, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "PYTHONDONTWRITEBYTECODE=1")
	return cmd
}

// gitIn is run for goroutines.
func gitIn(dir string, args ...string) (string, error) {
	out, err := testCommand(dir, "git", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newShadowWorld(t *testing.T) *shadowWorld {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed to run the example app's tests")
	}
	root := t.TempDir()
	w := &shadowWorld{t: t, api: newPaymentAPI(t), repo: filepath.Join(root, "repo"), db: filepath.Join(root, "billing.db")}
	if err := os.CopyFS(w.repo, os.DirFS("../../examples/shadow-prod/app")); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(filepath.Join(w.repo, "__pycache__"))
	run(t, w.repo, "git", "init", "-q", "-b", "main")
	run(t, w.repo, "git", "add", ".")
	run(t, w.repo, "git", "commit", "-qm", "billing app")
	schema, err := os.ReadFile(filepath.Join(w.repo, "migrations", "001_init.sql"))
	if err != nil {
		t.Fatal(err)
	}
	db := w.open()
	for _, q := range []string{string(schema), "INSERT INTO customers VALUES (1,'Ada'),(2,'Lin')", "INSERT INTO invoices VALUES (1,1,10000),(2,1,2500),(3,2,7000)"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SHADOW_TEST_STRIPE_KEY", shadowStripeKey)
	database := &config.ShadowDatabase{Driver: "sqlite", Path: w.db, Invariants: []config.ShadowInvariant{
		{Name: "no negative invoice", Query: "SELECT COUNT(*) FROM invoices WHERE amount_cents < 0", Equals: "0"},
		{Name: "customer 2 still owes", Query: "SELECT COUNT(*) > 0 FROM invoices WHERE customer_id = 2 AND amount_cents > 0", Equals: "1"},
	}}
	stripe := []config.ShadowAPI{{Target: "stripe", Allow: []string{"POST /v1/refunds"}, MaxCalls: 2, Exclusive: true}}
	w.cfg = &config.Config{Version: 1,
		Targets: map[string]config.TargetConfig{"stripe": {BaseURL: w.api.URL, AtomicErrors: true, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h",
			SecretRefs: []config.SecretRef{{Name: "key", Provider: "env", Ref: "SHADOW_TEST_STRIPE_KEY", Header: "Authorization", Format: "Bearer {{secret}}"}},
			Policy:     &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 5000"}}}},
		Shadow: &config.ShadowConfig{Apps: map[string]config.ShadowApp{
			"billing": {Stewards: []string{"steward", "foreign-steward", "agent"}, Repository: w.repo, TargetRef: "refs/heads/main",
				MigrationsDir: "migrations", VerifyCommand: []string{python, "-B", "-m", "unittest"}, Database: database, API: stripe},
			"support": {Stewards: []string{"steward"}, Database: database, API: stripe},
			"notify":  {Stewards: []string{"steward"}, API: stripe},
		}}}
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	tok := func(names ...string) map[string]string {
		m := map[string]string{}
		for _, n := range names {
			m[shadowTokens[n]] = n
		}
		return m
	}
	w.log = &shadowLogWriter{}
	w.opts = Options{AllowLocalShadowVerify: true, Warnings: w.log, Config: w.cfg, Store: st, Identity: id, StateDir: stateDir, WorkDir: root, Now: w.now,
		Auth: AuthConfig{AgentTokens: tok("agent", "other-agent", "foreign-agent"), OperatorTokens: tok("steward", "operator", "foreign-steward"),
			PrincipalTenants: map[string]string{"foreign-agent": "acme", "foreign-steward": "acme", "agent": "default", "other-agent": "default",
				"steward": "default", "operator": "default", "verifier-1": "default"}}}
	w.srv = New(w.opts)
	return w
}

func (w *shadowWorld) now() time.Time {
	w.clockMu.Lock()
	defer w.clockMu.Unlock()
	return time.Now().UTC().Add(w.skew)
}

// later moves the clock past the claim of a crashed operation.
func (w *shadowWorld) later() {
	w.clockMu.Lock()
	defer w.clockMu.Unlock()
	w.skew += time.Hour
}

func (w *shadowWorld) open() *sql.DB {
	w.t.Helper()
	db, err := sql.Open("sqlite", w.db)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = db.Close() })
	return db
}

func (w *shadowWorld) exec(q string) {
	w.t.Helper()
	db := w.open()
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		w.t.Fatal(err)
	}
}

type shadowReply struct {
	code int
	raw  []byte
	Err  string `json:"error"`
	Det  string `json:"detail"`
	Sess *shadow.Session
	Acc  *shadow.Access
}

func (w *shadowWorld) do(who, method, path, body string, headers ...string) shadowReply {
	w.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if who != "" {
		r.Header.Set("Authorization", "Bearer "+shadowTokens[who])
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	testintent.Add(r)
	w.srv.ServeHTTP(rec, r)
	w.seen.WriteString(rec.Body.String())
	return parseShadowReply(feedback.Unframe(rec.Header(), rec.Code, rec.Body.Bytes()))
}

func parseShadowReply(code int, raw []byte) shadowReply {
	out := shadowReply{code: code, raw: raw}
	var env struct {
		Error   string          `json:"error"`
		Detail  string          `json:"detail"`
		Session *shadow.Session `json:"session"`
		Access  *shadow.Access  `json:"access"`
	}
	_ = json.Unmarshal(out.raw, &env)
	out.Err, out.Det, out.Sess, out.Acc = env.Error, env.Detail, env.Session, env.Access
	if out.Sess == nil && out.code == 200 {
		s := &shadow.Session{}
		if json.Unmarshal(out.raw, s) == nil && s.ID != "" {
			out.Sess = s
		}
	}
	return out
}

func (w *shadowWorld) want(r shadowReply, code int, state string) shadowReply {
	w.t.Helper()
	if r.code != code || state != "" && (r.Sess == nil || r.Sess.State != state) {
		w.t.Fatalf("got %d %s, want %d %s", r.code, r.raw, code, state)
	}
	return r
}

func (w *shadowWorld) create(app string) (id, clone string) {
	w.t.Helper()
	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"`+app+`"}`), 201, shadow.StateOpen)
	return r.Sess.ID, r.Acc.Repository
}

func (w *shadowWorld) act(who, id, verb string) shadowReply {
	w.t.Helper()
	if verb == "discard" {
		return w.do(who, "DELETE", "/v1/shadow/sessions/"+id, "")
	}
	path := "/v1/shadow/sessions/" + id
	if verb == "promote" {
		return w.do(who, "POST", path+"/promote", "", "X-Seigo-Seen-Witness", w.witness("Bearer "+shadowTokens[who], path))
	}
	return w.do(who, "POST", path+"/"+verb, "")
}

// witness is what a steward who looks at the session now would name.
func (w *shadowWorld) witness(auth, path string) string {
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Authorization", auth)
	rec := httptest.NewRecorder()
	testintent.Add(r)
	w.srv.ServeHTTP(rec, r)
	if s := parseShadowReply(rec.Code, rec.Body.Bytes()).Sess; s != nil && s.Witness != nil {
		return s.Witness.Signature
	}
	return ""
}

func (w *shadowWorld) refund(id, key, body string) shadowReply {
	w.t.Helper()
	return w.do("agent", "POST", "/v1/shadow/sessions/"+id+"/api/stripe/v1/refunds", body, "Content-Type", "application/json", "Idempotency-Key", key)
}

const refund2 = `{"invoice":2,"amount":2500}`
const goodMigration = "ALTER TABLE invoices ADD COLUMN refunded_cents INTEGER NOT NULL DEFAULT 0;\nUPDATE invoices SET refunded_cents = 2500 WHERE id = 2;\n"

func (w *shadowWorld) commit(clone string, files map[string]string) {
	w.t.Helper()
	for name, body := range files {
		write(w.t, filepath.Join(clone, name), body)
	}
	run(w.t, clone, "git", "add", ".")
	run(w.t, clone, "git", "commit", "-qm", "agent work")
}

// ready returns a verified session that changes code, database and API.
func (w *shadowWorld) ready() string {
	w.t.Helper()
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": goodMigration, "refunds.py": "def refund():\n    return True\n"})
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	return id
}

type prodState struct {
	ref, data string
	api       int
}

// production reads the three real systems directly.
func (w *shadowWorld) production() prodState {
	w.t.Helper()
	db := w.open()
	defer db.Close()
	var data string
	for _, q := range []string{"SELECT group_concat(sql, ';') FROM (SELECT sql FROM sqlite_schema ORDER BY name)",
		"SELECT group_concat(id||':'||customer_id||':'||amount_cents, ',') FROM (SELECT * FROM invoices ORDER BY id)"} {
		var s sql.NullString
		if err := db.QueryRow(q).Scan(&s); err != nil {
			w.t.Fatal(err)
		}
		data += s.String + "\n"
	}
	return prodState{run(w.t, w.repo, "git", "rev-parse", "main"), data, w.api.count()}
}

func (w *shadowWorld) unchanged(before prodState) {
	w.t.Helper()
	if now := w.production(); now != before {
		w.t.Fatalf("production changed:\n got %+v\nwant %+v", now, before)
	}
}

// promoted checks that production holds the change of ready exactly once.
func (w *shadowWorld) promoted(before prodState, r shadowReply) {
	w.t.Helper()
	w.want(r, 200, shadow.StatePromoted)
	if r.Sess.Receipt == nil || !r.Sess.Receipt.Complete || r.Sess.Receipt.Steward != "steward" {
		w.t.Fatalf("receipt: %+v", r.Sess.Receipt)
	}
	if err := r.Sess.Receipt.Verify(w.opts.Identity.PublicKey); err != nil {
		w.t.Fatal(err)
	}
	now := w.production()
	if now.ref != r.Sess.Receipt.Code.Commit || run(w.t, w.repo, "git", "rev-parse", "main^1") != before.ref {
		w.t.Fatalf("main = %s, receipt %+v", now.ref, r.Sess.Receipt.Code)
	}
	if n := strings.Count(now.data, "refunded_cents"); n != 1 {
		w.t.Fatalf("refunded_cents appears %d times:\n%s", n, now.data)
	}
	if !w.api.once(1) {
		w.t.Fatalf("payment API: %d requests, keys %v, %d without the real key", now.api, w.api.keys, w.api.badKey)
	}
	w.clean(r.Sess)
}

// clean checks that nothing of the session is left.
func (w *shadowWorld) clean(s *shadow.Session) {
	w.t.Helper()
	if _, err := os.Stat(filepath.Join(w.opts.StateDir, "shadow", s.ID)); !os.IsNotExist(err) || !s.CleanedUp {
		w.t.Fatalf("shadow files are left (cleaned_up=%v, stat: %v)", s.CleanedUp, err)
	}
	if refs := run(w.t, w.repo, "git", "for-each-ref", "refs/seigo"); refs != "" {
		w.t.Fatalf("refs are left: %s", refs)
	}
}

func (w *shadowWorld) failures(r shadowReply, want ...string) {
	w.t.Helper()
	w.want(r, 422, shadow.StateOpen)
	if r.Sess.Witness != nil || r.Sess.Report.Passed {
		w.t.Fatal("a failed verification produced a witness")
	}
	all := strings.Join(r.Sess.Report.Failures, "\n")
	for _, s := range want {
		if !strings.Contains(all, s) {
			w.t.Fatalf("failures %q do not mention %q\n%s", all, s, r.Sess.Report.Output)
		}
	}
}

func TestShadowProductionFullStory(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	id, clone := w.create("billing")
	if remotes := run(t, clone, "git", "remote"); remotes != "" {
		t.Fatalf("the clone can push to %s", remotes)
	}
	if r := w.do("agent", "POST", "/proxy/stripe/v1/refunds", refund2); r.code != 403 || r.Err != "shadow_only" {
		t.Fatalf("direct call: %d %s", r.code, r.raw)
	}
	if r := w.do("agent", "POST", "/mcp/stripe", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{}}}`); r.code != 403 || r.Err != "shadow_only" {
		t.Fatalf("direct MCP call: %d %s", r.code, r.raw)
	}

	// A destructive migration, a duplicate refund, a call that is not allowed,
	// and an amount over the target's policy limit.
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": "DELETE FROM invoices WHERE id = 2;\nALTER TABLE customers DROP COLUMN name;\n"})
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	w.want(w.refund(id, "refund-2", refund2), 200, "") // a retry is fine
	for _, r := range []shadowReply{
		w.refund(id, "refund-2-again", refund2),
		w.refund(id, "refund-2", `{"invoice":2,"amount":1}`),
		w.refund(id, "big", `{"invoice":1,"amount":9000}`),
		w.do("agent", "POST", "/v1/shadow/sessions/"+id+"/api/stripe/v1/payouts", `{"amount":1}`),
	} {
		if r.code != 403 || r.Err != "shadow_violation" {
			t.Fatalf("violation: %d %s", r.code, r.raw)
		}
	}
	w.failures(w.act("operator", id, "verify"), "duplicate of call 1", "already used for a different call", "denied by the target's policy", "does not allow",
		"deletes rows from invoices", "drops column name of customers")
	w.want(w.act("steward", id, "promote"), 409, "")
	w.unchanged(before)

	// A clean merge that breaks the combined code.
	w.want(w.do("agent", "DELETE", "/v1/shadow/sessions/"+id+"/api", ""), 200, shadow.StateOpen)
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	uses := "import unittest\nimport billing\n\nclass T(unittest.TestCase):\n    def test(self):\n        self.assertEqual(billing.%s(100), '$1.00')\n"
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": goodMigration, "test_refunds.py": fmt.Sprintf(uses, "format_money")})
	run(t, w.repo, "sh", "-c", "sed -i.bak s/format_money/format_cents/ billing.py test_billing.py && rm *.bak && git commit -qam rename")
	before.ref = run(t, w.repo, "git", "rev-parse", "main")
	w.failures(w.act("operator", id, "verify"), "verification command exited")
	w.unchanged(before)

	w.commit(clone, map[string]string{"test_refunds.py": fmt.Sprintf(uses, "format_cents")})
	v := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	wit := v.Sess.Witness
	if err := wit.Verify(w.opts.Identity.PublicKey); err != nil {
		t.Fatal(err)
	}
	if wit.BaseSHA != before.ref || wit.CombinedTree == "" || wit.ShadowDBDigest == "" || wit.IntentsDigest == "" || wit.PolicyRev == "" {
		t.Fatalf("witness is not bound: %+v", wit)
	}
	w.unchanged(before)

	done := w.act("steward", id, "promote")
	w.promoted(before, done)
	again := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if again.Sess.Receipt.Signature != done.Sess.Receipt.Signature {
		t.Fatal("repeating the promotion issued another receipt")
	}
	w.promoted(before, again)

	// The session's history is a normal signed proof bundle.
	ev := again.Sess.Events
	if _, err := proof.VerifyBundle(proof.Bundle{SchemaVersion: proof.SchemaVersion, KeyID: w.opts.Identity.KeyID, PublicKeyPEM: w.opts.Identity.PublicPEM,
		RootHash: ev[len(ev)-1].EventHash, Events: ev, Run: proof.RunSummary{RunID: id, ActionName: "shadow:billing", IdempotencyKey: id}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.seen.String(), shadowStripeKey) {
		t.Fatal("the production key reached a caller")
	}
}

func TestShadowAgentWithoutRepository(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"support"}`), 201, shadow.StateOpen)
	id := r.Sess.ID
	if r.Acc.Repository != "" || r.Sess.BaseSHA != "" || r.Sess.Surfaces.Code || r.Acc.Database == "" {
		t.Fatalf("session: %s", r.raw)
	}
	w.failures(w.act("agent", id, "verify"), "nothing to promote")
	set := func(sql string) shadowReply {
		body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "credit", SQL: sql}}})
		return w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body))
	}
	w.want(set("UPDATE invoices SET amount_cents = 0"), 200, shadow.StateOpen)
	w.failures(w.act("agent", id, "verify"), "invariant customer 2 still owes")
	w.want(set("UPDATE invoices SET amount_cents = 1; COMMIT"), 400, "")
	w.unchanged(before)

	w.want(set("UPDATE invoices SET amount_cents = amount_cents - 1000 WHERE id = 3"), 200, shadow.StateOpen)
	w.want(w.refund(id, "", `{"invoice":3,"amount":1000}`), 200, "")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	w.unchanged(before)
	w.want(w.act("agent", id, "promote"), 403, "")
	done := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	now := w.production()
	if now.ref != before.ref || !strings.Contains(now.data, "3:2:6000") || now.api != 1 || done.Sess.Receipt.Code != nil || done.Sess.Receipt.Database == nil {
		t.Fatalf("production %+v, receipt %+v", now, done.Sess.Receipt)
	}
	w.clean(done.Sess)

	// Only external APIs: no repository and no database.
	id, _ = w.create("notify")
	w.want(w.refund(id, "n1", `{"amount":1}`), 200, "")
	w.want(w.refund(id, "n2", `{"amount":2}`), 200, "")
	if r := w.refund(id, "n3", `{"amount":3}`); r.code != 403 {
		t.Fatalf("over max_calls: %d", r.code)
	}
	w.failures(w.act("agent", id, "verify"), "max_calls")
	w.want(w.do("agent", "DELETE", "/v1/shadow/sessions/"+id+"/api", ""), 200, "")
	w.want(w.refund(id, "n1", `{"amount":1}`), 200, "")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	done = w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !w.api.once(2) || done.Sess.Receipt.Database != nil {
		t.Fatalf("API requests %d %v", w.api.count(), w.api.keys)
	}
}

func TestShadowPromotionAuthority(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	path := "/v1/shadow/sessions/" + id
	for _, c := range []struct {
		who  string
		code int
		err  string
	}{
		{"", 401, ""}, {"agent", 403, ""}, {"other-agent", 403, ""},
		{"operator", 403, "steward_required"}, // an operator, but not a steward of the app
		{"foreign-steward", 404, "not_found"}, // listed as steward, but of another tenant
	} {
		r := w.do(c.who, "POST", path+"/promote", "", "X-Seigo-Agent-Id", "steward")
		if r.code != c.code || c.err != "" && r.Err != c.err {
			t.Errorf("%q promoted: %d %s", c.who, r.code, r.raw)
		}
	}
	for _, body := range []string{`{"is_steward":true}`, `{"IsSteward":true,"steward":"steward"}`} {
		if r := w.do("operator", "POST", path+"/promote", body); r.code != 400 {
			t.Errorf("body %s: %d %s", body, r.code, r.raw)
		}
	}
	// Other tenants and other agents do not learn that the session exists.
	for _, who := range []string{"foreign-agent", "foreign-steward", "other-agent"} {
		for _, r := range []shadowReply{w.do(who, "GET", path, ""), w.act(who, id, "verify"), w.act(who, id, "discard"),
			w.do(who, "DELETE", path+"/api", ""), w.do(who, "GET", path, "", "X-Seigo-Tenant-Id", "default")} {
			if r.code != 404 && r.code != 403 || bytes.Contains(r.raw, []byte("invoices")) {
				t.Errorf("%s: %d %s", who, r.code, r.raw)
			}
		}
		if r := w.do(who, "GET", "/v1/shadow/sessions", ""); strings.Contains(string(r.raw), id) {
			t.Errorf("%s lists the session", who)
		}
	}
	if r := w.do("foreign-agent", "POST", "/v1/shadow/sessions", `{"app":"billing"}`); r.code != 404 {
		t.Errorf("another tenant's app: %d %s", r.code, r.raw)
	}
	w.unchanged(before)

	// A steward cannot approve their own work.
	r := w.want(w.do("steward", "POST", "/v1/shadow/sessions", `{"app":"notify"}`), 201, "")
	own := r.Sess.ID
	w.want(w.do("steward", "POST", "/v1/shadow/sessions/"+own+"/api/stripe/v1/refunds", `{"amount":1}`), 200, "")
	w.want(w.act("steward", own, "verify"), 200, shadow.StateVerified)
	if r := w.act("steward", own, "promote"); r.code != 403 || r.Err != "steward_required" {
		t.Errorf("self-promotion: %d %s", r.code, r.raw)
	}

	// Work of a revoked or quarantined creator is not promoted.
	notify := w.want(w.do("other-agent", "POST", "/v1/shadow/sessions", `{"app":"notify"}`), 201, "").Sess.ID
	w.want(w.do("other-agent", "POST", "/v1/shadow/sessions/"+notify+"/api/stripe/v1/refunds", `{"amount":1}`), 200, "")
	w.want(w.act("other-agent", notify, "verify"), 200, shadow.StateVerified)
	if err := w.opts.Store.(store.Stage2Store).RevokePrincipal(context.Background(), "other-agent", "test", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if r := w.act("steward", notify, "promote"); r.code != 403 {
		t.Errorf("revoked creator: %d %s", r.code, r.raw)
	}
	w.want(w.do("operator", "POST", "/v1/quarantine", `{"target":"agent","reason":"test"}`), 200, "")
	if r := w.act("steward", id, "promote"); r.code != 403 {
		t.Errorf("quarantined creator: %d %s", r.code, r.raw)
	}
	w.unchanged(before)

	// A server without authentication has no stewards.
	open := w.opts
	open.Auth, open.InsecureLocalDev = AuthConfig{}, true
	w.srv = New(open)
	if r := w.do("", "POST", path+"/promote", ""); r.code != 403 || r.Err != "steward_required" {
		t.Errorf("unauthenticated server: %d %s", r.code, r.raw)
	}
	w.unchanged(before)
}

func TestShadowPromotionRefusedWhenProductionMoved(t *testing.T) {
	for name, c := range map[string]struct {
		move func(*shadowWorld)
		err  string
	}{
		"base": {func(w *shadowWorld) {
			write(w.t, filepath.Join(w.repo, "note"), "x")
			run(w.t, w.repo, "git", "add", ".")
			run(w.t, w.repo, "git", "commit", "-qm", "teammate")
		}, "base_moved"},
		"schema":    {func(w *shadowWorld) { w.exec("ALTER TABLE customers ADD COLUMN email TEXT") }, "promotion_refused"},
		"invariant": {func(w *shadowWorld) { w.exec("UPDATE invoices SET amount_cents = 0 WHERE customer_id = 2") }, "promotion_refused"},
		"policy": {func(w *shadowWorld) {
			t := w.cfg.Targets["stripe"]
			t.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 6000"}}
			w.cfg.Targets["stripe"] = t
		}, "witness_invalid"},
		"signing key": {func(w *shadowWorld) {
			next, _, err := proof.LoadOrCreateIdentity(w.t.TempDir())
			if err != nil {
				w.t.Fatal(err)
			}
			*w.opts.Identity = *next
		}, "witness_invalid"},
		"authority": {func(w *shadowWorld) { w.opts.Identity.AuthorityIncarnation++ }, "witness_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newShadowWorld(t)
			id := w.ready()
			c.move(w)
			before := w.production()
			if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != c.err {
				t.Fatalf("got %d %s, want %s", r.code, r.raw, c.err)
			}
			w.unchanged(before)
			s := w.want(w.do("agent", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StateOpen)
			if s.Sess.Witness != nil {
				t.Fatal("the refused witness is still usable")
			}
			w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded)
			w.unchanged(before)
		})
	}
}

// editStored changes a session as somebody with access to the database can.
func (w *shadowWorld) editStored(id string, edit func(*shadow.Session)) {
	w.t.Helper()
	if err := w.opts.Store.(shadow.Store).UpdateShadowSession(w.t.Context(), id, false, func(row store.ShadowSession) (store.ShadowSession, []store.ShadowEvent, error) {
		s := &shadow.Session{}
		if err := json.Unmarshal([]byte(row.Body), s); err != nil {
			return row, nil, err
		}
		if err := json.Unmarshal([]byte(cmp.Or(row.Detail, "{}")), s); err != nil {
			return row, nil, err
		}
		edit(s)
		body, err := json.Marshal(s)
		detail, derr := json.Marshal(map[string]any{"changes": s.Changes, "last_verification": s.Report, "last_replay": s.Replay})
		row.Body, row.Detail = string(body), string(detail)
		return row, nil, errors.Join(err, derr)
	}); err != nil {
		w.t.Fatal(err)
	}
}

// Someone who can write to Seigo's store still cannot forge a promotion.
func TestShadowWitnessBindsTheStoredSession(t *testing.T) {
	for name, tamper := range map[string]func(*shadow.Session){
		"changes": func(s *shadow.Session) { s.Changes[0].SQL = "UPDATE invoices SET amount_cents = 1" },
		"intents": func(s *shadow.Session) { s.Intents[0].Body = `{"invoice":2,"amount":4999}` },
		"creator": func(s *shadow.Session) { s.CreatedBy = "other-agent" },
		"tree":    func(s *shadow.Session) { s.Witness.CandidateSHA = s.Witness.BaseSHA },
		"removed": func(s *shadow.Session) { s.Witness = nil },
	} {
		t.Run(name, func(t *testing.T) {
			w := newShadowWorld(t)
			id := w.ready()
			before := w.production()
			w.editStored(id, tamper)
			if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
				t.Fatalf("got %d %s", r.code, r.raw)
			}
			w.unchanged(before)
		})
	}
}

// A changed session needs a new verification.
func TestShadowChangeAfterVerifyVoidsTheWitness(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	w.want(w.refund(id, "second", `{"invoice":1,"amount":5}`), 200, "")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "wrong_state" {
		t.Fatalf("got %d %s", r.code, r.raw)
	}
	w.unchanged(before)
}

// The server "dies" at each stage; a new server on the same store resumes.
func TestShadowPromotionResumesAfterCrash(t *testing.T) {
	for _, stage := range []string{"after-transaction", "after-database", "after-code", "after-api-1"} {
		t.Run(stage, func(t *testing.T) {
			w := newShadowWorld(t)
			id := w.ready()
			before := w.production()
			w.srv.shadow.TestCrash = func(s string) bool { return s == stage }
			if r := w.act("steward", id, "promote"); r.code != 500 {
				t.Fatalf("crash: %d %s", r.code, r.raw)
			}
			w.srv = New(w.opts)
			if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "busy" {
				t.Fatalf("a live claim was ignored: %d %s", r.code, r.raw)
			}
			w.later()
			w.want(w.act("agent", id, "discard"), 409, "") // too late to go back
			// The policy changed meanwhile: a started promotion still finishes.
			a := w.cfg.Shadow.Apps["billing"]
			a.VerifyTimeout = "4m"
			w.cfg.Shadow.Apps["billing"] = a
			w.promoted(before, w.act("steward", id, "promote"))
			w.promoted(before, w.act("steward", id, "promote"))
		})
	}
}

// Two stewards promote at the same moment: one promotion happens.
func TestShadowConcurrentPromotions(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	before := w.production()
	seen := w.session(id).Witness.Signature
	codes := make([]int, 6)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("POST", "/v1/shadow/sessions/"+id+"/promote", nil)
			r.Header.Set("Authorization", "Bearer "+shadowTokens["steward"])
			r.Header.Set("X-Seigo-Seen-Witness", seen)
			rec := httptest.NewRecorder()
			testintent.Add(r)
			w.srv.ServeHTTP(rec, r)
			codes[i] = rec.Code
		}()
	}
	wg.Wait()
	for _, c := range codes {
		if c != 200 && c != 409 {
			t.Fatalf("codes %v", codes)
		}
	}
	if !slices.Contains(codes, 200) {
		t.Fatalf("nobody promoted: %v", codes)
	}
	w.promoted(before, w.act("steward", id, "promote"))
}

func TestShadowAPIOutcomes(t *testing.T) {
	two := func(w *shadowWorld) string {
		id, _ := w.create("notify")
		w.want(w.refund(id, "a", `{"amount":1}`), 200, "")
		w.want(w.refund(id, "b", `{"amount":2}`), 200, "")
		w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
		return id
	}
	t.Run("refused by the target", func(t *testing.T) {
		w := newShadowWorld(t)
		w.api.status = func(int) int { return 400 }
		r := w.want(w.act("steward", two(w), "promote"), 200, shadow.StatePartial)
		rc := r.Sess.Receipt
		if rc.Complete || len(rc.API) != 2 || rc.API[0].Outcome != shadow.OutcomeFailed || rc.API[1].Outcome != shadow.OutcomeNotSent || w.api.count() != 1 {
			t.Fatalf("receipt %+v after %d requests", rc, w.api.count())
		}
		if err := rc.Verify(w.opts.Identity.PublicKey); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("refused, and it may have applied a part", func(t *testing.T) {
		w := newShadowWorld(t)
		stripe := w.cfg.Targets["stripe"]
		stripe.AtomicErrors = false
		w.cfg.Targets["stripe"] = stripe
		w.api.status = func(int) int { return 400 }
		if r := w.act("steward", two(w), "promote"); r.code != 409 || r.Err != "promotion_incomplete" || w.api.count() != 1 {
			t.Fatalf("%d %s after %d requests", r.code, r.raw, w.api.count())
		}
	})
	t.Run("answer lost", func(t *testing.T) { // the kernel, not the promotion, decides about the retry
		w := newShadowWorld(t)
		w.api.status = func(n int) int {
			if n == 1 {
				return 503
			}
			return 0
		}
		id := two(w)
		if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" {
			t.Fatalf("got %d %s", r.code, r.raw)
		}
		w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
		if w.api.count() != 3 || len(w.api.keys) != 2 { // the retry repeats the first key
			t.Fatalf("keys %v", w.api.keys)
		}
	})
	t.Run("approval required", func(t *testing.T) {
		w := newShadowWorld(t)
		tg := w.cfg.Targets["stripe"]
		tg.RequireApproval = true
		w.cfg.Targets["stripe"] = tg
		id := two(w)
		for i := range 2 {
			if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" || w.api.count() != i {
				t.Fatalf("got %d %s after %d requests", r.code, r.raw, w.api.count())
			}
			s := w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, shadow.StatePromoting)
			w.want(w.do("steward", "POST", "/v1/runs/"+s.Sess.Results[i].RunID+"/approve", `{}`), 200, "")
		}
		w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
		if !w.api.once(2) {
			t.Fatalf("keys %v", w.api.keys)
		}
	})
}
