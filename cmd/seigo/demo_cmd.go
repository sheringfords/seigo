package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/witness"
)

const demoKeyEnv = "SEIGO_DEMO_PAYMENT_KEY"

// demoConfig is an ordinary version 2 file. JSON strings are YAML strings, so
// %q is safe for paths.
const demoConfig = `version: 2
project: demo
agents:
  coder: { targets: [payments, billing-app], apps: [billing] }
operators:
  release-manager: {}
targets:
  payments:
    designate:
      stripe: { max_amount: 100000, approve_above: 5000, key: "env:` + demoKeyEnv + `", url: %q }
  billing-app: # reads through it are recorded, and replayed against changes
    designate:
      http: { url: %q }
    read_only_routes: ["GET /"]
shadow:
  apps:
    billing:
      stewards: [release-manager]
      database:
        driver: sqlite
        path: %q
        invariants:
          - name: no invoice without a customer
            query: SELECT COUNT(*) FROM invoices WHERE customer_id NOT IN (SELECT id FROM customers)
            equals: "0"
      replay:
        capture: [billing-app]
        serve_command: [%q, ` + demoAppCommand + `]
`

const (
	addColumn = "ALTER TABLE invoices ADD COLUMN refunded_cents INTEGER NOT NULL DEFAULT 0;\n"
	backfill  = "UPDATE invoices SET refunded_cents = 2500 WHERE id = 2;\n"
)

// demo is one run of seigo up --demo. Everything it makes is in dir or in this
// process, and close undoes it.
type demo struct {
	out      io.Writer
	exe      string // the seigo program, which also serves the billing app
	dir      string
	base     string
	tokens   map[string]string // principal -> token
	cfg      *config.Config
	be       store.Backend
	id       *proof.Identity
	db       *sql.DB // production
	payments *paymentAPI
	warnings bytes.Buffer
	undo     []func()
	steps    int
}

func cmdDemo(a *reply, keep bool, port int) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	exe, err := os.Executable()
	if err != nil {
		return a.failed(err, "")
	}
	if !a.json {
		return runDemo(ctx, os.Stdout, exe, keep, port, nil)
	}
	start, told := time.Now(), &firstError{to: os.Stderr}
	if code := runDemo(ctx, told, exe, false, port, nil); code != 0 {
		return a.fail(problem{Code: codeFailed, Error: cmp.Or(told.line, "the demo did not end; standard error says where"), ExitCode: code})
	}
	a.print(struct {
		OK      bool    `json:"ok"`
		State   string  `json:"state"`
		Seconds float64 `json:"seconds"`
	}{true, "demo_passed", math.Round(time.Since(start).Seconds()*10) / 10})
	return 0
}

// runDemo returns an exit code. With keep it calls ready, if set, and stays
// until ctx ends.
func runDemo(ctx context.Context, out io.Writer, exe string, keep bool, port int, ready func(*demo)) (code int) {
	start := time.Now()
	d := &demo{out: out, exe: exe, tokens: map[string]string{"coder": randomToken(), "release-manager": randomToken()}}
	defer d.close()
	err := d.start(ctx, port)
	if err == nil {
		err = d.tell(ctx)
	}
	if err != nil {
		if ctx.Err() != nil {
			fmt.Fprintln(out, "\nStopped. Everything was removed.")
			return 130
		}
		fmt.Fprintf(out, "\nFAILED: %v\n", err)
		if msg := strings.TrimSpace(d.warnings.String()); msg != "" {
			fmt.Fprintln(out, msg)
		}
		return 1
	}
	fmt.Fprintf(out, "\nAll steps passed in %.1f seconds.\n", time.Since(start).Seconds())
	fmt.Fprint(out, `This was level L0: agent, Seigo and secrets on one machine, under one user. It
shows the rules, not a boundary: an agent with a shell here could go around
them. For real use run Seigo as another user or on another host.
`)
	if !keep {
		fmt.Fprintf(out, "\nEverything was removed. Next:\n  seigo up --demo --keep   decide about two changes yourself\n  %s\n                           lets your coding agent set up your project\n", playbookURL)
		return 0
	}
	if err := d.wait(ctx, ready); err != nil {
		fmt.Fprintf(out, "FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintln(out, "\nStopped. Everything was removed.")
	return 0
}

func (d *demo) later(f func()) { d.undo = append(d.undo, f) }

func (d *demo) close() {
	for i := len(d.undo) - 1; i >= 0; i-- {
		d.undo[i]()
	}
	d.undo = nil
}

func (d *demo) step(title string) {
	d.steps++
	fmt.Fprintf(d.out, "\n%d. %s\n", d.steps, title)
}

func (d *demo) say(format string, a ...any) { fmt.Fprintf(d.out, "   "+format+"\n", a...) }

// listen serves h on a loopback port until the demo ends, and returns its URL.
func (d *demo) listen(port int, h http.Handler) (string, error) {
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return "", err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	d.later(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
		<-done
	})
	return "http://" + l.Addr().String(), nil
}

func (d *demo) start(ctx context.Context, port int) (err error) {
	if d.dir, err = os.MkdirTemp("", "seigo-demo-*"); err != nil {
		return err
	}
	d.later(func() { _ = os.RemoveAll(d.dir) })
	if d.dir, err = filepath.EvalSymlinks(d.dir); err != nil {
		return err
	}
	fmt.Fprintln(d.out, "Seigo demo: a small production of its own on this machine. No account, no Docker.")
	dbPath := filepath.Join(d.dir, "billing.db")
	if d.db, err = sql.Open("sqlite", dbPath); err != nil {
		return err
	}
	d.later(func() { _ = d.db.Close() })
	if _, err = d.db.ExecContext(ctx, demoSchema); err != nil {
		return err
	}
	d.payments = &paymentAPI{key: randomToken()}
	payments, err := d.listen(0, d.payments)
	if err != nil {
		return err
	}
	billing, err := d.listen(0, billingApp(d.db))
	if err != nil {
		return err
	}
	// Only the server reads the key. The agent below never sees it.
	if err = os.Setenv(demoKeyEnv, d.payments.key); err != nil {
		return err
	}
	d.later(func() { _ = os.Unsetenv(demoKeyEnv) })
	file := filepath.Join(d.dir, config.DefaultConfigFile)
	if err = os.WriteFile(file, fmt.Appendf(nil, demoConfig, payments, billing, dbPath, d.exe), 0o600); err != nil {
		return err
	}
	if d.cfg, err = config.Load(file); err != nil {
		return err
	}
	state := filepath.Join(d.dir, "state")
	if d.id, _, err = proof.LoadOrCreateIdentity(state); err != nil {
		return err
	}
	if d.be, _, err = store.OpenBackend(ctx, state, ""); err != nil {
		return err
	}
	d.later(func() { _ = d.be.Close() })
	srv := server.New(server.Options{
		Config: d.cfg, Store: d.be, Identity: d.id, WorkDir: d.dir, StateDir: state, BackendKind: "sqlite", Version: version,
		Auth: server.AuthConfig{AgentTokens: map[string]string{d.tokens["coder"]: "coder"}, OperatorTokens: map[string]string{d.tokens["release-manager"]: "release-manager"}},
		// The only code that runs for a change is this program's billing app.
		AllowLocalShadowVerify: true, Warnings: &d.warnings,
	})
	d.later(func() {
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Drain(drain)
	})
	d.base, err = d.listen(port, srv)
	return err
}

// answer is what a caller of the demo server gets.
type answer struct {
	status int
	run    string
	body   []byte
}

func (a answer) into(v any) error {
	if err := json.Unmarshal(a.body, v); err != nil {
		return fmt.Errorf("HTTP %d: %.300s", a.status, a.body)
	}
	return nil
}

func (d *demo) call(ctx context.Context, as, method, path, contentType, body string, headers ...string) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.base+path, strings.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Authorization", "Bearer "+d.tokens[as])
	if body != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := directClient(2 * time.Minute).Do(req)
	if err != nil {
		return answer{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return answer{resp.StatusCode, resp.Header.Get("X-Seigo-Run-Id"), raw}, err
}

func (d *demo) json(ctx context.Context, as, method, path string, in any) (answer, error) {
	body := ""
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return answer{}, err
		}
		body = string(raw)
	}
	return d.call(ctx, as, method, path, "application/json", body)
}

// refund is what the agent sends. It holds a Seigo token and no payment key.
func (d *demo) refund(ctx context.Context, key string, cents int) (answer, error) {
	form := url.Values{"charge": {"ch_demo"}, "amount": {strconv.Itoa(cents)}}
	return d.call(ctx, "coder", http.MethodPost, "/proxy/payments/v1/refunds", "application/x-www-form-urlencoded", form.Encode(), "Idempotency-Key", key)
}

func want(what string, ok bool, a answer) error {
	if ok {
		return nil
	}
	return fmt.Errorf("%s: HTTP %d: %.500s", what, a.status, a.body)
}

// sent checks how many refunds the payment API carried out.
func (d *demo) sent(n int) error {
	if refunds, refused := d.payments.count(); refunds != n || refused != 0 {
		return fmt.Errorf("the payment API carried out %d refunds and refused %d, want %d and 0", refunds, refused, n)
	}
	return nil
}

func (d *demo) tell(ctx context.Context) error {
	d.step("An agent refunds $25")
	a, err := d.refund(ctx, "refund-1", 2500)
	if err = errors.Join(err, want("refund", a.status == 200, a), d.sent(1)); err != nil {
		return err
	}
	d.say("Sent. Seigo added the payment key; the agent never had it.")
	a, err = d.refund(ctx, "refund-1", 2500)
	if err = errors.Join(err, want("repeated refund", a.status == 200, a), d.sent(1)); err != nil {
		return err
	}
	d.say("The agent retried the same call: it got the recorded answer, and no second refund.")

	d.step("Two refunds that should not just happen")
	a, err = d.refund(ctx, "refund-2", 5000000)
	if err = errors.Join(err, want("forbidden refund", a.status == 403 && bytes.Contains(a.body, []byte("policy_denied")), a), d.sent(1)); err != nil {
		return err
	}
	d.say("$50,000: denied by policy (amount > 100000). Not sent.")
	a, err = d.refund(ctx, "refund-3", 80000)
	if err = errors.Join(err, want("large refund", a.run != "", a), d.sent(1)); err != nil {
		return err
	}
	held := a.run
	if a, err = d.json(ctx, "coder", http.MethodPost, "/v1/runs/"+held+"/approve", map[string]any{}); err == nil {
		err = want("approval by the agent", a.status == 403, a)
	}
	if err = errors.Join(err, d.sent(1)); err != nil {
		return err
	}
	d.say("$800: held for a person (amount > 5000). The agent tried to approve it itself: refused.")
	if a, err = d.json(ctx, "release-manager", http.MethodPost, "/v1/runs/"+held+"/approve", map[string]any{}); err == nil {
		err = want("approval", a.status == 200, a)
	}
	if err = errors.Join(err, d.sent(2)); err != nil {
		return err
	}
	d.say("An operator approved it: sent once.")

	d.step("The agent changes the billing database, on a copy")
	for id := 1; id <= 2; id++ {
		a, err := d.call(ctx, "coder", http.MethodGet, "/proxy/billing-app/customers/"+strconv.Itoa(id), "", "")
		if err = errors.Join(err, want("read", a.status == 200, a)); err != nil {
			return err
		}
	}
	if err := d.recorded(ctx, 2); err != nil {
		return err
	}
	d.say("Seigo recorded what production answers to 2 ordinary requests.")
	session, err := d.session(ctx)
	if err != nil {
		return err
	}
	s, err := d.rehearse(ctx, session, "001_refunds.sql", addColumn+"DELETE FROM invoices WHERE id = 2;\n", false)
	if err != nil {
		return err
	}
	d.say("Try 1 deletes an invoice. Blocked:")
	d.failures(s)
	s, err = d.rehearse(ctx, session, "001_refunds.sql", addColumn+"UPDATE invoices SET amount_cents = amount_cents / 100;\n", false)
	if err != nil {
		return err
	}
	if s.Report.Replay == nil || len(s.Report.Replay.Regressions) != 2 {
		return errors.New("the replay did not catch the regression")
	}
	d.say("Try 2 turns cents into dollars. Nothing is lost, but recorded requests get other answers:")
	for _, r := range s.Report.Replay.Regressions {
		d.say("  %s: %s", change.Text(r.Request), change.Text(strings.Join(r.Diffs, "; ")))
	}
	if s, err = d.rehearse(ctx, session, "001_refunds.sql", addColumn+backfill, true); err != nil {
		return err
	}
	if n, err := d.columns(ctx); err != nil || n != 0 {
		return errors.Join(err, errors.New("production changed during the rehearsal"))
	}
	d.say("Try 3 only adds a column. %d of %d answers match, and it is verified. Production is still untouched.", s.Report.Replay.Passed, s.Report.Replay.Total)

	d.step("A steward promotes it")
	path := "/v1/shadow/sessions/" + session + "/promote"
	if a, err = d.json(ctx, "coder", http.MethodPost, path, nil); err == nil {
		err = want("promotion by the agent", a.status == 403, a)
	}
	if err != nil {
		return err
	}
	d.say("The agent tried first: refused. The steward names the verification that they looked at.")
	for range 2 { // the second changes nothing
		if a, err = d.call(ctx, "release-manager", http.MethodPost, path, "", "", seenWitness, s.Witness.Signature); err == nil {
			err = want("promotion", a.status == 200, a)
		}
		if err != nil {
			return err
		}
	}
	var refunded, owed int64
	if err = d.db.QueryRowContext(ctx, "SELECT SUM(refunded_cents), SUM(amount_cents) FROM invoices").Scan(&refunded, &owed); err != nil {
		return err
	}
	if refunded != 2500 || owed != 19500 {
		return fmt.Errorf("production holds %d and %d cents after the promotion", refunded, owed)
	}
	d.say("The steward's promotion ran the change on production, once: asking again changed nothing.")

	d.step("The evidence is checked offline")
	return d.evidence(ctx, held, session)
}

func (d *demo) recorded(ctx context.Context, n int) error {
	for {
		var got struct {
			Traffic []json.RawMessage `json:"traffic"`
		}
		a, err := d.json(ctx, "release-manager", http.MethodGet, "/v1/shadow/traffic?app=billing", nil)
		if err = errors.Join(err, want("recorded traffic", a.status == 200, a)); err == nil {
			err = a.into(&got)
		}
		if err != nil || len(got.Traffic) >= n {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (d *demo) session(ctx context.Context) (string, error) {
	var out struct {
		Session shadow.Session `json:"session"`
	}
	a, err := d.json(ctx, "coder", http.MethodPost, "/v1/shadow/sessions", shadow.CreateRequest{App: "billing"})
	if err = errors.Join(err, want("shadow session", a.status/100 == 2, a)); err != nil {
		return "", err
	}
	err = a.into(&out)
	return out.Session.ID, err
}

// rehearse has the session verified with this change, and expects pass.
func (d *demo) rehearse(ctx context.Context, id, name, stmts string, pass bool) (*shadow.Session, error) {
	path := "/v1/shadow/sessions/" + id
	a, err := d.json(ctx, "coder", http.MethodPut, path+"/changes", map[string]any{"changes": []shadow.Change{{Name: name, SQL: stmts}}})
	if err = errors.Join(err, want("database change", a.status == 200, a)); err != nil {
		return nil, err
	}
	if a, err = d.json(ctx, "release-manager", http.MethodPost, path+"/verify", nil); err != nil {
		return nil, err
	}
	s := &shadow.Session{}
	if pass {
		if err = want("verification", a.status == 200, a); err == nil {
			err = a.into(s)
		}
	} else {
		var refused struct {
			Session *shadow.Session `json:"session"`
		}
		if err = want("rejection", a.status/100 == 4, a); err == nil {
			err = a.into(&refused)
		}
		s = refused.Session
	}
	if err != nil {
		return nil, err
	}
	if s == nil || s.Report == nil || s.Report.Passed != pass || pass && s.Report.Replay == nil {
		return nil, fmt.Errorf("the verification gave another result: %.500s", a.body)
	}
	return s, nil
}

func (d *demo) failures(s *shadow.Session) {
	for _, f := range s.Report.Failures {
		d.say("  %s", change.Text(f))
	}
}

// columns counts what the agent's change adds.
func (d *demo) columns(ctx context.Context) (n int, err error) {
	err = d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('invoices') WHERE name = 'refunded_cents'`).Scan(&n)
	return n, err
}

// evidence exports an Execution Witness of the approved refund and one of the
// promotion, and checks the files with nothing but the server's public key.
func (d *demo) evidence(ctx context.Context, runID, sessionID string) error {
	eng := engine.New(d.cfg, d.be, d.id, d.dir)
	run, err := eng.GetRun(ctx, runID)
	if err != nil {
		return err
	}
	bundle, err := eng.BuildProof(ctx, runID)
	if err != nil {
		return err
	}
	session, err := shadow.Stored(ctx, d.be, sessionID)
	if err != nil {
		return err
	}
	x := witness.Export{Identity: d.id, Config: d.cfg, Now: time.Now()}
	call, err := x.Run(*run, *bundle, nil)
	if err != nil {
		return err
	}
	promotion, err := x.Session(session)
	if err != nil {
		return err
	}
	pub := d.id.PublicKey
	pins := map[string]ed25519.PublicKey{witness.KeyID(pub): pub}
	for _, w := range []struct {
		name string
		raw  []byte
	}{{"refund.witness.json", call}, {"promotion.witness.json", promotion}} {
		file := filepath.Join(d.dir, w.name)
		if err := atomicfile.Write(file, w.raw, 0o644); err != nil {
			return err
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		r, err := witness.Verify(raw, pins)
		if err != nil {
			return err
		}
		if !r.Trusted {
			return fmt.Errorf("%s is not signed by the server's key", w.name)
		}
		d.say("%s: signature and content verify (Execution Witness v1, Ed25519, %s)", w.name, r.Finality)
	}
	forged := bytes.Replace(call, []byte("release-manager"), []byte("somebody-else00"), 1)
	if bytes.Equal(forged, call) {
		forged = bytes.Replace(call, []byte(runID), []byte("run_0000000000000000"), 1)
	}
	if _, err := witness.Verify(forged, pins); bytes.Equal(forged, call) || err == nil {
		return errors.New("a changed witness was accepted")
	}
	d.say("A copy with one value changed is refused.")
	return nil
}

// wait leaves two changes for a person until ctx ends. The operator token that
// it prints opens nothing but this demo and ends with it.
func (d *demo) wait(ctx context.Context, ready func(*demo)) error {
	if a, err := d.refund(ctx, "refund-4", 60000); err != nil || a.run == "" {
		return errors.Join(err, want("held refund", false, a))
	}
	id, err := d.session(ctx)
	if err != nil {
		return err
	}
	if _, err = d.rehearse(ctx, id, "002_note.sql", "ALTER TABLE invoices ADD COLUMN note TEXT;\n", true); err != nil {
		return err
	}
	fmt.Fprintf(d.out, `
Two changes wait for you: a $600 refund and a database change. In another terminal:
  export SEIGO_SERVER=%s SEIGO_TOKEN=%s
  seigo changes
  seigo show <id>
  seigo approve <id> --server "$SEIGO_SERVER"   or: seigo deny <id>
Ctrl-C ends the demo and removes everything.
`, d.base, d.tokens["release-manager"])
	if ready != nil {
		ready(d)
	}
	<-ctx.Done()
	return nil
}
