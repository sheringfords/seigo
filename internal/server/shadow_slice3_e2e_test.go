package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/backlog"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

func (w *shadowWorld) changes(id, sql string) {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"changes": []shadow.Change{{Name: "x.sql", SQL: sql}}})
	w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, "")
}

// databaseOnly creates a session in the app with a repository that changes the
// database alone.
func (w *shadowWorld) databaseOnly(sql string) string {
	w.t.Helper()
	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing","surfaces":{"database":true}}`), 201, shadow.StateOpen)
	w.changes(r.Sess.ID, sql)
	return r.Sess.ID
}

// A replay without code runs on the target's current code, which therefore
// belongs to what was verified.
func TestShadowDatabaseReplayPinsTheCode(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	w.read("agent", "/customers/1")
	id := w.databaseOnly("ALTER TABLE customers ADD COLUMN tier TEXT")
	first := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified).Sess
	if wit := first.Witness; wit.BaseSHA != run(t, w.repo, "git", "rev-parse", "main") || wit.CombinedTree != run(t, w.repo, "git", "rev-parse", "main^{tree}") || first.Report.BaseSHA != wit.BaseSHA {
		t.Fatalf("the witness does not name the code: %+v", wit)
	}

	write(t, filepath.Join(w.repo, "notes.txt"), "someone else's work\n")
	run(t, w.repo, "git", "add", ".")
	run(t, w.repo, "git", "commit", "-qm", "main moves")
	before := w.production()
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "base_moved" {
		t.Fatalf("promoted against other code: %d %s", r.code, r.raw)
	}
	w.unchanged(before)

	again := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified).Sess
	if again.Report.Replay.Candidate == first.Report.Replay.Candidate {
		t.Error("the candidate digest does not cover the code")
	}
	r := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if err := r.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Error(err)
	}
	if now := w.production(); now.ref != before.ref {
		t.Error("a session without code moved the ref")
	}
}

// The candidate picks its own port. A program that does not say which is found
// with lsof.
func TestShadowReplayFindsThePort(t *testing.T) {
	if _, err := exec.LookPath("lsof"); err != nil {
		t.Skip("lsof is needed")
	}
	w := newShadowWorld(t)
	w.withReplay()
	w.read("agent", "/customers/1")
	id, _ := w.create("support")
	w.changes(id, "ALTER TABLE customers ADD COLUMN tier TEXT")
	serve := w.cfg.Shadow.Apps["support"].Replay.ServeCommand
	command := func(prefix ...string) {
		w.app("support", func(a *config.ShadowApp) { r := *a.Replay; r.ServeCommand = append(prefix, serve...); a.Replay = &r })
	}
	command("env", "-u", "SEIGO_SHADOW_ADDR_FILE")
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)

	// Who answers must still be the candidate at the end.
	w.app("support", func(a *config.ShadowApp) {
		r := *a.Replay
		other := strings.TrimPrefix(w.cfg.Targets["billing-api"].BaseURL, "http://")
		r.ServeCommand = []string{"sh", "-c", `echo ` + other + ` > "$SEIGO_SHADOW_ADDR_FILE"`} // production's own address
		a.Replay = &r
	})
	w.want(w.act("operator", id, "verify"), 422, shadow.StateOpen)
}

func TestShadowCaptureNeverDelaysARead(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay(func(r *config.ShadowReplay) { r.MaxSamples = 1000 })
	q := w.srv.shadowCaptures
	var warned bytes.Buffer
	q.Warnings = &warned
	release := make(chan struct{})
	q.Add(0, func(context.Context) error { <-release; return errors.New("disk full") }) // a store that hangs
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 5 {
			r := httptest.NewRequest("GET", "/proxy/billing-api/customers/1?page="+string(rune('a'+i)), nil)
			r.Header.Set("Authorization", "Bearer "+shadowTokens["agent"])
			rec := httptest.NewRecorder()
			testintent.Add(r)
			w.srv.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Errorf("%d %s", rec.Code, rec.Body)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("a production read waited for the recording")
	}
	// A full queue drops, by number and by size, and still does not wait.
	var ran atomic.Int64
	count := func(context.Context) error { ran.Add(1); return nil }
	q.Add(backlog.MaxBytes+1, count)
	for range 2 * backlog.MaxItems {
		q.Add(1, count)
	}
	waiting, dropped := q.Waiting(), q.Lost()
	if waiting != backlog.MaxItems || dropped != 1+backlog.MaxItems+5+0 {
		t.Errorf("%d wait, %d dropped", waiting, dropped)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	q.Settle(ctx) // gives up
	cancel()
	close(release)
	w.srv.Drain(context.Background())
	if n := ran.Load(); n != backlog.MaxItems-5 {
		t.Errorf("drained %d items", n)
	}
	if items, err := w.store().ListShadowTraffic(context.Background(), "default", "billing"); err != nil || len(items) != 5 {
		t.Errorf("%d samples, %v", len(items), err)
	}
	q.Add(1, count)
	if q.Settle(context.Background()); ran.Load() != backlog.MaxItems-5 {
		t.Error("the queue took an item after the drain")
	}
	if s := warned.String(); strings.Count(s, "disk full") != 1 || strings.Count(s, "queue is full") != 1 {
		t.Errorf("warnings: %q", s)
	}
}

// --- The external verifier: a real `seigo verifier serve` process ---

type verifierHost struct {
	w     *shadowWorld
	dir   string
	bin   string
	pub   string
	env   []string
	extra []string
	stop  func()
	// tamper, when set, sees the order and may change the answer on its way.
	tamper func(order, answer []byte) []byte
	// spoil does the same to an order on its way to the worker.
	spoil func(order []byte) []byte
	// cosign, when set, answers a request to sign a head in the worker's place.
	cosign http.HandlerFunc
	// last is the last order as it was sent.
	last struct {
		contentType string
		body        []byte
	}
	direct string
}

// withVerifier moves the execution of the apps to another process. This server
// does not allow local verification.
func (w *shadowWorld) withVerifier(extra ...string) *verifierHost {
	w.t.Helper()
	h := &verifierHost{w: w, dir: w.t.TempDir(), bin: filepath.Join(w.t.TempDir(), "seigo"), extra: extra}
	if out, err := exec.Command("go", "build", "-o", h.bin, "../../cmd/seigo").CombinedOutput(); err != nil {
		w.t.Fatalf("%v: %s", err, out)
	}
	// All that the worker's process has: no token, no DSN, no key of Seigo's.
	h.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + h.dir, "TMPDIR=" + h.dir}
	h.pub = h.run(h.dir, "verifier", "keygen", "--key-file", filepath.Join(h.dir, "worker.key"))
	raw, err := os.ReadFile(filepath.Join(w.opts.StateDir, proof.PublicKeyFilename))
	if err != nil {
		w.t.Fatal(err)
	}
	write(w.t, filepath.Join(h.dir, "authority.pub"), string(raw))

	// Between the two hosts, to look at the orders and to forge answers.
	wire := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		order := r.URL.Path == shadow.VerifierPath
		if !order && h.cosign != nil {
			h.cosign(rw, r)
			return
		}
		if order && h.spoil != nil {
			body = h.spoil(body)
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		if order {
			h.last.contentType, h.last.body = r.Header.Get("Content-Type"), body
		}
		target, _ := url.Parse(h.direct)
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) { rw.WriteHeader(502) }
		proxy.ModifyResponse = func(resp *http.Response) error {
			if order && h.tamper != nil {
				answer, _ := io.ReadAll(resp.Body)
				answer = h.tamper(body, answer)
				resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(answer)), int64(len(answer))
				resp.Header.Del("Content-Length")
			}
			return nil
		}
		proxy.ServeHTTP(rw, r)
	}))
	w.t.Cleanup(wire.Close)
	w.opts.AllowLocalShadowVerify = false
	w.srv = New(w.opts)
	for name := range w.cfg.Shadow.Apps {
		w.app(name, func(a *config.ShadowApp) {
			if a.Executes() {
				a.VerifierURL, a.VerifierWorkerID = wire.URL, "verifier-1"
			}
		})
	}
	if err := w.cfg.Validate(); err != nil {
		w.t.Fatal(err)
	}
	return h
}

func (h *verifierHost) run(dir string, args ...string) string {
	h.w.t.Helper()
	cmd := exec.Command(h.bin, args...)
	cmd.Dir, cmd.Env = dir, h.env
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		h.w.t.Fatalf("seigo %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// enroll is what the operator runs on the server's host, while it is up.
func (h *verifierHost) enroll(pub, replaces string) {
	h.w.t.Helper()
	h.run(h.dir, "verifier", "enroll", "--worker-id", "verifier-1", "--public-key", pub, "--replaces", replaces, "--state", h.w.opts.StateDir)
}

func (h *verifierHost) start(incarnation string) {
	h.w.t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		h.w.t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	args := append([]string{"verifier", "serve", "--listen", addr, "--worker-id", "verifier-1", "--incarnation", incarnation,
		"--key-file", filepath.Join(h.dir, "worker.key"), "--authority-key", filepath.Join(h.dir, "authority.pub")}, h.extra...)
	cmd := exec.Command(h.bin, args...)
	cmd.Dir, cmd.Env, cmd.Stderr = h.dir, h.env, os.Stderr
	if err := cmd.Start(); err != nil {
		h.w.t.Fatal(err)
	}
	var once sync.Once
	h.stop = func() { once.Do(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() }) }
	h.w.t.Cleanup(h.stop)
	h.direct = "http://" + addr
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}} // only asks whether it is up
	if slices.Contains(h.extra, "--tls-cert") {
		h.direct = "https://" + addr
	}
	for i := 0; ; i++ {
		if resp, err := client.Get(h.direct + "/healthz"); err == nil {
			_ = resp.Body.Close()
			return
		}
		if i > 200 {
			h.w.t.Fatal("the verifier did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// refused verifies a session whose worker cannot be believed.
func (h *verifierHost) refused(id, why string) {
	h.w.t.Helper()
	r := h.w.act("agent", id, "verify")
	if r.code != 502 || r.Err != "verifier_failed" || !strings.Contains(r.Det, why) {
		h.w.t.Errorf("got %d %s, want a refusal: %s", r.code, r.raw, why)
	}
	if s := h.w.session(id); s.State != shadow.StateOpen || s.Witness != nil {
		h.w.t.Errorf("the session is %s with witness %v", s.State, s.Witness)
	}
	if r := h.w.act("steward", id, "promote"); r.code != 409 {
		h.w.t.Errorf("promoted: %d %s", r.code, r.raw)
	}
}

// The whole story with the candidate's code in another process: a rejected
// change, a corrected one, and its promotion.
func TestShadowExternalVerifier(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	h := w.withVerifier("--allow-unsandboxed")
	h.enroll(h.pub, "0")
	h.start("1")
	w.read("agent", "/customers/1")
	w.read("agent", "/customers/2")
	before := w.production()

	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": goodMigration, "run.sh": "#!/bin/sh\n"})
	w.want(w.refund(id, "refund-2", refund2), 200, "")
	// Nothing of the candidate runs on the server, so its author may ask.
	w.edit(clone, "server.py", `"owes_cents"`, `"balance_cents"`)
	r := w.want(w.act("agent", id, "verify"), 422, shadow.StateOpen)
	if r.Sess.Report.ExitCode == nil || *r.Sess.Report.ExitCode != 0 || r.Sess.Report.Replay == nil || r.Sess.Report.Replay.Passed != 0 ||
		!strings.Contains(strings.Join(r.Sess.Report.Failures, "\n"), "missing field $.owes_cents") {
		t.Fatalf("%s", r.raw)
	}
	w.edit(clone, "server.py", `"balance_cents"`, `"owes_cents"`)
	w.commit(clone, map[string]string{"test_red.py": "import unittest\nclass T(unittest.TestCase):\n    def test(self): self.fail('red')\n"})
	w.failures(w.act("agent", id, "verify"), "exited with status 1")
	w.commit(clone, map[string]string{"test_red.py": "", "leak.py": ""})
	w.want(w.act("agent", id, "replay"), 200, shadow.StateOpen)
	r = w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	wit, att := r.Sess.Witness, r.Sess.Report.Attestation
	if wit.Worker == nil || wit.Worker.ID != "verifier-1" || wit.Worker.Incarnation != 1 || att == nil || att.SessionID != id ||
		att.Candidate != r.Sess.Report.Replay.Candidate || wit.Build == nil || !strings.Contains(r.Sess.Report.Output, "OK") {
		t.Fatalf("%s", r.raw)
	}
	w.unchanged(before)
	if s := w.session(id); s.Head == nil || s.Head.Cosignature == nil || s.Head.Head.Size != len(s.Events) {
		t.Fatalf("the worker did not sign the session's events: %+v", s.Head)
	}

	// What left this host: nothing that opens production.
	for _, secret := range []string{shadowStripeKey, w.repo, w.db, w.opts.StateDir, shadowTokens["agent"], shadowTokens["operator"]} {
		if bytes.Contains(h.last.body, []byte(secret)) {
			t.Errorf("the order holds %q", secret)
		}
	}
	// The same order again, to the worker itself.
	again, err := http.Post(h.direct+shadow.VerifierPath, h.last.contentType, bytes.NewReader(h.last.body))
	if err != nil {
		t.Fatal(err)
	}
	said, _ := io.ReadAll(again.Body)
	_ = again.Body.Close()
	if again.StatusCode != 403 || !strings.Contains(string(said), "already carried out") {
		t.Errorf("a repeated order: %d %s", again.StatusCode, said)
	}

	p := w.act("steward", id, "promote")
	w.promoted(before, p)
	if err := p.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Error(err)
	}
	p.Sess.Report.Attestation.Output = "something else"
	if p.Sess.CheckReceipt(w.opts.Identity.PublicKey) == nil {
		t.Error("a changed attestation was accepted")
	}

	// No worker, no verification: the server does not step in.
	h.stop()
	id, _ = w.create("support")
	w.changes(id, "UPDATE customers SET name = 'x' WHERE id = 9")
	h.refused(id, "status 502")
	if left, _ := filepath.Glob(filepath.Join(h.dir, "seigo-*")); len(left) > 0 {
		t.Errorf("the worker left %v", left)
	}
}

// Whatever sits between the hosts, or on a clone of the worker, cannot make
// the server sign a witness.
func TestShadowVerifierForgeries(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	h := w.withVerifier("--allow-unsandboxed")
	w.read("agent", "/customers/1")
	id, _ := w.create("support")
	w.changes(id, "UPDATE customers SET name = 'x' WHERE id = 9")

	h.direct = "http://127.0.0.1:1"
	h.refused(id, "not enrolled")
	h.enroll(h.pub, "0")
	h.start("1")

	var genuine []byte
	h.tamper = func(_, answer []byte) []byte { genuine = answer; return answer }
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)

	// It attests the run, but does not sign the history that the run belongs to.
	h.cosign = func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(500) }
	h.refused(id, "did not sign the head")
	h.cosign = http.NotFound // as if it were of an older version
	h.refused(id, "did not sign the head")
	h.cosign = nil

	h.tamper = func(_, _ []byte) []byte { return genuine }
	h.refused(id, "answers another order") // a replayed attestation
	h.tamper = func(_, _ []byte) []byte { return []byte(`{}`) }
	h.refused(id, "malformed")
	for name, change := range map[string][2]string{
		"another session":  {`"session_id":"` + id, `"session_id":"0000000000000000`},
		"another count":    {`"passed":1`, `"passed":0`},
		"another identity": {`"worker_id":"verifier-1"`, `"worker_id":"verifier-2"`},
		"a new failure":    {`"issued_at"`, `"output":"x","issued_at"`},
	} {
		h.tamper = func(_, answer []byte) []byte {
			if !bytes.Contains(answer, []byte(change[0])) {
				t.Errorf("%s: nothing to change in %s", name, answer)
			}
			return bytes.Replace(answer, []byte(change[0]), []byte(change[1]), 1)
		}
		h.refused(id, "")
	}
	// A failed command that is made to look passed.
	w.app("support", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "exit 3"} })
	h.tamper = func(_, answer []byte) []byte {
		if !bytes.Contains(answer, []byte(`"exit_code":3`)) {
			t.Errorf("%s", answer)
		}
		return bytes.Replace(answer, []byte(`"exit_code":3`), []byte(`"exit_code":0`), 1)
	}
	h.refused(id, "signature is invalid")
	h.tamper = nil
	w.failures(w.act("agent", id, "verify"), "exited with status 3")
	w.app("support", func(a *config.ShadowApp) { a.VerifyCommand = nil })

	// The worker takes nothing that the server did not sign.
	change := func(old, new string) func([]byte) []byte {
		return func(order []byte) []byte {
			if !bytes.Contains(order, []byte(old)) {
				t.Errorf("the order holds no %s", old)
			}
			return bytes.Replace(order, []byte(old), []byte(new), 1)
		}
	}
	h.spoil = change("server.py", "server.py; id")
	h.refused(id, "not signed by the server")
	h.spoil = change("Ada", "Eve")
	h.refused(id, "is not what the server signed")
	h.spoil = nil
	mine := w.opts.Identity
	foreign, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w.opts.Identity = foreign
	w.srv = New(w.opts)
	h.refused(id, "not signed by the server")
	w.opts.Identity = mine
	w.srv = New(w.opts)

	// The operator enrolls the worker again, with the same key. The process
	// that still speaks for the old incarnation is a clone from now on, and
	// what it attested before no longer counts.
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	h.enroll(h.pub, "1")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("promoted on the word of a stale worker: %d %s", r.code, r.raw)
	}
	h.refused(id, "speaks for incarnation 1, but 2 is enrolled")
	h.stop()
	h.start("2")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)

	// Enrolled with another key: the old key's holder is out, whatever number
	// it claims.
	other := h.run(h.dir, "verifier", "keygen", "--key-file", filepath.Join(h.dir, "other.key"))
	h.enroll(other, "2")
	h.stop()
	h.start("3")
	h.refused(id, "did not sign with its enrolled key")
	h.enroll(h.pub, "3")
	h.stop()
	h.start("4")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)

	// A workload that happens to have the verifier's name is somebody else.
	if _, err := w.opts.Store.(store.Stage2Store).UpsertWorkloadEnrollment(context.Background(),
		store.WorkloadEnrollmentRow{WorkloadID: "verifier-1", Profile: "software_dpop", JKT: "a workload's key"}, 0); err != nil {
		t.Fatal(err)
	}
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)

	w.want(w.do("operator", "POST", "/v1/quarantine", `{"target":"verifier-1","reason":"compromised"}`), 200, "")
	if r := w.act("steward", id, "promote"); r.code != 409 {
		t.Errorf("promoted with a quarantined worker: %d %s", r.code, r.raw)
	}
	h.last.body = nil
	h.refused(id, "quarantined")
	h.run(h.dir, "verifier", "revoke", "--worker-id", "verifier-1", "--state", w.opts.StateDir)
	h.refused(id, "")
	if h.last.body != nil {
		t.Error("the database copy was sent to a worker that is out")
	}
}

// The candidate's command must leave the database copy alone on the worker
// too, and --sandbox goes before every command.
func TestShadowVerifierSandboxAndCopy(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	h := w.withVerifier("--sandbox", "env SANDBOXED=yes")
	h.enroll(h.pub, "0")
	h.start("1")
	w.read("agent", "/customers/1")
	id, _ := w.create("support")
	w.changes(id, "UPDATE customers SET name = 'x' WHERE id = 9")
	serve := w.cfg.Shadow.Apps["support"].Replay.ServeCommand
	w.app("support", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{"sh", "-c", `test "$SANDBOXED" = yes && test -z "$(ls)"`}
		r := *a.Replay
		r.ServeCommand = append([]string{"sh", "-c", `test "$SANDBOXED" = yes && exec "$@"`, "sh"}, serve...)
		a.Replay = &r
	})
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	w.app("support", func(a *config.ShadowApp) {
		a.VerifyCommand = []string{serve[0], "-c", "import os, sqlite3\nc = sqlite3.connect(os.environ['SEIGO_SHADOW_DATABASE'])\nc.execute('DELETE FROM invoices')\nc.commit()"}
	})
	w.failures(w.act("agent", id, "verify"), "changed the database copy")
	w.app("support", func(a *config.ShadowApp) { a.VerifyCommand, a.VerifyTimeout = []string{"sleep", "30"}, "300ms" })
	w.failures(w.act("agent", id, "verify"), "did not finish")
}

// --sandbox-profile on the real verifier process. The docker program is a
// model that runs the command without isolating it, so this shows what the
// container is asked for and given, not what Docker enforces.
func TestShadowVerifierSandboxProfile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a sandbox profile refuses to run as root")
	}
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	write(t, filepath.Join(dir, "docker"), `#!/bin/sh
echo "$@" >> `+log+`
[ "$1" = rm ] && exit 0
shift
while [ "$1" != tests:1 ]; do
  case "$1" in --entrypoint=*) entry="${1#--entrypoint=}";; esac
  shift
done
shift
exec "$entry" "$@"
`)
	if err := os.Chmod(filepath.Join(dir, "docker"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	w := newShadowWorld(t)
	w.app("support", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", `test -s "$SEIGO_SHADOW_DATABASE"`} })
	h := w.withVerifier("--sandbox-profile", "docker", "--sandbox-image", "tests:1")
	h.enroll(h.pub, "0")
	h.start("1")
	id, _ := w.create("support")
	w.changes(id, "UPDATE customers SET name = 'x' WHERE id = 9")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	w.app("support", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "exit 125"} })
	w.failures(w.act("agent", id, "verify"), "exited with status 125")
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--network=none", "--env=SEIGO_SHADOW_DATABASE ", "/db --workdir=", "--entrypoint=sh tests:1 -c "} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("no %q in\n%s", want, raw)
		}
	}
	// A replay needs a network, so there is no verdict instead of a wrong one.
	w.withReplay()
	w.read("agent", "/customers/1")
	h.refused(id, "no network")
}

// The server talks to a verifier on another host over TLS, and only to one
// whose certificate it trusts.
func TestShadowVerifierTLS(t *testing.T) {
	w := newShadowWorld(t)
	dir := t.TempDir()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	cert, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	write(t, certFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})))
	write(t, keyFile, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})))
	h := w.withVerifier("--allow-unsandboxed", "--tls-cert", certFile, "--tls-key", keyFile)
	h.enroll(h.pub, "0")
	h.start("1")
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"migrations/002_refunds.sql": goodMigration})
	w.app("billing", func(a *config.ShadowApp) { a.VerifierURL = h.direct })
	h.refused(id, "cannot be reached")
	w.app("billing", func(a *config.ShadowApp) { a.VerifierCAFile = certFile })
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
}

// --- The remote profile ---

func TestRemoteProfile(t *testing.T) {
	w := newShadowWorld(t)
	failing := func() string {
		t.Helper()
		var got struct {
			OK     bool
			Checks []ProfileCheck
		}
		w.into(w.do("operator", "GET", "/v1/remote-profile", ""), 200, &got)
		var bad []string
		for _, c := range got.Checks {
			if !c.OK {
				bad = append(bad, c.Name)
			}
		}
		if got.OK != (len(bad) == 0) {
			t.Errorf("ok is %v with %q", got.OK, bad)
		}
		return strings.Join(bad, "; ")
	}
	if r := w.do("agent", "GET", "/v1/remote-profile", ""); r.code != 403 {
		t.Errorf("agent: %d", r.code)
	}
	if got := failing(); got != "local verification; app billing: external verifier" {
		t.Errorf("%q", got)
	}
	w.opts.AllowLocalShadowVerify = false
	w.app("billing", func(a *config.ShadowApp) {
		a.VerifierURL, a.VerifierWorkerID = "https://verifier.example", "verifier-1"
	})
	w.srv = New(w.opts)
	if got := failing(); got != "app billing: verifier enrolled" {
		t.Errorf("%q", got)
	}
	st := w.opts.Store.(store.Stage2Store)
	if _, err := st.UpsertWorkloadEnrollment(context.Background(), store.WorkloadEnrollmentRow{WorkloadID: shadow.VerifierPrefix + "verifier-1", Profile: "software_dpop", JKT: "x"}, 0); err != nil {
		t.Fatal(err)
	}
	if got := failing(); got != "" {
		t.Errorf("%q", got)
	}
	w.opts.AllowShellActions = true
	w.srv = New(w.opts)
	if got := failing(); got != "shell actions" {
		t.Errorf("%q", got)
	}
	w.opts.AllowShellActions = false
	for _, name := range []string{"billing", "support", "notify"} {
		w.app(name, func(a *config.ShadowApp) {
			a.API = []config.ShadowAPI{{Target: "stripe", Allow: []string{"POST /v1/refunds"}, MaxCalls: 1}}
		})
	}
	w.app("notify", func(a *config.ShadowApp) { a.Stewards = []string{" "} })
	w.srv = New(w.opts)
	if got := failing(); got != "app billing: target stripe is exclusive; app notify: stewards; app notify: target stripe is exclusive; app support: target stripe is exclusive; app notify: a steward can sign in" {
		t.Errorf("%q", got)
	}
	w.opts.Auth, w.opts.InsecureLocalDev = AuthConfig{}, true
	w.srv = New(w.opts)
	if got := failing(); !strings.HasPrefix(got, "authentication; ") {
		t.Errorf("%q", got)
	}
}

// --- The risk classifier, through the real admission path ---

func TestRiskClassifierCanOnlyTighten(t *testing.T) {
	w := newShadowWorld(t)
	answer, asked := "allow", 0
	classifier := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		asked++
		_, _ = io.WriteString(rw, `{"decision":"`+answer+`","reason":"looks odd"}`)
	}))
	defer classifier.Close()
	sent := 0
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		sent++
		rw.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(rw, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer up.Close()
	target := config.TargetConfig{BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 100"}, RequireApprovalIf: []string{"amount > 10"}}}
	w.cfg.Targets["bank"] = target
	w.cfg.RiskClassifierURL, w.cfg.RiskClassifierTimeout = classifier.URL, "2s"
	w.srv = New(w.opts)
	n := 0
	call := func(mcp bool, amount string) shadowReply {
		n++
		key := "risk-" + string(rune('a'+n))
		if mcp {
			return w.do("agent", "POST", "/mcp/bank", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":`+amount+`}}}`,
				"Content-Type", "application/json", "X-Seigo-Key", key)
		}
		return w.do("agent", "POST", "/proxy/bank/pay", `{"amount":`+amount+`}`, "Content-Type", "application/json", "X-Seigo-Key", key)
	}
	for _, mcp := range []bool{false, true} {
		for _, c := range []struct {
			classifier, amount string
			code, sent         int
		}{
			{"allow", "5", 200, 1}, {"allow", "50", 202, 0}, {"allow", "500", 403, 0}, // allow grants nothing
			{"require_approval", "5", 202, 0}, {"require_approval", "50", 202, 0}, {"require_approval", "500", 403, 0},
			{"deny", "5", 403, 0}, {"deny", "50", 403, 0}, {"deny", "500", 403, 0},
			{"grant everything", "5", 202, 0}, {"grant everything", "500", 403, 0},
		} {
			answer, sent, asked = c.classifier, 0, 0
			r := call(mcp, c.amount)
			if r.code != c.code || sent != c.sent {
				t.Errorf("mcp=%v classifier %q, amount %s: %d %s, %d sent", mcp, c.classifier, c.amount, r.code, r.raw, sent)
			}
			if (asked == 0) != (c.amount == "500") {
				t.Errorf("amount %s: asked %d times", c.amount, asked)
			}
		}
	}
	// The signed verdict alone gives the decision: no second call is needed.
	verdicts := 0
	runs, err := w.opts.Store.ListRuns(context.Background(), 100)
	if err != nil || len(runs) != n {
		t.Fatalf("%d runs for %d calls: %v", len(runs), n, err)
	}
	for _, run := range runs {
		events, err := w.opts.Store.ListEvents(context.Background(), run.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			if ev.EventType != guard.EventRiskClassified {
				continue
			}
			verdicts++
			rank := map[any]int{"ALLOW": 0, "REQUIRE_APPROVAL": 1, "DENY": 2}
			want := ev.Details["policy_decision"]
			if rank[ev.Details["opinion"]] > rank[want] {
				want = ev.Details["opinion"]
			}
			refused, waits := run.State == store.StateFailed, run.State == store.StateAwaitingApproval
			if ev.Details["decision"] != want || refused != (want == "DENY") || waits != (want == "REQUIRE_APPROVAL") || ev.Signature == "" {
				t.Errorf("run %s is %s, verdict %v", run.ID, run.State, ev.Details)
			}
			if d, _ := ev.Details["classifier_url_digest"].(string); len(d) != 64 || strings.Contains(ev.Summary, classifier.URL) {
				t.Errorf("classifier address: %v", ev)
			}
		}
	}
	if verdicts != 14 { // 11 cases per transport, 4 of them refused before the classifier
		t.Errorf("%d recorded verdicts", verdicts)
	}
	classifier.Close()
	if r := call(false, "5"); r.code != 202 {
		t.Errorf("classifier down: %d %s", r.code, r.raw)
	}
	w.cfg.RiskClassifierFailMode = "deny"
	if r := call(false, "5"); r.code != 403 || r.Err != "policy_denied" {
		t.Errorf("classifier down, fail mode deny: %d %s", r.code, r.raw)
	}
}

// A snapshot of the verifier's machine is started a second time: two real
// processes with one key, one incarnation and one history.
func TestShadowClonedVerifierIsDetected(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	h := w.withVerifier("--allow-unsandboxed")
	h.enroll(h.pub, "0")
	h.start("1")
	w.read("agent", "/customers/1")
	id, _ := w.create("support")
	w.changes(id, "UPDATE customers SET name = 'x' WHERE id = 9")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	// A lost answer and a restart are not a copy.
	h.tamper = func(_, _ []byte) []byte { return []byte(`{}`) }
	h.refused(id, "malformed")
	h.tamper = nil
	h.stop()
	h.start("1")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)

	original, dir := h.direct, h.dir
	h.dir = filepath.Join(t.TempDir(), "clone")
	if err := os.CopyFS(h.dir, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(h.dir, "worker.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.start("1")
	if h.direct == original {
		t.Fatal("the clone did not start")
	}
	// The clone alone cannot be told from the original.
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	other, _ := w.create("support")
	w.changes(other, "UPDATE customers SET name = 'y' WHERE id = 9")
	// Now the original answers.
	clone := h.direct
	h.direct = original
	h.refused(other, "two verifiers share this key")
	// What the clone had passed is void, and nobody gets another copy of the
	// database.
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("promoted on the word of a clone: %d %s", r.code, r.raw)
	}
	for _, direct := range []string{original, clone} {
		h.direct, h.last.body = direct, nil
		h.refused(other, "two verifiers share this key")
		if h.last.body != nil {
			t.Error("the database copy was sent to a verifier that has a clone")
		}
	}
	// The operator keeps one of them.
	h.enroll(h.pub, "1")
	h.start("2")
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	h.direct = original
	h.refused(other, "speaks for incarnation 1, but 2 is enrolled")
}
