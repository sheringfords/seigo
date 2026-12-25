package server

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
)

// These tests drive the remote with the real git client over HTTP, against the
// real server, store and Git repositories.

type gitWorld struct {
	*shadowWorld
	url string
}

func newGitWorld(t *testing.T, change ...func(*config.ShadowApp)) gitWorld {
	t.Helper()
	w := newFleet(t, "sh", "-c", "! grep -rq BROKEN .")
	app := w.cfg.Shadow.Apps["mono"]
	app.GitRemote = true
	for _, c := range change {
		c(&app)
	}
	w.cfg.Shadow.Apps["mono"] = app
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	w.srv = New(w.opts)
	srv := httptest.NewServer(w.srv)
	t.Cleanup(srv.Close)
	return gitWorld{w, srv.URL}
}

// remote is the URL with the token in it, as a credential helper would send it.
func (g gitWorld) remote(who string) string {
	return strings.Replace(g.url, "http://", "http://agent:tok-"+who+"@", 1) + "/git/mono.git"
}

func (g gitWorld) clone(who string) string {
	g.t.Helper()
	dir := filepath.Join(g.t.TempDir(), "clone")
	if out, err := gitIn(g.t.TempDir(), "clone", "-q", g.remote(who), dir); err != nil {
		g.t.Fatalf("clone: %v\n%s", err, out)
	}
	return dir
}

func (g gitWorld) change(dir, file, body, branch string) {
	g.t.Helper()
	write(g.t, filepath.Join(dir, file), body)
	run(g.t, dir, "git", "checkout", "-q", "-B", branch)
	run(g.t, dir, "git", "add", ".")
	run(g.t, dir, "git", "commit", "-qm", "work on "+file)
}

var sessionLine = regexp.MustCompile(`shadow session ([0-9a-f]{16})`)

// push pushes and returns the session that the remote names.
func (g gitWorld) push(dir string, args ...string) string {
	g.t.Helper()
	out, err := gitIn(dir, append([]string{"push", "origin"}, args...)...)
	m := sessionLine.FindStringSubmatch(out)
	if err != nil || m == nil || !strings.Contains(out, "candidate commit "+run(g.t, dir, "git", "rev-parse", "HEAD")) {
		g.t.Fatalf("push %v: %v\n%s", args, err, out)
	}
	return m[1]
}

func (g gitWorld) refused(dir, why string, args ...string) {
	g.t.Helper()
	if out, err := gitIn(dir, append([]string{"push"}, args...)...); err == nil || !strings.Contains(out, why) {
		g.t.Errorf("push %v: %v, want %q\n%s", args, err, why, out)
	}
}

// refs is everything that the production repository points at.
func (g gitWorld) refs() string {
	g.t.Helper()
	return run(g.t, g.repo, "git", "for-each-ref", "--format=%(refname) %(objectname)")
}

// Clone, commit and push with a Seigo token only; verify; promote.
func TestGitRemoteFullStory(t *testing.T) {
	g := newGitWorld(t)
	before := g.refs()
	dir := g.clone("agent-0")
	if got := run(t, dir, "git", "for-each-ref", "--format=%(refname)", "refs/remotes"); !strings.Contains(got, "refs/remotes/origin/main") {
		t.Fatalf("cloned %s", got)
	}
	g.change(dir, "pkg00/a.go", "package a\n\nfunc A() int { return 7 }\n", "seven")
	id := g.push(dir, "seven")
	if now := g.refs(); now != before {
		t.Fatalf("the push changed production:\n%s\n%s", before, now)
	}
	s := g.call("agent-0", "GET", "/v1/shadow/sessions/"+id, "")
	if err := expect(s, 200, shadow.StateOpen); err != nil || s.Sess.CreatedBy != "agent-0" || s.Sess.Branch != "seven" {
		t.Fatalf("%v %s", err, s.raw)
	}
	verify := func(code int, state string) {
		t.Helper()
		if err := expect(g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", ""), code, state); err != nil {
			t.Fatal(err)
		}
	}
	verify(200, shadow.StateVerified)

	// A second push goes to the same session and voids the witness.
	g.change(dir, "pkg01/a.go", "package a // BROKEN\n", "seven")
	if again := g.push(dir, "seven"); again != id {
		t.Fatalf("the second push made session %s, the first %s", again, id)
	}
	if s := g.call("agent-0", "GET", "/v1/shadow/sessions/"+id, "").Sess; s.State != shadow.StateOpen || s.Witness != nil {
		t.Errorf("the witness outlived a push: %s", s.State)
	}
	if err := expect(g.call("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", ""), 409, ""); err != nil {
		t.Fatal(err)
	}
	verify(422, shadow.StateOpen)
	g.change(dir, "pkg01/a.go", "package a // fixed\n", "seven")
	g.push(dir, "seven")
	verify(200, shadow.StateVerified)

	// An author cannot promote, and a push cannot either.
	if err := expect(g.call("agent-0", "POST", "/v1/shadow/sessions/"+id+"/promote", ""), 403, ""); err != nil {
		t.Fatal(err)
	}
	r := g.call("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", "")
	if err := expect(r, 200, shadow.StatePromoted); err != nil {
		t.Fatal(err)
	}
	if got := run(t, g.repo, "git", "show", "main:pkg01/a.go"); got != "package a // fixed" {
		t.Errorf("main has %q", got)
	}
	if r.Sess.Receipt == nil || r.Sess.Receipt.Code.Commit != run(t, g.repo, "git", "rev-parse", "main") {
		t.Errorf("receipt %+v", r.Sess.Receipt)
	}
	if left, _ := os.ReadDir(filepath.Join(g.opts.StateDir, "shadow")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// The agent sees the result with an ordinary fetch, and may use the name again.
	run(t, dir, "git", "fetch", "-q", "origin")
	if a, b := run(t, dir, "git", "rev-parse", "origin/main"), run(t, g.repo, "git", "rev-parse", "main"); a != b {
		t.Errorf("fetched %s, main is %s", a, b)
	}
	run(t, dir, "git", "reset", "-q", "--hard", "origin/main")
	g.change(dir, "pkg02/a.go", "package a // more\n", "seven")
	if next := g.push(dir, "seven"); next == id {
		t.Error("a finished session took another push")
	}
}

// Whatever a push names, production's refs stay as they are and no session is
// left behind.
func TestGitRemoteRefusals(t *testing.T) {
	g := newGitWorld(t)
	run(t, g.repo, "git", "branch", "release")
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // new\n", "work")
	run(t, dir, "git", "tag", "v1")
	before := g.refs()
	for _, c := range []struct{ why, refspec string }{
		{"moves only by promotion", "work:refs/heads/main"},
		{"moves only by promotion", "+work:refs/heads/main"},
		{"moves only by promotion", "work:refs/heads/release"},
		{"only branches", "v1:refs/tags/v1"},
		{"only branches", "work:refs/seigo/shadow/0123456789abcdef"},
		{"only branches", "work:refs/for/main"},
		{"no open session of yours", "work:refs/heads/seigo/shadow/0123456789abcdef"},
	} {
		g.refused(dir, c.why, "origin", c.refspec)
	}
	g.refused(dir, "", "origin", ":refs/heads/main")
	g.refused(dir, "one branch at a time", "origin", "work:refs/heads/x", "work:refs/heads/y")
	g.refused(dir, "", "--mirror", "origin")
	if now := g.refs(); now != before {
		t.Errorf("production changed:\n%s\n%s", before, now)
	}
	if r := g.call("operator", "GET", "/v1/shadow/sessions", ""); !strings.Contains(string(r.raw), `"sessions":[]`) {
		t.Errorf("sessions: %s", r.raw)
	}

	// Who may push and fetch.
	blob := run(t, g.repo, "git", "rev-parse", "main")
	for who, why := range map[string]string{"nobody": "Authentication failed", "foreign-agent": "not found"} {
		g.refused(dir, why, g.remote(who), "work:refs/heads/theirs")
		if out, err := gitIn(t.TempDir(), "clone", g.remote(who), "x"); err == nil || !strings.Contains(out, why) || strings.Contains(out, blob) {
			t.Errorf("%s cloned: %v\n%s", who, err, out)
		}
	}
	anonymous := g.url + "/git/mono.git"
	if out, err := gitIn(dir, "push", anonymous, "work"); err == nil {
		t.Errorf("an anonymous push worked: %s", out)
	}
	if r := g.call("foreign-agent", "GET", "/v1/shadow/sessions", ""); !strings.Contains(string(r.raw), `"sessions":[]`) {
		t.Errorf("sessions: %s", r.raw)
	}
	// The bearer header works as well as the password.
	if out, err := gitIn(dir, "-c", "http.extraHeader=Authorization: Bearer tok-agent-0", "push", anonymous, "work"); err != nil {
		t.Errorf("bearer: %v\n%s", err, out)
	}
}

// A candidate can only be extended, and only by its author.
func TestGitRemoteCandidatesAreNotRewritten(t *testing.T) {
	g := newGitWorld(t)
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // one\n", "work")
	id := g.push(dir, "work")
	candidate := run(t, dir, "git", "rev-parse", "HEAD")
	if err := expect(g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", ""), 200, shadow.StateVerified); err != nil {
		t.Fatal(err)
	}
	run(t, dir, "git", "commit", "-q", "--amend", "-m", "rewritten")
	g.refused(dir, "non-fast-forward", "--force", "origin", "work")
	g.refused(dir, "", "origin", ":work")
	s := g.call("agent-0", "GET", "/v1/shadow/sessions/"+id, "").Sess
	if s.State != shadow.StateVerified || s.Witness == nil || s.Candidate != candidate {
		t.Errorf("a refused push changed the session: %s, candidate %s", s.State, s.Candidate)
	}
	// Another agent's branch of the same name is another session.
	other := g.clone("agent-1")
	if out := run(t, other, "git", "ls-remote", "origin"); strings.Contains(out, candidate) {
		t.Errorf("agent-1 sees agent-0's candidate:\n%s", out)
	}
	g.change(other, "pkg00/a.go", "package a // two\n", "work")
	if theirs := g.push(other, "work"); theirs == id {
		t.Error("two agents share a session")
	}
	g.refused(other, "no open session of yours", "origin", "work:refs/heads/seigo/shadow/"+id)
	if err := expect(g.call("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", ""), 200, shadow.StatePromoted); err != nil {
		t.Fatal(err)
	}
	if got := run(t, g.repo, "git", "show", "main:pkg00/a.go"); got != "package a // one" {
		t.Errorf("main has %q", got)
	}
}

// Only what the target branch reaches can be fetched, even by a client that
// knows other object IDs.
func TestGitRemoteHidesOtherRefs(t *testing.T) {
	g := newGitWorld(t)
	run(t, g.repo, "git", "checkout", "-q", "-b", "secret")
	write(t, filepath.Join(g.repo, "secret.txt"), "unreleased\n")
	run(t, g.repo, "git", "add", ".")
	run(t, g.repo, "git", "commit", "-qm", "secret")
	secret := run(t, g.repo, "git", "rev-parse", "HEAD") // HEAD of the repository is not main
	run(t, g.repo, "git", "config", "uploadpack.allowAnySHA1InWant", "true")
	run(t, g.repo, "git", "config", "uploadpack.hideRefs", "!refs/heads/secret")
	dir := g.clone("agent-0")
	if out := run(t, dir, "git", "ls-remote", "origin"); strings.Contains(out, secret) || strings.Contains(out, "secret") {
		t.Errorf("listed:\n%s", out)
	}
	if head := run(t, dir, "git", "symbolic-ref", "HEAD"); head != "refs/heads/main" {
		t.Errorf("checked out %s", head)
	}
	for _, version := range []string{"0", "2"} {
		if out, err := gitIn(dir, "-c", "protocol.version="+version, "fetch", "origin", secret); err == nil {
			t.Errorf("protocol %s fetched a hidden commit: %s", version, out)
		}
	}
	// A client that asks without looking at the advertisement.
	want := pkt("want "+secret+" side-band-64k\n") + "0000" + pkt("done\n")
	req, _ := http.NewRequest("POST", g.url+"/git/mono.git/git-upload-pack", strings.NewReader(want))
	req.Header.Set("Authorization", "Bearer tok-agent-0")
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); bytes.Contains(body, []byte("PACK")) {
		t.Error("the server packed a hidden commit")
	}
}

// Sessions that need more than code are created first and take their code by
// push. A shallow clone is enough to push from.
func TestGitRemoteForACreatedSession(t *testing.T) {
	g := newGitWorld(t)
	r := g.call("agent-0", "POST", "/v1/shadow/sessions", `{"app":"mono","git_remote":true}`)
	if err := expect(r, 201, shadow.StateOpen); err != nil || r.Acc.Repository != "" || !strings.Contains(string(r.raw), `"git_remote":"/git/mono.git"`) {
		t.Fatalf("%v %s", err, r.raw)
	}
	id := r.Sess.ID
	if v := g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", ""); v.code != 422 || !strings.Contains(string(v.raw), "nothing was pushed") {
		t.Errorf("%d %s", v.code, v.raw)
	}
	dir := filepath.Join(t.TempDir(), "shallow")
	if out, err := gitIn(t.TempDir(), "clone", "-q", "--depth", "1", g.remote("agent-0"), dir); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	g.change(dir, "pkg00/a.go", "package a // shallow\n", "work")
	if got := g.push(dir, "work:"+r.Sess.Branch); got != id {
		t.Errorf("pushed to session %s, want %s", got, id)
	}
	if err := expect(g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", ""), 200, shadow.StateVerified); err != nil {
		t.Error(err)
	}
}

// The remote is off unless the app says otherwise, and never open to a server
// without authentication.
func TestGitRemoteIsOptIn(t *testing.T) {
	get := func(g gitWorld) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", g.url+"/git/mono.git/info/refs?service=git-upload-pack", nil)
		req.Header.Set("Authorization", "Bearer tok-agent-0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	if code, body := get(newGitWorld(t, func(a *config.ShadowApp) { a.GitRemote = false })); code != 404 {
		t.Errorf("%d %s", code, body)
	}
	g := newGitWorld(t)
	g.opts.Auth = AuthConfig{}
	open := httptest.NewServer(New(g.opts))
	defer open.Close()
	g.url = open.URL
	if code, body := get(g); code != 403 || strings.Contains(body, "refs/heads") {
		t.Errorf("%d %s", code, body)
	}
}

// A push whose objects do not arrive, or are not valid, leaves nothing.
func TestGitRemoteBrokenPack(t *testing.T) {
	g := newGitWorld(t)
	command := pkt(strings.Repeat("0", 40)+" "+strings.Repeat("a", 40)+" refs/heads/work\x00report-status side-band-64k") + "0000"
	for name, pack := range map[string]string{"none": "", "cut off": "PACK\x00\x00\x00\x02\x00\x00\x00\x01", "garbage": strings.Repeat("x", 1000)} {
		req, _ := http.NewRequest("POST", g.url+"/git/mono.git/git-receive-pack", strings.NewReader(command+pack))
		req.Header.Set("Authorization", "Bearer tok-agent-0")
		req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !bytes.Contains(body, []byte("ng refs/heads/work")) || bytes.Contains(body, []byte("ok refs/heads/work")) {
			t.Errorf("%s: %q", name, body)
		}
		if r := g.call("agent-0", "GET", "/v1/shadow/sessions", ""); strings.Contains(string(r.raw), `"state":"OPEN"`) {
			t.Errorf("%s: %s", name, r.raw)
		}
	}
	if left, _ := os.ReadDir(filepath.Join(g.opts.StateDir, "shadow")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Large packs arrive in pieces, after a request that only asks for permission.
func TestGitRemoteLargePush(t *testing.T) {
	g := newGitWorld(t)
	dir := g.clone("agent-0")
	big := make([]byte, 6<<20)
	for i := range big { // it does not compress
		big[i] = byte(i*i>>7 ^ i*31>>3 ^ i>>11)
	}
	g.change(dir, "big.bin", base64.StdEncoding.EncodeToString(big), "work")
	run(t, dir, "git", "config", "http.postBuffer", "65536")
	g.push(dir, "work")
	g.refused(dir, "moves only by promotion", "origin", "work:main")
}

// Many agents push at once: every push gets a session of its own.
func TestGitRemoteFleet(t *testing.T) {
	g := newGitWorld(t)
	dirs := make([]string, 20)
	for i := range dirs {
		dirs[i] = g.clone(fmt.Sprintf("agent-%d", i%6))
		g.change(dirs[i], fmt.Sprintf("pkg%02d/a.go", i), fmt.Sprintf("package a // %d\n", i), fmt.Sprintf("work-%d", i))
	}
	ids := make([]string, len(dirs))
	together(t, len(dirs), func(i int) error {
		out, err := gitIn(dirs[i], "push", "origin", fmt.Sprintf("work-%d", i))
		m := sessionLine.FindStringSubmatch(out)
		if err != nil || m == nil {
			return fmt.Errorf("%v %s", err, out)
		}
		ids[i] = m[1]
		return expect(g.call("operator", "POST", "/v1/shadow/sessions/"+m[1]+"/verify", ""), 200, shadow.StateVerified)
	})
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	if len(seen) != len(ids) {
		t.Errorf("%d sessions for %d pushes", len(seen), len(ids))
	}
}

func TestReadPush(t *testing.T) {
	a, b, zero := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("0", 40)
	caps := "\x00 report-status side-band-64k object-format=sha1 agent=git/2"
	for name, c := range map[string]struct {
		in string
		n  int // commands, or -1 for an error
	}{
		"one":            {pkt(zero+" "+a+" refs/heads/x"+caps) + "0000", 1},
		"two":            {pkt(zero+" "+a+" refs/heads/x"+caps) + pkt(b+" "+a+" refs/heads/y") + "0000", 2},
		"shallow":        {pkt("shallow "+b) + pkt(zero+" "+a+" refs/heads/x"+caps) + "0000", 1},
		"empty":          {"0000", 0},
		"cut":            {pkt(zero + " " + a + " refs/heads/x" + caps), -1},
		"bad length":     {"0003", -1},
		"not hex":        {"zzzz", -1},
		"no caps":        {pkt(zero+" "+a+" refs/heads/x") + "0000", -1},
		"caps again":     {pkt(zero+" "+a+" refs/heads/x"+caps) + pkt(b+" "+a+" refs/heads/y"+caps) + "0000", -1},
		"unknown cap":    {pkt(zero+" "+a+" refs/heads/x"+caps+" push-options") + "0000", -1},
		"other hash":     {pkt(zero+" "+a+" refs/heads/x\x00report-status side-band-64k object-format=sha256") + "0000", -1},
		"no side band":   {pkt(zero+" "+a+" refs/heads/x\x00report-status") + "0000", -1},
		"signed push":    {pkt("push-cert\x00report-status side-band-64k") + "0000", -1},
		"upper-case ID":  {pkt(zero+" "+strings.ToUpper(a)+" refs/heads/x"+caps) + "0000", -1},
		"too many bytes": {pkt(zero+" "+a+" refs/heads/x"+caps) + strings.Repeat(pkt(b+" "+a+" refs/heads/"+strings.Repeat("y", 1000)), 70) + "0000", -1},
	} {
		req, err := readPush(strings.NewReader(c.in), "sha1")
		if (err != nil) != (c.n < 0) || err == nil && len(req.commands) != c.n {
			t.Errorf("%s: %+v, %v", name, req, err)
		}
	}
}

// A pushed migration runs on a copy first and reaches the real database with
// the code, in one promotion.
func TestGitRemoteMigration(t *testing.T) {
	w := newShadowWorld(t)
	app := w.cfg.Shadow.Apps["billing"]
	app.GitRemote = true
	w.cfg.Shadow.Apps["billing"] = app
	w.srv = New(w.opts)
	srv := httptest.NewServer(w.srv)
	defer srv.Close()
	g, dir := gitWorld{w, srv.URL}, filepath.Join(t.TempDir(), "clone")
	auth := "http.extraHeader=Authorization: Bearer " + shadowTokens["agent"]
	run(t, w.repo, "git", "-c", auth, "clone", "-q", srv.URL+"/git/billing.git", dir)
	run(t, dir, "git", "config", "http.extraHeader", "Authorization: Bearer "+shadowTokens["agent"])
	g.change(dir, "migrations/002_refunds.sql", goodMigration, "refunds")
	id := g.push(dir, "refunds")
	before := w.production()
	r := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	if r.Sess.Report == nil || r.Sess.Report.Database == nil {
		t.Fatalf("the migration was not tried: %s", r.raw)
	}
	if w.production() != before {
		t.Fatal("verification changed production")
	}
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	var cents int
	if err := w.open().QueryRow("SELECT refunded_cents FROM invoices WHERE id = 2").Scan(&cents); err != nil || cents != 2500 {
		t.Errorf("%d, %v", cents, err)
	}
}

// Objects that arrived without a record, as after a crash, are no candidate.
func TestGitRemoteCrashBeforeRecord(t *testing.T) {
	g := newGitWorld(t)
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // recorded\n", "work")
	id := g.push(dir, "work")
	recorded := run(t, dir, "git", "rev-parse", "HEAD")
	quarantine := filepath.Join(g.opts.StateDir, "shadow", id, "server", "quarantine.git")
	g.change(dir, "pkg00/a.go", "package a // not recorded\n", "work")
	run(t, dir, "git", "push", "-q", quarantine, "work")
	r := g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", "")
	if err := expect(r, 200, shadow.StateVerified); err != nil || r.Sess.Report.Candidate != recorded {
		t.Fatalf("%v; verified %+v, recorded %s", err, r.Sess, recorded)
	}
	// The agent's own retry then succeeds.
	run(t, dir, "git", "push", "-q", quarantine, "work")
	if again := g.push(dir, "work"); again != id {
		t.Error("the retry started another session")
	}
}

func TestGitRemoteQuarantinedAgent(t *testing.T) {
	g := newGitWorld(t)
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // new\n", "work")
	if r := g.call("operator", "POST", "/v1/quarantine", `{"target":"agent-0","reason":"test"}`); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	g.refused(dir, "403", "origin", "work")
	if out, err := gitIn(dir, "fetch", "origin"); err == nil {
		t.Errorf("fetched: %s", out)
	}
	if left, _ := os.ReadDir(filepath.Join(g.opts.StateDir, "shadow")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Clones of one agent race for a branch: one wins, and the session holds what
// the winner was told.
func TestGitRemoteRaceForOneBranch(t *testing.T) {
	g := newGitWorld(t)
	dirs, ids := make([]string, 6), make([]string, 6)
	for i := range dirs {
		dirs[i] = g.clone("agent-0")
		g.change(dirs[i], "pkg00/a.go", fmt.Sprintf("package a // %d\n", i), "work")
	}
	together(t, len(dirs), func(i int) error {
		if out, err := gitIn(dirs[i], "push", "origin", "work"); err == nil {
			ids[i] = sessionLine.FindStringSubmatch(out)[1]
		} else if strings.Contains(out, "internal") {
			return fmt.Errorf("%s", out)
		}
		return nil
	})
	won := 0
	for i, id := range ids {
		if id == "" {
			continue
		}
		won++
		s := g.call("agent-0", "GET", "/v1/shadow/sessions/"+id, "").Sess
		if head := run(t, dirs[i], "git", "rev-parse", "HEAD"); s.Candidate != head {
			t.Errorf("session has %s, the winner pushed %s", s.Candidate, head)
		}
	}
	if won != 1 {
		t.Errorf("%d pushes won", won)
	}
	if left, _ := os.ReadDir(filepath.Join(g.opts.StateDir, "shadow")); len(left) != 1 {
		t.Errorf("%d session directories", len(left))
	}
}
