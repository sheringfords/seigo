package server

import (
	"bytes"
	"crypto/rand"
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
	ask := func(request string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", g.url+"/git/mono.git/git-upload-pack", strings.NewReader(request))
		req.Header.Set("Authorization", "Bearer tok-agent-0")
		req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		req.Header.Set("Git-Protocol", "version=2")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	id := func(rev string) string { return run(t, g.repo, "git", "rev-parse", rev) }
	run(t, g.repo, "git", "tag", "-a", "-m", "hidden", "hidden-tag", "secret")
	main, end := id("main"), "0000"+pkt("done\n")
	want := func(id string) string { return pkt("want " + id + " side-band-64k ofs-delta\n") }
	_, unknown := ask(want(strings.Repeat("a", 40)) + end)
	for name, hidden := range map[string]string{
		"commit": secret, "tree": id("secret^{tree}"), "blob": id("secret:secret.txt"), "tag": id("hidden-tag"),
		"tree of main": id("main^{tree}"), // it is not hidden, but no client asks for it
	} {
		for kind, request := range map[string]string{
			"alone": want(hidden) + end, "after main": want(main) + pkt("want "+hidden+"\n") + end,
			"shallow": want(hidden) + pkt("deepen 1\n") + end,
		} {
			if code, body := ask(request); code != 403 || body != unknown || strings.Contains(body, "PACK") {
				t.Errorf("%s %s: %d %.200q; an unknown object gives %q", name, kind, code, body, unknown)
			}
		}
	}
	// deepen-not would answer differently for a hidden branch and for none.
	for name, request := range map[string]string{
		"deepen-not hidden": want(main) + pkt("deepen-not refs/heads/secret\n") + end,
		"deepen-not absent": want(main) + pkt("deepen-not refs/heads/absent\n") + end,
		"filter":            want(main) + pkt("filter blob:none\n") + end,
		"filter capability": pkt("want "+main+" side-band-64k filter\n") + end,
		"want-ref":          pkt("want-ref refs/heads/secret\n") + end,
	} {
		if code, body := ask(request); code != 400 || strings.Contains(body, "PACK") {
			t.Errorf("%s: %d %.200q", name, code, body)
		}
	}
	// Nor does the server say that it has a hidden object.
	for name, rev := range map[string]string{"commit": "secret", "blob": "secret:secret.txt"} {
		if code, body := ask(want(main) + "0000" + pkt("have "+id(rev)+"\n") + pkt("done\n")); code != 200 || strings.Contains(body, "ACK "+id(rev)) || !strings.Contains(body, "PACK") {
			t.Errorf("have %s: %d %.200q", name, code, body)
		}
	}
	if code, body := ask(want(main) + "0000" + pkt("have "+main+"\n") + pkt("done\n")); code != 200 || !strings.Contains(body, "ACK "+main) {
		t.Errorf("have main: %d %.200q", code, body)
	}
}

// Every way to fetch that the remote offers works with the real client.
func TestGitRemoteFetches(t *testing.T) {
	g := newGitWorld(t)
	run(t, g.repo, "git", "checkout", "-q", "main")
	for i := range 5 {
		write(t, filepath.Join(g.repo, "log.txt"), fmt.Sprint(i))
		run(t, g.repo, "git", "add", ".")
		run(t, g.repo, "git", "commit", "-qm", fmt.Sprint("commit ", i))
	}
	total := run(t, g.repo, "git", "rev-list", "--count", "main")
	dir := g.clone("agent-0")
	shallow := filepath.Join(t.TempDir(), "shallow")
	run(t, t.TempDir(), "git", "clone", "-q", "--depth", "1", g.remote("agent-0"), shallow)
	count := func(dir, want string) {
		t.Helper()
		if got := run(t, dir, "git", "rev-list", "--count", "origin/main"); got != want {
			t.Errorf("%s commits, want %s", got, want)
		}
		run(t, dir, "git", "fsck", "--connectivity-only")
	}
	count(dir, total)
	count(shallow, "1")
	run(t, shallow, "git", "fetch", "-q", "--deepen", "2")
	count(shallow, "3")
	g.change(shallow, "mine.txt", "mine", "work") // the server does not have this one
	write(t, filepath.Join(g.repo, "log.txt"), "more")
	run(t, g.repo, "git", "commit", "-qam", "more")
	run(t, shallow, "git", "fetch", "-q")
	count(shallow, "4")
	run(t, shallow, "git", "fetch", "-q", "--shallow-since=2001-01-01")
	run(t, shallow, "git", "fetch", "-q", "origin", run(t, g.repo, "git", "rev-parse", "main~2")) // an older commit by its ID
	if out, err := gitIn(shallow, "fetch", "--shallow-exclude=refs/heads/main", "origin"); err == nil {
		t.Errorf("deepen-not: %s", out)
	}
	if run(t, shallow, "git", "rev-parse", "--is-shallow-repository") == "true" {
		run(t, shallow, "git", "fetch", "-q", "--unshallow")
	}
	more := run(t, g.repo, "git", "rev-list", "--count", "main")
	count(shallow, more)
	run(t, dir, "git", "fetch", "-q")
	count(dir, more)
}

func TestReadFetch(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	want := pkt("want " + a + " multi_ack_detailed side-band-64k object-format=sha1 agent=git/2\n")
	for name, c := range map[string]struct {
		in, out string // out is empty for an error
	}{
		"clone":           {want + "0000" + pkt("done\n"), pkt("want "+a+" multi_ack_detailed side-band-64k object-format=sha1\n") + "0000" + pkt("done\n")},
		"round":           {pkt("want "+a) + pkt("shallow "+b) + pkt("deepen 3") + "0000" + pkt("have "+a) + "0000", pkt("want "+a+"\n") + pkt("deepen 3\n") + "0000" + pkt("have "+a+"\n") + "0000"},
		"hidden have":     {pkt("want "+a) + "0000" + pkt("have "+b) + pkt("done"), pkt("want "+a+"\n") + "0000" + pkt("done\n")},
		"since":           {pkt("want "+a) + pkt("deepen-since 1700000000") + "0000", pkt("want "+a+"\n") + pkt("deepen-since 1700000000\n") + "0000"},
		"probe":           {"0000", "0000"},
		"after done":      {pkt("want "+a) + "0000" + pkt("done") + pkt("want "+b), pkt("want "+a+"\n") + "0000" + pkt("done\n")},
		"hidden want":     {pkt("want "+a) + pkt("want "+b) + "0000", ""},
		"late want":       {pkt("want "+a) + "0000" + pkt("want "+a) + pkt("done"), ""},
		"early have":      {pkt("want "+a) + pkt("have "+a) + "0000", ""},
		"early done":      {pkt("want "+a) + pkt("done"), ""},
		"cut":             {want, ""},
		"cut in a line":   {want + "0000" + "00", ""},
		"caps again":      {want + pkt("want "+a+" ofs-delta") + "0000", ""},
		"unknown cap":     {pkt("want "+a+" allow-tip-sha1-in-want") + "0000", ""},
		"other hash":      {pkt("want "+a+" object-format=sha256") + "0000", ""},
		"long ID":         {pkt("want "+strings.Repeat("a", 64)) + "0000", ""},
		"upper-case ID":   {pkt("want "+strings.ToUpper(a)) + "0000", ""},
		"ref name":        {pkt("want refs/heads/main") + "0000", ""},
		"two spaces":      {pkt("want  "+a) + "0000", ""},
		"NUL":             {pkt("want "+a+"\x00ofs-delta") + "0000", ""},
		"two lines":       {pkt("want "+a+"\nwant "+b+"\n") + "0000", ""},
		"negative depth":  {pkt("want "+a) + pkt("deepen -1") + "0000", ""},
		"deepen-not":      {pkt("want "+a) + pkt("deepen-not refs/heads/x") + "0000", ""},
		"filter":          {pkt("want "+a) + pkt("filter blob:none") + "0000", ""},
		"delimiter":       {pkt("want "+a) + "0001" + "0000", ""},
		"empty line":      {pkt("want "+a) + "0004" + "0000", ""},
		"version 2 fetch": {pkt("command=fetch") + "0001" + pkt("want "+a) + "0000", ""},
	} {
		var out []byte
		f, err := readFetch(strings.NewReader(c.in), "sha1")
		if err == nil {
			out, err = f.only(map[string]bool{a: true})
		}
		if (err != nil) != (c.out == "") || err == nil && string(out) != c.out {
			t.Errorf("%s: %q, %v", name, out, err)
		}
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
	g.opts.Auth, g.opts.InsecureLocalDev = AuthConfig{}, true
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

// quarantined returns the object files of a session's quarantine and their size.
func (g gitWorld) quarantined(id string) (files string, size int64) {
	g.t.Helper()
	objects := filepath.Join(g.opts.StateDir, "shadow", id, "server", "quarantine.git", "objects")
	err := filepath.Walk(objects, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files += path + "\n"
			size += info.Size()
		}
		return err
	})
	if err != nil {
		g.t.Fatal(err)
	}
	return files, size
}

// amend replaces the last commit by one with n random bytes.
func (g gitWorld) amend(dir string, n int) {
	g.t.Helper()
	noise := make([]byte, n)
	_, _ = rand.Read(noise)
	write(g.t, filepath.Join(dir, "noise.bin"), string(noise))
	run(g.t, dir, "git", "add", ".")
	run(g.t, dir, "git", "commit", "-q", "--amend", "-m", "rewritten")
}

// Git stores a pack before it refuses the ref. Refused pushes leave the
// quarantine as it was, down to the file, and the candidate intact.
func TestGitRemoteRefusedPushesLeaveNoObjects(t *testing.T) {
	g := newGitWorld(t)
	dir := g.clone("agent-0")
	g.change(dir, "pkg00/a.go", "package a // one\n", "work")
	id := g.push(dir, "work")
	candidate := run(t, dir, "git", "rev-parse", "HEAD")
	before, size := g.quarantined(id)
	if !strings.Contains(before, ".pack\n") {
		t.Errorf("the push was unpacked:\n%s", before)
	}
	for range 4 {
		g.amend(dir, 2<<20)
		g.refused(dir, "non-fast-forward", "--force", "origin", "work")
		if after, now := g.quarantined(id); after != before {
			t.Fatalf("the quarantine grew from %d to %d bytes:\n%s", size, now, after)
		}
	}
	// What a killed transfer left goes with the next push.
	objects := filepath.Join(g.opts.StateDir, "shadow", id, "server", "quarantine.git", "objects")
	for _, name := range []string{"tmp_objdir-incoming-x/pack", "incoming-y"} {
		if err := os.MkdirAll(filepath.Join(objects, name), 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(objects, name, "tmp_pack_z"), "partial")
	}
	run(t, dir, "git", "reset", "-q", "--hard", candidate)
	g.change(dir, "pkg01/a.go", "package a // two\n", "work")
	if again := g.push(dir, "work"); again != id {
		t.Errorf("session %s, want %s", again, id)
	}
	if after, _ := g.quarantined(id); strings.Contains(after, "tmp_") || strings.Contains(after, "incoming-") {
		t.Errorf("left behind:\n%s", after)
	}
	if err := expect(g.call("operator", "POST", "/v1/shadow/sessions/"+id+"/verify", ""), 200, shadow.StateVerified); err != nil {
		t.Fatal(err)
	}
	if err := expect(g.call("steward", "POST", "/v1/shadow/sessions/"+id+"/promote", ""), 200, shadow.StatePromoted); err != nil {
		t.Fatal(err)
	}
	run(t, g.repo, "git", "fsck", "--connectivity-only")
}

// The pushes of a session share one limit on disk.
func TestGitRemoteQuarantineIsBounded(t *testing.T) {
	g := newGitWorld(t)
	const limit = 3 << 20
	g.srv.shadow.QuarantineBytes = limit
	dir := g.clone("agent-0")
	round := 0
	push := func(n int) (string, error) {
		round++
		g.change(dir, "pkg00/a.go", fmt.Sprintf("package a // %d\n", round), "work")
		g.amend(dir, n)
		return gitIn(dir, "push", "origin", "work")
	}
	out, err := push(2 << 20)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	id := sessionLine.FindStringSubmatch(out)[1]
	accepted := run(t, dir, "git", "rev-parse", "HEAD")
	if out, err := push(2 << 20); err == nil {
		t.Errorf("over the limit: %s", out)
	}
	run(t, dir, "git", "reset", "-q", "--hard", accepted)
	if out, err := push(1 << 10); err != nil { // there is still room for this one
		t.Errorf("%v %s", err, out)
	}
	if _, size := g.quarantined(id); size > limit {
		t.Errorf("%d bytes, limit %d", size, limit)
	}
	// A small thin pack is completed here with what it is based on.
	base := make([]byte, 4<<20)
	_, _ = rand.Read(base)
	write(t, filepath.Join(g.repo, "base.bin"), string(base))
	run(t, g.repo, "git", "add", ".")
	run(t, g.repo, "git", "commit", "-qm", "base")
	other := g.clone("agent-1") // another session has room of its own
	g.change(other, "pkg00/a.go", "package a // theirs\n", "small")
	g.push(other, "small")
	run(t, other, "git", "checkout", "-q", "main")
	g.change(other, "base.bin", string(base)+"more", "thin")
	g.refused(other, "quarantine is full", "origin", "thin")
	left, _ := os.ReadDir(filepath.Join(g.opts.StateDir, "shadow"))
	if len(left) != 2 {
		t.Errorf("%d session directories, want 2", len(left))
	}
	// A session that is full takes nothing more.
	_, size := g.quarantined(id)
	g.srv.shadow.QuarantineBytes = size
	g.change(dir, "pkg01/a.go", "package a // full\n", "work")
	g.refused(dir, "quarantine is full", "origin", "work")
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
