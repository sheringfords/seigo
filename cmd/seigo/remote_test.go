package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

// output runs f and returns what it printed and its exit code.
func output(t *testing.T, f func() int) (string, int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	code := f()
	os.Stdout = old
	_ = w.Close()
	raw, _ := io.ReadAll(r)
	return strings.TrimSpace(string(raw)), code
}

// --- seigo watch --osc7501 ---

func TestOSCReports(t *testing.T) {
	for _, c := range []struct{ state, want string }{
		{"PENDING", "state=working:"}, {"DISPATCHED", "state=working:"}, {"RETRYABLE_CONFLICT", "state=working:"},
		{"AWAITING_APPROVAL", "state=blocked:kind=permission:"}, {"VERIFIED", "state=done:"}, {"REPORTED_SUCCESS", "state=done:"},
		{"RECONCILED", "state=done:"}, {"FAILED", "state=error:"}, {"UNCERTAIN", "state=error:"},
	} {
		got := oscRun("run-1", "deploy", c.state)
		if !strings.HasPrefix(got, "\x1b]7501;"+c.want+"id=seigo/run-1:app=seigo:msg=") || !strings.HasSuffix(got, "\x1b\\") {
			t.Errorf("%s: %q", c.state, got)
		}
	}
	if got := oscRun("run-1", "x", "SOMETHING_NEW"); got != "" {
		t.Errorf("a state that is not known was reported: %q", got)
	}
	// Names come from callers. None may end the sequence or add a key.
	valid := regexp.MustCompile(`^\x1b\]7501;state=done:id=seigo/[A-Za-z0-9_.-]{1,32}:app=seigo:msg=([A-Za-z0-9+/]+=*)\x1b\\$`)
	for _, evil := range []string{"\x1b\\\x07rm", "a:state=idle", "\u009c\u009dx", strings.Repeat("é", 5000), "\xff\xfe"} {
		m := valid.FindStringSubmatch(oscRun(evil, evil, "VERIFIED"))
		if m == nil {
			t.Fatalf("%q: %q", evil, oscRun(evil, evil, "VERIFIED"))
		}
		msg, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil || len(msg) > 2048 || strings.ContainsAny(string(msg), "\x1b\x07\u009c\u009d") || !strings.HasPrefix(string(msg)+strings.Repeat(" ", 9), string(msg)) {
			t.Errorf("%q: %q %v", evil, msg, err)
		}
	}
}

// The stream of a real server, with one run that was open before.
func TestOSCStream(t *testing.T) {
	dir := t.TempDir()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "{}") }))
	defer up.Close()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay":  {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: []string{"amount > 0"}}},
		"free": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}}}
	srv := httptest.NewServer(server.New(server.Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard,
		Auth: server.AuthConfig{AgentTokens: map[string]string{"agent": "agent"}, OperatorTokens: map[string]string{"good": "operator"}}}))
	defer srv.Close()
	call := func(target, key string) {
		t.Helper()
		req, _ := http.NewRequest("POST", srv.URL+"/proxy/"+target+"/x", strings.NewReader(`{"amount":1}`))
		req.Header.Set("Authorization", "Bearer agent")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Seigo-Key", key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	call("free", "earlier")
	call("pay", "open")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, w := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- streamOSC(ctx, srv.URL+"/", "good", w); _ = w.Close() }()
	reports := bufio.NewReader(r)
	next := func() string {
		s, err := reports.ReadString('\\')
		if err != nil {
			t.Fatal(err)
		}
		if _, msg, ok := strings.Cut(s, ":msg="); ok {
			text, _ := base64.StdEncoding.DecodeString(strings.TrimSuffix(msg, "\x1b\\"))
			s = strings.Split(s, ":id=")[0] + " " + string(text)
		}
		return strings.TrimPrefix(s, "\x1b]7501;")
	}
	if got := next(); got != "state=blocked:kind=permission http:pay:post:/x: waiting for approval" {
		t.Errorf("%q", got) // the finished run is not reported
	}
	call("free", "now")
	for got := ""; !strings.HasPrefix(got, "state=done"); {
		if got = next(); !strings.HasPrefix(got, "state=working http:free:post:/x: ") && !strings.HasPrefix(got, "state=done http:free:post:/x: ") {
			t.Fatalf("%q", got)
		}
	}
	cancel()
	rest, _ := io.ReadAll(reports)
	if !strings.HasSuffix(string(rest), "\x1b]7501;state=clear:id=seigo\x1b\\") {
		t.Errorf("%q", rest)
	}
	if err := <-ended; err == nil {
		t.Error("the end of the stream is not reported")
	}
	var out bytes.Buffer
	for _, token := range []string{"", "bad", "agent"} {
		if err := streamOSC(context.Background(), srv.URL, token, &out); err != errOSCRefused || out.Len() != 0 {
			t.Errorf("%v %q", err, out.String())
		}
	}
}

// The token goes to the server alone. The proxy variables are read once per
// process, so this runs in a child.
func TestTokenAvoidsProxies(t *testing.T) {
	if os.Getenv("SEIGO_TEST_PROXY") == "1" {
		_ = streamOSC(context.Background(), "http://seigo.invalid", "secret", io.Discard)
		_, _ = fetchProfile("http://seigo.invalid")
		return
	}
	asked := make(chan string, 9)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked <- r.Header.Get("Authorization") }))
	defer proxy.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTokenAvoidsProxies$")
	cmd.Env = append(os.Environ(), "SEIGO_TEST_PROXY=1", "SEIGO_TOKEN=secret", "HTTP_PROXY="+proxy.URL, "http_proxy="+proxy.URL, "HTTPS_PROXY="+proxy.URL, "NO_PROXY=", "no_proxy=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	select {
	case got := <-asked:
		t.Errorf("a proxy was asked, with %q", got)
	default:
	}
}

func TestPlaintextWarning(t *testing.T) {
	for base, want := range map[string]bool{"http://seigo.example:7700": true, "HTTP://10.0.0.5": true, "https://seigo.example": false,
		"http://127.0.0.1:7700": false, "http://[::1]:7700": false, "http://localhost:7700": false} {
		var out bytes.Buffer
		if warnPlaintext(base, &out); strings.Contains(out.String(), "not encrypted") != want {
			t.Errorf("%s: %q", base, out.String())
		}
	}
	var out bytes.Buffer
	if warnPlaintext("http://user:hunter2@seigo.example", &out); strings.Contains(out.String(), "hunter2") {
		t.Error("the warning shows a password")
	}
}

// --- seigo doctor --remote ---

func TestDoctorRemote(t *testing.T) {
	t.Chdir(t.TempDir())
	answer, status := "", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/remote-profile" || r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("%s %v", r.URL, r.Header)
		}
		w.WriteHeader(status)
		fmt.Fprint(w, answer)
	}))
	t.Setenv("SEIGO_TOKEN", "tok")
	check := func(want int, text string) {
		t.Helper()
		var out bytes.Buffer
		if got := doctorRemote(srv.URL, &out); got != want || !strings.Contains(out.String(), text) {
			t.Errorf("exit %d, want %d with %q:\n%s", got, want, text, out.String())
		}
	}
	answer = `{"ok":true,"checks":[{"name":"authentication","ok":true,"detail":"x"}]}`
	check(0, "Overall: READY")
	answer = `{"ok":true,"checks":[{"name":"authentication","ok":true},{"name":"shell actions","ok":false,"detail":"on"}]}`
	check(1, "FAIL  shell actions: on")
	for _, empty := range []string{`{}`, `{"ok":true,"checks":[]}`, `nonsense`} {
		answer = empty
		check(1, "NOT READY")
	}
	status = 403
	check(1, "operator's token")
	srv.Close()
	if err := os.WriteFile("seigo.yaml", []byte("version: 1\ntargets:\n  pay: {base_url: https://pay.example}\nshadow:\n  apps:\n    app: {stewards: [s], api: [{target: pay, allow: [POST /x], max_calls: 1}]}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load("seigo.yaml"); err != nil {
		t.Fatal(err)
	}
	check(1, "FAIL  app app: target pay is exclusive")
}

// --- seigo verifier ---

func TestVerifierCommands(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{"SEIGO_DSN", "SEIGO_TOKEN", "SEIGO_AGENT_TOKEN", "SEIGO_OPERATOR_TOKEN"} {
		t.Setenv(name, "")
	}
	state := filepath.Join(dir, "server-state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, code := output(t, func() int { return cmdVerifier([]string{"keygen", "--key-file", "worker.key"}) })
	if code != 0 {
		t.Fatal("keygen")
	}
	key, err := readWorkerKey("worker.key")
	if err != nil || base64.StdEncoding.EncodeToString(key.Seed()) == pub {
		t.Fatalf("%v, or keygen printed the private key", err)
	}
	if _, code := output(t, func() int { return cmdVerifier([]string{"keygen", "--key-file", "worker.key"}) }); code != 1 {
		t.Error("keygen overwrote a key")
	}

	run := func(want int, args ...string) string {
		t.Helper()
		out, code := output(t, func() int { return cmdVerifier(args) })
		if code != want {
			t.Errorf("%v: exit %d, want %d", args, code, want)
		}
		return out
	}
	enroll := []string{"enroll", "--state", state, "--worker-id", "w", "--public-key"}
	run(1, "revoke", "--state", state, "--worker-id", "w")
	run(2, append(enroll, "short")...)
	run(1, append(enroll, pub, "--replaces", "4")...)
	if out := run(0, append(enroll, pub)...); !strings.HasSuffix(out, "--incarnation 1") {
		t.Errorf("%q", out)
	}
	run(1, append(enroll, pub)...) // does not say what it replaces
	if out := run(0, append(enroll, pub, "--replaces", "1")...); !strings.HasSuffix(out, "--incarnation 2") {
		t.Errorf("%q", out)
	}
	run(0, "revoke", "--state", state, "--worker-id", "w")
	st, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.GetWorkloadEnrollment(context.Background(), "verifier:w")
	_ = st.Close()
	raw, _ := base64.StdEncoding.DecodeString(pub)
	if err != nil || !ok || !row.Revoked || row.JKT != lease.KeyThumbprint(raw) {
		t.Errorf("%+v %v", row, err)
	}

	// serve must refuse before it listens. The address is taken, so one that
	// does not refuse ends with 1.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	authority := filepath.Join(dir, "authority.pub")
	pem, _ := os.ReadFile(filepath.Join(state, proof.PublicKeyFilename))
	if err := os.WriteFile(authority, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	serve := []string{"serve", "--worker-id", "w", "--incarnation", "1", "--key-file", "worker.key", "--authority-key", authority, "--listen", taken.Addr().String()}
	run(2, serve...)
	run(2, append(serve, "--sandbox", "nice", "--allow-unsandboxed")...)
	run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--allow-unsandboxed")...)
	run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--sandbox", "nice")...)
	run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--sandbox-group", "7")...)
	if runtime.GOOS != "linux" { // no relay into a container
		run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--postgres-dsn-env", "X")...)
	}
	run(2, append(serve, "--sandbox-profile", "docker")...)
	run(2, append(serve, "--sandbox-profile", "chroot")...)
	run(2, append(serve, "--sandbox", "nice", "--allow-files-exposed")...)
	run(2, append(serve, "--sandbox", "nice", "--allow-sockets-exposed")...)
	run(2, append(serve, "--sandbox", "nice", "--allow-no-limits")...)
	run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--allow-files-exposed")...)
	run(2, append(serve, "--sandbox", "nice", "--sandbox-read", "/usr")...)
	run(2, append(serve, "--sandbox-profile", "docker", "--sandbox-image", "i", "--sandbox-read", "/usr")...)
	run(2, append(serve, "--sandbox", "nice", "--sandbox-image", "i")...)
	run(2, append(serve, "--sandbox", "nice", "--listen", "0.0.0.0:0")...)
	run(2, append(serve, "--sandbox", "nice", "--listen", ":0")...)
	run(2, append(serve, "--sandbox", "nice", "--tls-cert", "x")...)
	run(2, append(serve, "--allow-unsandboxed", "--sandbox-group", "7")...)
	run(2, append(serve, "--sandbox", "nice", "--sandbox-group", "-1")...)
	run(2, append(serve, "--sandbox", "nice", "--state", state)...) // the server's signing key is here
	for _, name := range []string{"SEIGO_DSN", "SEIGO_TOKEN", "SEIGO_AGENT_TOKEN", "SEIGO_OPERATOR_TOKEN"} {
		t.Setenv(name, "x")
		run(2, append(serve, "--sandbox", "nice")...)
		t.Setenv(name, "")
	}
	if err := os.Chmod("worker.key", 0o644); err != nil {
		t.Fatal(err)
	}
	run(1, append(serve, "--sandbox", "nice")...)
}
