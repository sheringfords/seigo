package shadow

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

func buildSeigo(t *testing.T) string {
	t.Helper()
	if built := os.Getenv("SEIGO_TEST_PROGRAM"); built != "" { // where a test must start no compiler
		return built
	}
	seigo := filepath.Join(t.TempDir(), "seigo")
	cmd := exec.Command("go", "build", "-o", seigo, "../../cmd/seigo")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0") // a container has no libraries for it
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return seigo
}

// linkedProfile uses the real helper with the model of docker.
func linkedProfile(t *testing.T) *SandboxProfile {
	t.Helper()
	p, err := NewSandboxProfile(SandboxDocker, "tests:1", runtime.GOOS, 1001, 1001)
	if err != nil {
		t.Fatal(err)
	}
	p.linker = buildSeigo(t)
	return p
}

// A server in Perl, which the postgres image has.
const perlApp = `use IO::Socket::INET; $| = 1;
my $s = IO::Socket::INET->new(LocalAddr => ADDR, Listen => 5, ReuseAddr => 1) or die "$@";
REPORT;
while (my $c = $s->accept) { while (<$c>) { last if /^\r?\n$/ }
  print $c "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 7\r\n\r\n{\"a\":1}"; close $c; LATER }`

func perl(addr, report, later string) []string {
	return []string{"perl", "-e", strings.NewReplacer("ADDR", addr, "REPORT", report, "LATER", later).Replace(perlApp)}
}

const told, reported = `$ENV{SEIGO_SHADOW_ADDR}`, `open(F, ">", $ENV{SEIGO_SHADOW_ADDR_FILE}); print F "127.0.0.1:" . $s->sockport . "\n"; close F`

func getItem(id, body string) TrafficItem {
	return TrafficItem{ID: id, Exchange: Exchange{Kind: "http", Method: "GET", Path: "/", Expect: Expect{Status: 200, ContentType: "application/json", Body: []byte(body)}}}
}

// linkedJobs replays traffic to candidates in the sandbox, and reaches a
// PostgreSQL server if the test has one.
func linkedJobs(t *testing.T, p *SandboxProfile, dir string) {
	t.Helper()
	replay := func(command []string, items ...TrafficItem) (*ReplayReport, string, error) {
		work, err := os.MkdirTemp(dir, "w")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(work)
		work = filepath.Join(work, "replay")
		if err := os.Mkdir(work, 0o700); err != nil {
			t.Fatal(err)
		}
		out := &tail{}
		rep, err := replayJob{Items: items}.run(t.Context(), func(ctx context.Context) (*candidateServer, error) {
			return p.serve(ctx, command, work, nil, nil, out)
		})
		if left, _ := filepath.Glob(filepath.Join(filepath.Dir(work), "l*")); len(left) > 0 {
			t.Errorf("sockets left: %v", left)
		}
		return rep, out.text(), err
	}
	for name, command := range map[string][]string{
		"the address it was told": perl(told, "", ""),
		"an address of its own":   perl(`"127.0.0.1:0"`, reported, ""),
	} {
		rep, out, err := replay(command, getItem("1", `{"a":1}`), getItem("2", `{"a":2}`), getItem("3", `{"a":1}`))
		if err != nil || rep.Total != 3 || rep.Passed != 2 || len(rep.Regressions) != 1 || rep.Regressions[0].ID != "2" {
			t.Errorf("%s: %+v, %v\n%s", name, rep, err, out)
		}
	}
	if rep, _, err := replay([]string{"sh", "-c", "exit 3"}, getItem("1", `{"a":1}`)); !errors.Is(err, errNotServing) || !candidateFailed(err) || errors.Is(err, errSandbox) {
		t.Errorf("a candidate that does not serve: %+v, %v", rep, err)
	}
	if admin := os.Getenv("SEIGO_SHADOW_PG_DSN"); admin != "" { // psql is in the image, or on the machine
		work := filepath.Join(shortDir(t), "command")
		if err := os.Mkdir(work, 0o700); err != nil {
			t.Fatal(err)
		}
		link, err := newDatabaseLink(admin)
		if err != nil {
			t.Fatal(err)
		}
		out := &tail{}
		psql := "psql"
		if bin := os.Getenv("SEIGO_SHADOW_PG_BIN"); bin != "" {
			psql = filepath.Join(bin, "psql")
		}
		code, err := p.run(t.Context(), []string{"sh", "-c", `test "$(` + psql + ` "$SEIGO_SHADOW_DATABASE" -Atc 'SELECT 6*7')" = 42 && ! ` + psql + ` "$(echo "$SEIGO_SHADOW_DATABASE" | sed 's,/postgres?,/template1?,')" -c 'SELECT 1'`}, work, nil, link, out)
		if err != nil || code != 0 || !strings.Contains(out.text(), "only the login") {
			t.Errorf("a PostgreSQL server: %d, %v\n%s", code, err, out.text())
		}
	}
	// It may answer only with what is its own: not with an address outside.
	if rep, _, err := replay([]string{"sh", "-c", `echo 192.0.2.1:80 > "$SEIGO_SHADOW_ADDR_FILE"; sleep 1`}, getItem("1", `{"a":1}`)); !errors.Is(err, errNotServing) {
		t.Errorf("an address outside: %+v, %v", rep, err)
	}
}

// The helper is real here, and the container is a model: this shows the way
// through the relays, not what Docker enforces.
func TestReplayInTheProfile(t *testing.T) {
	log := fakeDocker(t, "exit 0")
	p, dir := linkedProfile(t), shortDir(t)
	if err := p.Check(t.Context(), dir); err != nil || p.Linked() != nil {
		t.Fatal(err, p.Linked())
	}
	linkedJobs(t, p, dir)
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(raw)) {
		if strings.HasPrefix(line, "run") && !strings.Contains(line, "--network=none") {
			t.Errorf("a container with a network: %s", line)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) > 0 {
		t.Errorf("left: %v", left)
	}
}

// A relay that does not start costs the replay, not the profile.
func TestProfileWithoutRelay(t *testing.T) {
	fakeDocker(t, "exit 0")
	p, err := NewSandboxProfile(SandboxDocker, "tests:1", runtime.GOOS, 1001, 1001)
	if err != nil {
		t.Fatal(err)
	}
	p.linker = "/bin/false"
	if _, err := os.Stat(p.linker); err != nil {
		p.linker = "/usr/bin/false"
	}
	if err := p.Check(t.Context(), shortDir(t)); err != nil {
		t.Fatal(err)
	}
	if err := p.Linked(); err == nil || !strings.Contains(err.Error(), "does not start") {
		t.Errorf("%v", err)
	}
	if _, err := p.run(t.Context(), []string{"true"}, t.TempDir(), nil, &databaseLink{}, &tail{}); !errors.Is(err, errSandbox) {
		t.Errorf("a command ran without its database: %v", err)
	}
	if err := p.UseLinkHelper("seigo"); err == nil {
		t.Error("a program that is not there was accepted")
	}
	if CheckLinkHelper("/bin/sh") == nil {
		t.Error("a program that needs this machine's libraries was accepted")
	}
	if _, err := newRelay(t.Context(), filepath.Join(t.TempDir(), strings.Repeat("d", maxSocketPath)), nil); err == nil || !strings.Contains(err.Error(), "--work-dir") {
		t.Errorf("%v", err)
	}
	for _, args := range [][]string{nil, {"--", "true"}, {"db=rel", "--", "true"}, {"x=/s", "--", "true"}, {"db=/s", "true"}, {"db=/nothing/here", "--", "true"}} {
		if _, err := LinkSandbox(args); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

func TestLinkedArgv(t *testing.T) {
	links := []string{"db=/j/l/db"}
	docker := &SandboxProfile{runtime: SandboxDocker, image: "tests:1", linker: "/opt/seigo", uid: 1, gid: 1}
	got := strings.Join(docker.argv("n", "/j/w", []string{"/j/l"}, nil, links, []string{"sh", "x"}), " ")
	if !strings.Contains(got, "--network=none") || !strings.Contains(got, "--mount=type=bind,source=/opt/seigo,target=/seigo-link,readonly --workdir=/j/w") ||
		!strings.HasSuffix(got, "--entrypoint=/seigo-link tests:1 verifier sandbox-link db=/j/l/db -- sh x") {
		t.Error(got)
	}
	unshare := &SandboxProfile{runtime: SandboxUnshare, linker: "/opt/seigo", helper: []string{"h"}}
	got = strings.Join(unshare.argv("n", "/j/w", []string{"/j/l"}, nil, links, []string{"sh", "x"}), " ")
	if !strings.HasSuffix(got, "h loopback unlimited rw=/j/w rw=/j/l ro=/opt/seigo -- /opt/seigo verifier sandbox-link db=/j/l/db -- sh x") {
		t.Error(got)
	}
}

func startupPacket(code uint32, params string) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(8+len(params)))
	return append(binary.BigEndian.AppendUint32(b, code), params...)
}

// The worker's PostgreSQL server may trust whoever connects from its host. The
// relay lets a candidate be nobody but the login of its own copy.
func TestDatabaseLinkAllowsOneLogin(t *testing.T) {
	d, err := newDatabaseLink("postgres://copy:pw@db.internal:6000/copy?sslmode=verify-full&sslrootcert=system&application_name=x&options=-W%2030&post_auth_delay=9")
	if err != nil {
		t.Fatal(err)
	}
	if u, err := url.Parse(d.dsn); err != nil || u.Host != linkDatabaseAddr || u.RawQuery != "application_name=x&sslmode=disable" || u.User.String() != "copy:pw" || u.Path != "/copy" {
		t.Errorf("%s, %v", d.dsn, err)
	}
	const v3 = 3 << 16
	good := "user\x00copy\x00database\x00copy\x00\x00"
	for _, c := range []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"its login", startupPacket(v3, good), true},
		{"after asking for SSL and GSS", append(append(startupPacket(pgSSL, ""), startupPacket(pgGSS, "")...), startupPacket(v3, good)...), true},
		{"settings", startupPacket(v3, "user\x00copy\x00database\x00copy\x00TimeZone\x00UTC\x00_pq_.x\x001\x00\x00"), true},
		{"to cancel", startupPacket(pgCancel, "12345678"), false},
		{"to cancel after asking for SSL", append(startupPacket(pgSSL, ""), startupPacket(pgCancel, "12345678")...), false},
		{"options", startupPacket(v3, "user\x00copy\x00database\x00copy\x00options\x00-W 2000\x00\x00"), false},
		{"a delay after the login", startupPacket(v3, "user\x00copy\x00database\x00copy\x00post_auth_delay\x002000\x00\x00"), false},
		{"another login", startupPacket(v3, "user\x00postgres\x00database\x00copy\x00\x00"), false},
		{"another database", startupPacket(v3, "user\x00copy\x00database\x00postgres\x00\x00"), false},
		{"no login", startupPacket(v3, "database\x00copy\x00\x00"), false},
		{"two logins, the right one last", startupPacket(v3, "user\x00postgres\x00database\x00copy\x00user\x00copy\x00\x00"), false},
		{"two logins", startupPacket(v3, "user\x00copy\x00database\x00copy\x00user\x00postgres\x00\x00"), false},
		{"replication", startupPacket(v3, "user\x00copy\x00database\x00copy\x00replication\x00database\x00\x00"), false},
		{"something after the end", startupPacket(v3, good+"user\x00postgres\x00\x00"), false},
		{"no end", startupPacket(v3, "user\x00copy\x00database\x00copy\x00"), false},
		{"an old protocol", startupPacket(2<<16, good), false},
		{"too long", append(binary.BigEndian.AppendUint32(nil, 1<<30), "GET "...), false},
	} {
		a, b := net.Pipe()
		go func() { _, _ = a.Write(c.in) }()
		go func() { _, _ = io.Copy(io.Discard, a) }()
		if first, err := d.startup(b); (err == nil) != c.ok || c.ok && !strings.HasSuffix(string(c.in), string(first)) {
			t.Errorf("%s: %q, %v", c.name, first, err)
		}
		_, _ = a.Close(), b.Close()
	}
}

// Connections that open and close one after the other do not flood the server,
// and what is refused does not reach it.
func TestDatabaseLinkPacesConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var reached atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			_ = c.Close()
		}
	}()
	d, err := newDatabaseLink("postgres://copy:pw@" + l.Addr().String() + "/copy?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	connect := func(ctx context.Context, packet []byte) {
		t.Helper()
		a, b := net.Pipe()
		go func() { d.serve(ctx, b); _ = b.Close() }()
		if _, err := a.Write(packet); err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(a)
	}
	login := startupPacket(3<<16, "user\x00copy\x00database\x00copy\x00\x00")
	connect(t.Context(), startupPacket(pgCancel, "12345678"))
	connect(t.Context(), startupPacket(3<<16, "user\x00copy\x00database\x00copy\x00options\x00-W 9\x00\x00"))
	start := time.Now()
	for range maxDialBurst + 10 {
		connect(t.Context(), login)
	}
	if all := time.Since(start); all < 9*dialInterval {
		t.Errorf("%d connections in %v", maxDialBurst+10, all)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	connect(ended, login)
	if n := reached.Load(); n != maxDialBurst+10 {
		t.Errorf("%d connections reached the server, want %d", n, maxDialBurst+10)
	}
}

// The relay speaks TLS to the server when the worker's address asks for it,
// and does not go on without it.
func TestDatabaseLinkUsesTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	about := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, about, about, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}
	for answer, ok := range map[string]bool{"S": true, "N": false} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		got := make(chan string, 1)
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.ReadFull(c, make([]byte, 8))
			_, _ = c.Write([]byte(answer))
			if answer == "S" {
				c = tls.Server(c, conf)
			}
			b := make([]byte, 4096)
			n, _ := c.Read(b)
			got <- string(b[:n])
			_, _ = c.Write([]byte("hello"))
		}()
		d, err := newDatabaseLink("postgres://copy:pw@" + l.Addr().String() + "/copy?sslmode=require")
		if err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		go func() { d.serve(t.Context(), b); _ = b.Close() }()
		packet := startupPacket(3<<16, "user\x00copy\x00database\x00copy\x00\x00")
		if _, err := a.Write(packet); err != nil {
			t.Fatal(err)
		}
		said, _ := io.ReadAll(a)
		if sent := <-got; (sent == string(packet)) != ok || (string(said) == "hello") != ok {
			t.Errorf("answer %s: the server got %q, the candidate %q", answer, sent, said)
		}
	}
}

// A verification command in a sandbox profile uses its copy on the worker's
// PostgreSQL server, and nothing else there.
func TestShadowSandboxPostgres(t *testing.T) {
	admin, bin := os.Getenv("SEIGO_SHADOW_PG_DSN"), os.Getenv("SEIGO_SHADOW_PG_BIN")
	if admin == "" {
		t.Skip("SEIGO_SHADOW_PG_DSN is not set")
	}
	ctx := t.Context()
	root, err := openConn(ctx, "postgres", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer root.close()
	exec := func(q string) {
		t.Helper()
		if err := root.exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("DROP DATABASE IF EXISTS linked WITH (FORCE)")
	exec("CREATE DATABASE linked")
	t.Cleanup(func() { _ = root.exec(context.Background(), "DROP DATABASE IF EXISTS linked WITH (FORCE)") })
	open, err := root.strings(ctx, "SELECT quote_ident(datname) FROM pg_database WHERE datallowconn")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range open {
		exec("REVOKE CONNECT ON DATABASE " + name + " FROM PUBLIC")
	}
	source := strings.Replace(admin, "/postgres?", "/linked?", 1)
	c, err := openConn(ctx, "postgres", source)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.exec(ctx, "CREATE TABLE t AS SELECT 7 AS n"); err != nil {
		t.Fatal(err)
	}
	c.close()

	fakeDocker(t, "exit 0")
	j := newJobs(t, 0)
	j.k.init()
	j.k.Profile = linkedProfile(t)
	t.Setenv("LINKED_DSN", source)
	j.k.Postgres = &config.ShadowDatabase{Driver: "postgres", DSNEnv: "LINKED_DSN", PGBinDir: bin}
	run := func(script string, replay *replayJob) *Attestation {
		t.Helper()
		dir, err := os.MkdirTemp(j.k.Dir, "seigo-worker-*")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		file := j.k.file(dir, "database")
		if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := (dbAccess{Driver: "postgres", Database: source}).export(ctx, bin, file); err != nil {
			t.Fatal(err)
		}
		a, err := j.k.run(ctx, &workOrder{Schema: orderSchema, Driver: "postgres", Database: &blob{}, Command: []string{"sh", "-c", script}, TimeoutMS: 20000, Replay: replay}, dir)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	psql := filepath.Join(bin, "psql")
	for script, want := range map[string]int{
		`test "$(` + psql + ` "$SEIGO_SHADOW_DATABASE" -Atc 'SELECT n FROM t')" = 7`: 0,
		// The server's superuser, with the right password.
		psql + ` "` + strings.Replace(admin, hostOf(t, admin), linkDatabaseAddr, 1) + `" -Atc 'SELECT 1' 2>&1 | grep -q 'only the login' && exit 9`: 9,
	} {
		if a := run(script, nil); a.ExitCode == nil || *a.ExitCode != want || len(a.Failures) > 0 {
			t.Errorf("%s: %+v", script, a)
		}
	}
	// The replayed app reads the copy as well.
	app := perl(told, `die "no copy" unless `+"`"+strings.ReplaceAll(psql, "@", `\@`)+` "$ENV{SEIGO_SHADOW_DATABASE}" -Atc "SELECT n FROM t"`+"`"+` == 7`, "")
	a := run("exit 0", &replayJob{Items: []TrafficItem{getItem("1", `{"a":1}`)}, Config: config.ShadowReplay{ServeCommand: app}})
	if a.Replay == nil || a.Replay.Passed != 1 || len(a.Failures) > 0 {
		t.Errorf("%+v %+v", a, a.Replay)
	}
	if left, err := root.strings(ctx, "SELECT rolname FROM pg_roles WHERE rolname LIKE 'seigo_worker_%'"); err != nil || len(left) > 0 {
		t.Errorf("left: %v, %v", left, err)
	}
}

func hostOf(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}
