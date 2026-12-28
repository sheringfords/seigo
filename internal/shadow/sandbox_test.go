package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

func TestSandboxProfileArgv(t *testing.T) {
	env := []string{"SEIGO_SHADOW_DATABASE", "SEIGO_SHADOW_DB_DRIVER"}
	for name, c := range map[string]struct{ image, want string }{
		SandboxDocker: {"tests:1", "docker run --rm --name=n --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges --read-only " +
			"--tmpfs=/tmp:rw,nosuid,nodev,size=64m --pids-limit=256 --memory=512m --memory-swap=512m --log-driver=none --user=1001:1002 " +
			"--mount=type=bind,source=/j/command,target=/j/command --mount=type=bind,source=/j/db,target=/j/db --workdir=/j/command " +
			"--env=HOME=/tmp --env=SEIGO_SHADOW_DATABASE --env=SEIGO_SHADOW_DB_DRIVER --entrypoint=python3 tests:1 -m unittest"},
		SandboxPodman: {"tests:1", "podman run --rm --name=n --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges --read-only " +
			"--tmpfs=/tmp:rw,nosuid,nodev,size=64m --pids-limit=256 --memory=512m --memory-swap=512m --log-driver=none --userns=keep-id --user=1001:1002 " +
			"--mount=type=bind,source=/j/command,target=/j/command --mount=type=bind,source=/j/db,target=/j/db --workdir=/j/command " +
			"--env=HOME=/tmp --env=SEIGO_SHADOW_DATABASE --env=SEIGO_SHADOW_DB_DRIVER --entrypoint=python3 tests:1 -m unittest"},
		SandboxUnshare: {"", "/bin/seigo verifier sandbox-start none unlimited rw=/j/command rw=/j/db -- python3 -m unittest"},
	} {
		p, err := NewSandboxProfile(name, c.image, "linux", 1001, 1002)
		if err != nil {
			t.Fatal(err)
		}
		if name == SandboxUnshare {
			if err := p.UseNamespaceHelper(NetworkNone, "/bin/seigo", "verifier", "sandbox-start"); err != nil {
				t.Fatal(err)
			}
		} else if p.UseNamespaceHelper(NetworkLoopback, "x") == nil {
			t.Errorf("%s took a network setting that it ignores", name)
		}
		got := strings.Join(p.argv("n", "/j/command", []string{"/j/db"}, env, nil, []string{"python3", "-m", "unittest"}), " ")
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}

func TestUnshareLoopbackArgv(t *testing.T) {
	p, err := NewSandboxProfile(SandboxUnshare, "", "linux", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(t.Context(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "helper") {
		t.Errorf("a profile that cannot check its network started: %v", err)
	}
	if p.UseNamespaceHelper("host", "h") == nil || p.UseNamespaceHelper(NetworkNone) == nil {
		t.Error("an unknown network or a missing helper was accepted")
	}
	if err := p.UseNamespaceHelper(NetworkLoopback, "h"); err != nil {
		t.Fatal(err)
	}
	tools := t.TempDir()
	if err := p.AllowRead(tools); err != nil || p.AllowRead("tools") == nil || p.AllowRead(tools+"/none") == nil {
		t.Errorf("directories to read: %v", err)
	}
	for limits, c := range map[string]*cgroups{"unlimited": nil, "cgroup=/cg/unit/n": {dir: "/cg/unit"}} {
		p.limits = c
		want := "h loopback " + limits + " rw=/j/w rw=/j/db ro=" + tools + " -- true"
		if got := strings.Join(p.argv("n", "/j/w", []string{"/j/db"}, nil, nil, []string{"true"}), " "); got != want {
			t.Errorf("got %s", got)
		}
		if p.Limited() != (c != nil) || strings.Contains(p.Isolation(), "--allow-no-limits") != (c == nil) {
			t.Errorf("%s: limited: %v, %s", limits, p.Limited(), p.Isolation())
		}
	}
}

// The profile says which barriers this machine has.
func TestIsolationSaysWhatTheKernelDoes(t *testing.T) {
	for abi, says := range map[int]string{0: "no Landlock", 4: "Landlock ABI 4"} {
		if said := (&SandboxProfile{runtime: SandboxUnshare, landlock: abi}).Isolation(); !strings.Contains(said, says) {
			t.Errorf("ABI %d: %s", abi, said)
		}
	}
	if p := (&SandboxProfile{runtime: SandboxDocker}); !p.Limited() || strings.Contains(p.Isolation(), "no limits") {
		t.Error("a container has limits")
	}
	if p := (&SandboxProfile{runtime: SandboxSeatbelt}); p.Limited() || !strings.Contains(p.Isolation(), "no limits") || p.UseLimits() == nil {
		t.Error("macOS has no limits")
	}
}

// The helper runs nothing unless it is where it should be.
func TestInitSandboxFailsClosed(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	for _, args := range [][]string{nil, {"none"}, {"none", "--"}, {"host", "--", "touch", marker}, {"none", "touch", marker}, {"none", "--", "touch", marker},
		{"none", "unlimited", "--", "touch", marker}, {"loopback", "unlimited", "--", "touch", marker}, {"none", "unlimited", "rw=/", "--", "touch", marker}} {
		if err := InitSandbox(args); err == nil {
			t.Errorf("%q was accepted outside a sandbox", args)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the command ran")
	}
	// What it cannot read must not mean "without limits" or "every file".
	for _, args := range []string{"none -- true", "none open -- true", "none unlimited rw=rel -- true", "none unlimited /j -- true", "none unlimited x=/j -- true",
		"none rw=/j -- true", "none cgroup= -- true", "none cgroup=rel -- true", "none unlimited rw=/j/../k -- true", "none unlimited rw=/j --", "none unlimited rw=/j", "host unlimited -- true"} {
		if _, err := parseSandboxArgs(strings.Fields(args)); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
	a, err := parseSandboxArgs(strings.Fields("none cgroup=/cg/x rw=/j ro=/a=b rw=/k -- sh -- x"))
	if err != nil || a.loopback || a.cgroup != "/cg/x" || strings.Join(a.command, " ") != "sh -- x" ||
		strings.Join(a.write, " ") != "/j /k" || strings.Join(a.read, " ") != "/a=b" {
		t.Errorf("%+v %v", a, err)
	}
	if a, err := parseSandboxArgs(strings.Fields("loopback unlimited -- true")); err != nil || !a.loopback || a.cgroup != "" {
		t.Errorf("%+v %v", a, err)
	}
	lo, tun, eth := net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, net.Interface{Name: "tunl0"}, net.Interface{Name: "eth0", Flags: net.FlagUp}
	loDown := net.Interface{Name: "lo", Flags: net.FlagLoopback}
	for _, c := range []struct {
		all      []net.Interface
		loopback bool
		ok       bool
	}{
		{[]net.Interface{loDown, tun}, false, true}, {[]net.Interface{lo, tun}, true, true}, {nil, false, true},
		{[]net.Interface{lo}, false, false}, {[]net.Interface{loDown}, true, false}, {nil, true, false},
		{[]net.Interface{lo, eth}, true, false}, {[]net.Interface{loDown, eth}, false, false},
	} {
		if err := checkInterfaces(c.all, c.loopback); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestSandboxProfileRefusals(t *testing.T) {
	for _, c := range []struct {
		runtime, image, goos string
		uid, gid             int
		want                 string
	}{
		{"", "", "linux", 1, 1, "unknown sandbox profile"},
		{"Docker", "i", "linux", 1, 1, "unknown sandbox profile"},
		{"docker --privileged", "i", "linux", 1, 1, "unknown sandbox profile"},
		{"docker", "", "linux", 1, 1, "image"},
		{"docker", "--privileged", "linux", 1, 1, "image"},
		{"podman", "a b", "linux", 1, 1, "image"},
		{"docker", "i", "linux", 0, 0, "root"},
		{"docker", "i", "linux", 1, 0, "root"},
		{"unshare", "i", "linux", 1, 1, "not an image"},
		{"unshare", "", "darwin", 1, 1, "Linux"},
		{"unshare", "", "linux", 0, 0, "root"},
		{"seatbelt", "i", "darwin", 1, 1, "not an image"},
		{"seatbelt", "", "linux", 1, 1, "macOS"},
		{"seatbelt", "", "darwin", 0, 0, "root"},
	} {
		if p, err := NewSandboxProfile(c.runtime, c.image, c.goos, c.uid, c.gid); p != nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// fakeDocker is a model of the docker program: it writes down how it is
// called and runs the command without isolating it. "rm" answers with rm.
func fakeDocker(t *testing.T, rm string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "log")
	script := `#!/bin/sh
echo "$@" >> ` + log + `
if [ "$1" = rm ]; then ` + rm + `; fi
shift
while [ "$1" != tests:1 ]; do
  case "$1" in
    --entrypoint=*) entry="${1#--entrypoint=}";;
    --mount=*,target=/seigo-link,readonly) link="${1#--mount=type=bind,source=}"; link="${link%%,*}";;
  esac
  shift
done
shift
[ "$entry" = /seigo-link ] && entry=$link
exec "$entry" "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return log
}

func profileJobs(t *testing.T) jobs {
	t.Helper()
	j := newJobs(t, 0)
	var err error
	if j.k.Profile, err = NewSandboxProfile(SandboxDocker, "tests:1", runtime.GOOS, 1001, 1001); err != nil {
		t.Fatal(err)
	}
	return j
}

// Every command goes through the profile, in a container with a name of its
// own that is removed afterwards.
func TestWorkerRunsCommandsInTheProfile(t *testing.T) {
	log := fakeDocker(t, `echo "Error: No such container: $3" >&2; exit 1`)
	j := profileJobs(t)
	if err := j.k.Profile.Check(t.Context(), j.k.Dir); err != nil {
		t.Fatal(err)
	}
	if a := j.run(`test -x tool.sh; exit 4`); a.ExitCode == nil || *a.ExitCode != 4 {
		t.Fatalf("%+v", a)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		for _, w := range strings.Fields(line) {
			if name := strings.TrimPrefix(w, "--name="); strings.HasPrefix(name, "seigo-verifier-") {
				seen[name]++
			}
		}
	}
	if len(seen) != 2 {
		t.Fatalf("containers: %v", seen)
	}
	for name, n := range seen {
		if n != 2 { // one run, one rm
			t.Errorf("%s is named %d times in\n%s", name, n, raw)
		}
	}
}

// A command that is out of time does not leave its container behind. If the
// container cannot be ended, there is no verdict.
func TestWorkerEndsTheContainer(t *testing.T) {
	for rm, wants := range map[string]error{"exit 0": nil, "echo daemon is gone >&2; exit 1": errSandbox} {
		log := fakeDocker(t, rm)
		p, err := NewSandboxProfile(SandboxDocker, "tests:1", runtime.GOOS, 1001, 1001)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		_, err = p.run(ctx, []string{"sleep", "30"}, t.TempDir(), nil, nil, &tail{})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errSandbox) != (wants != nil) {
			t.Errorf("rm %q: %v", rm, err)
		}
		if raw, _ := os.ReadFile(log); !strings.Contains(string(raw), "rm --force --volumes seigo-verifier-") {
			t.Errorf("no container was removed:\n%s", raw)
		}
	}
}

func TestSandboxProfileCheckFails(t *testing.T) {
	fakeDocker(t, "exit 0")
	p, err := NewSandboxProfile(SandboxDocker, "tests:1", runtime.GOOS, 1001, 1001)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Check(t.Context(), "/a,readonly"); err == nil {
		t.Error("a directory that changes the mount was accepted")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\n[ $1 = rm ] && exit 0\necho no such image; exit 125\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := p.Check(t.Context(), dir); err == nil || !strings.Contains(err.Error(), "no such image") {
		t.Errorf("%v", err)
	}
}

// Without a relay, what needs one is refused before anything runs.
func TestSandboxProfileRefusesReplayAndPostgres(t *testing.T) {
	log := fakeDocker(t, "exit 0")
	j := profileJobs(t)
	j.k.init()
	j.k.Postgres = &config.ShadowDatabase{Driver: "postgres"}
	for name, change := range map[string]func(*workOrder){
		"replay":   func(o *workOrder) { o.Replay = &replayJob{} },
		"postgres": func(o *workOrder) { o.Driver = "postgres" },
	} {
		o := workOrder{Schema: orderSchema, WorkerID: "w", Command: []string{"true"}, TimeoutMS: 1000, Nonce: testHex(16), Expires: time.Now().UTC().Add(orderValidity)}
		change(&o)
		o.Signature = signed(j.key, o)
		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		var body strings.Builder
		form := multipart.NewWriter(&body)
		if err := writeOrder(form, raw, nil); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", VerifierPath, strings.NewReader(body.String()))
		r.Header.Set("Content-Type", form.FormDataContentType())
		if _, status, err := j.k.handle(r); status != 422 || err == nil || !strings.Contains(err.Error(), "no network") {
			t.Errorf("%s: %d %v", name, status, err)
		}
	}
	if raw, _ := os.ReadFile(log); len(raw) > 0 {
		t.Errorf("something ran: %s", raw)
	}
}

// TestSandboxProfileLive uses the real runtime that SEIGO_TEST_SANDBOX names
// (docker, podman or unshare; a container needs SEIGO_TEST_SANDBOX_IMAGE with
// sh, sleep and cat). CI runs it with docker.
func TestSandboxProfileLive(t *testing.T) {
	name := os.Getenv("SEIGO_TEST_SANDBOX")
	if name == "" {
		t.Skip("set SEIGO_TEST_SANDBOX to use a real runtime")
	}
	j := newJobs(t, 0)
	p, err := NewSandboxProfile(name, os.Getenv("SEIGO_TEST_SANDBOX_IMAGE"), runtime.GOOS, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	loopback := os.Getenv("SEIGO_TEST_SANDBOX_NETWORK") == NetworkLoopback
	seigo := buildSeigo(t)
	if err := p.UseLinkHelper(seigo); err != nil {
		t.Fatal(err)
	}
	if name == SandboxUnshare {
		network := NetworkNone
		if loopback {
			network = NetworkLoopback
		}
		if err := p.UseNamespaceHelper(network, seigo, "verifier", "sandbox-start"); err != nil {
			t.Fatal(err)
		}
		// Python is wherever the machine has it.
		if python, err := exec.LookPath("python3"); err != nil {
			t.Fatal(err)
		} else if python, err = filepath.EvalSymlinks(python); err != nil {
			t.Fatal(err)
		} else if err := p.AllowRead(filepath.Dir(filepath.Dir(python))); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("SEIGO_TEST_SANDBOX_LANDLOCK") != "" && p.landlock == 0 {
			t.Fatal("this kernel has no Landlock")
		}
		if err := p.UseLimits(); err != nil && os.Getenv("SEIGO_TEST_SANDBOX_LIMITS") != "" {
			t.Fatal(err)
		}
	}
	// The worker's own files, where an operator would have them.
	secrets := t.TempDir()
	for _, name := range []string{"worker.key", "worker.key.chain"} {
		file := filepath.Join(secrets, name)
		if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		p.Secrets = append(p.Secrets, file)
	}
	tool := filepath.Join(shortDir(t), "tool") // it belongs to this user, so only the sandbox protects it
	if name == SandboxUnshare {
		if err := errors.Join(os.WriteFile(tool, []byte("#!/bin/sh\necho works\n"), 0o700), p.AllowRead(filepath.Dir(tool))); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Check(t.Context(), j.k.Dir); err != nil {
		t.Fatal(err)
	}
	j.k.Profile = p
	want := func(what, script string, code int) {
		t.Helper()
		a := j.run(script)
		got := -1
		if a.ExitCode != nil {
			got = *a.ExitCode
		}
		if a.ExitCode == nil || got != code {
			t.Errorf("%s: exit=%d want=%d output=%q err=%v", what, got, code, a.Output, a.Failures)
		}
	}
	if err := p.Linked(); err != nil {
		t.Fatal(err)
	}
	linkedJobs(t, p, j.k.Dir)
	want("the exit code", "exit 4", 4)
	want("the files", "test -x tool.sh && echo x > new && cat new", 0)
	want("no route out", "test $(cat /proc/net/route | wc -l) -le 1", 0) // the header
	want("no process of the host", "test $(ls -d /proc/[0-9]* | wc -l) -lt 10", 0)
	if name == SandboxUnshare {
		// A server on this host's loopback is the nearest thing to reach. The
		// worker itself can.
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
		_, port, _ := net.SplitHostPort(l.Addr().String())
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		connect := func(host, port string) string {
			return "python3 -c 'import socket; socket.create_connection((\"" + host + "\", " + port + "), 3)' 2>/dev/null"
		}
		want("the host's loopback", connect("127.0.0.1", port), 1)
		want("an address outside", connect("192.0.2.1", "80"), 1)
		want("no DNS", "python3 -c 'import socket; socket.getaddrinfo(\"example.com\", 80)' 2>/dev/null", 1)
		self := "python3 -c 'import socket; s = socket.create_server((\"127.0.0.1\", 0)); socket.create_connection(s.getsockname(), 3)' 2>/dev/null"
		if loopback {
			want("its own loopback", self, 0)
		} else {
			want("no loopback", self, 1)
		}
		want("no capability", "grep -q 'CapEff:.*0000000000000000' /proc/self/status && grep -q 'CapPrm:.*0000000000000000' /proc/self/status && grep -q 'CapAmb:.*0000000000000000' /proc/self/status", 0)
		want("no new privileges", "grep -q 'NoNewPrivs:.*1' /proc/self/status", 0)
		want("no way to change the network", "ip link add x type dummy 2>/dev/null || exit 7", 7)
		if n := reached.Load(); n > 1 {
			t.Errorf("the host was reached %d times", n-1)
		}
	}
	if name == SandboxUnshare {
		want("a tool", tool, 0)
		want("not to change a tool", "sh -c 'echo x >> "+tool+"' 2>/dev/null || exit 7", 7)
		want("not to add a tool", "touch "+tool+"2 2>/dev/null || exit 7", 7)
		liveNamespaces(t, p, want)
		key := p.Secrets[0]
		want("not the worker's key", "cat "+key+" 2>/dev/null || exit 7", 7)
		want("not its chain either", "cat "+p.Secrets[1]+" 2>/dev/null || exit 7", 7)
		want("not by a link", "ln -s "+key+" k && cat k 2>/dev/null || exit 7", 7)
		want("not by another name", "ln "+key+" k 2>/dev/null; cat k 2>/dev/null || exit 7", 7)
		want("not by the worker's process", "cat /proc/*/root"+key+" 2>/dev/null || exit 7", 7)
		want("no list of its directory", "ls "+secrets+" >/dev/null 2>&1 || exit 7", 7)
		want("not to write", "sh -c 'echo x >> "+key+"' 2>/dev/null || exit 7", 7)
		want("not to replace", "mv -f tool.sh "+key+" 2>/dev/null || exit 7", 7)
		want("not to remove", "rm "+key+" 2>/dev/null </dev/null || exit 7", 7)
		want("not to add to the machine", "touch /tmp/seigo-escape /var/tmp/seigo-escape 2>/dev/null; test ! -e /tmp/seigo-escape && test ! -e /var/tmp/seigo-escape", 0)
		want("a temporary directory of its own", "echo x > $TMPDIR/t && test \"$HOME\" = \"$TMPDIR\" && cat $HOME/t", 0)
		want("a directory of its own", "mkdir a b && echo x > a/f && mv a/f b/f && cat b/f && rm -r a b", 0)
		want("no other mounts", "mount -t tmpfs x . 2>/dev/null || exit 7", 7)
		if raw, err := os.ReadFile(key); err != nil || string(raw) != "secret" {
			t.Errorf("the key is now %q: %v", raw, err)
		}
		t.Log(p.Isolation())
		// Where the operator's choice of directories exposes the key, serve
		// must not start.
		open := *p
		open.readable = append(slices.Clone(p.readable), secrets)
		if err := open.Check(t.Context(), j.k.Dir); err == nil || !strings.Contains(err.Error(), "could read") {
			t.Errorf("a readable key was accepted: %v", err)
		}
	}
	if name != SandboxUnshare {
		want("no file of the host", "test ! -e "+t.TempDir(), 0)
		want("a read-only system", "touch /usr/x 2>/dev/null; test ! -e /usr/x", 0)
		want("no capability", "grep -q 'CapEff:.*0000000000000000' /proc/self/status", 0)
	}
	marker := filepath.Join(j.k.Dir, "late")
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := p.run(ctx, []string{"sh", "-c", "sleep 6; echo x > late"}, marker, nil, nil, &tail{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	time.Sleep(5 * time.Second)
	if _, err := os.Stat(filepath.Join(marker, "late")); err == nil {
		t.Error("the command went on after it was killed")
	}
	_ = os.RemoveAll(marker)
}

// liveNamespaces tries the ways out of the unshare profile's namespaces.
func liveNamespaces(t *testing.T, p *SandboxProfile, want func(what, script string, code int)) {
	t.Helper()
	python := func(code string) string { return "python3 -c '" + code + "' 2>/dev/null || exit 7" }

	// A socket with a path, in a directory that every user can open, and one with
	// an abstract name, which has no path and no permissions.
	sock := filepath.Join(shortDir(t), "s")
	abstract := "seigo-test-" + strconv.Itoa(os.Getpid())
	for _, addr := range []string{sock, "@" + abstract} {
		l, err := net.Listen("unix", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		c, err := net.Dial("unix", addr)
		if err != nil {
			t.Fatalf("control: %v", err)
		}
		_ = c.Close()
	}
	want("no Unix socket with a path", python(`import socket; socket.socket(socket.AF_UNIX).connect("`+sock+`")`), 7)
	want("no abstract Unix socket", python(`import socket; socket.socket(socket.AF_UNIX).connect("\0`+abstract+`")`), 7)
	want("its own Unix sockets", python(`import socket; s = socket.socket(socket.AF_UNIX); s.bind("u"); s.listen(); socket.socket(socket.AF_UNIX).connect("u")`), 0)

	// The worker was started with an open file. No command gets it.
	fd := inherited(t)
	want("no inherited file", "cat /dev/fd/"+strconv.Itoa(fd)+" 2>/dev/null || exit 7", 7)
	want("three open files", python(`import os; assert sorted(map(int, os.listdir("/proc/self/fd")))[:-1] == [0, 1, 2]`), 0)

	want("a root of its own", `test -z "$(ls -A / | grep -vxE "bin|sbin|lib|lib32|lib64|libx32|usr|nix|proc|sys|etc|dev|tmp|home|opt|run|var|root|`+firstDir(p, t)+`")" && test ! -e /old`, 0)
	want("a read-only root", "mkdir /x 2>/dev/null || exit 7", 7)
	want("a read-only system", "touch /usr/x 2>/dev/null || exit 7", 7)
	want("read-only devices", "rm -f /dev/null 2>/dev/null || exit 7", 7)
	want("working devices", "echo x > /dev/null && head -c 9 /dev/urandom >/dev/null", 0)
	want("a name that is not this machine's", `test "$(cat /proc/sys/kernel/hostname)" = localhost`, 0)

	want("a system call filter", "grep -q 'Seccomp:.*2' /proc/self/status", 0)
	want("no new user namespace", python("import os; os.unshare(os.CLONE_NEWUSER)"), 7)
	want("no socket to a host of this machine", python("import socket; socket.socket(40, socket.SOCK_STREAM)"), 7)
	want("no inheritable capability", "grep -q 'CapInh:.*0000000000000000' /proc/self/status", 0)

	if p.limits == nil {
		return
	}
	want("too much memory", "python3 -c 'x = bytearray(700 << 20)'", 137)
	want("enough memory", "python3 -c 'x = bytearray(100 << 20)'", 0)
	want("too many processes", python(`
import subprocess
try:
    all = [subprocess.Popen(["sleep", "9"]) for _ in range(300)]
except OSError:
    raise SystemExit(0)
raise SystemExit(1)`), 0)
	seen := make(chan string, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if files, _ := filepath.Glob(filepath.Join(p.limits.dir, "seigo-verifier-*", "cpu.max")); len(files) > 0 {
				if procs, _ := os.ReadFile(filepath.Join(filepath.Dir(files[0]), "cgroup.procs")); len(procs) > 0 {
					raw, _ := os.ReadFile(files[0])
					seen <- string(raw)
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		seen <- "nothing"
	}()
	want("a process that stays", "setsid sleep 60 & sleep 1", 0)
	if got := <-seen; got != "200000 100000\n" {
		t.Errorf("cpu.max is %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(p.limits.dir, "seigo-verifier-*")); len(left) > 0 {
		t.Errorf("cgroups left: %v", left)
	}
}

// firstDir is where the directories of this test begin.
func firstDir(p *SandboxProfile, t *testing.T) string {
	names := []string{strings.Split(t.TempDir(), "/")[1], strings.Split(p.linker, "/")[1]}
	for _, dir := range p.readable {
		names = append(names, strings.Split(dir, "/")[1])
	}
	return strings.Join(names, "|")
}
