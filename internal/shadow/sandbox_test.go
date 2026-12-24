package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
		SandboxUnshare: {"", "unshare --user --map-current-user --pid --fork --kill-child --mount-proc --net --ipc -- python3 -m unittest"},
	} {
		p, err := NewSandboxProfile(name, c.image, "linux", 1001, 1002)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(p.argv("n", "/j/command", []string{"/j/db"}, env, []string{"python3", "-m", "unittest"}), " ")
		if got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
		if p.FilesExposed() != (name == SandboxUnshare) {
			t.Errorf("%s: files exposed: %v", name, p.FilesExposed())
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
  case "$1" in --entrypoint=*) entry="${1#--entrypoint=}";; esac
  shift
done
shift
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
		_, err = p.run(ctx, []string{"sleep", "30"}, t.TempDir(), nil, &tail{})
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

// What needs a network is refused before anything runs.
func TestSandboxProfileRefusesReplayAndPostgres(t *testing.T) {
	log := fakeDocker(t, "exit 0")
	j := profileJobs(t)
	j.k.init()
	j.k.Postgres = &config.ShadowDatabase{Driver: "postgres"}
	for name, change := range map[string]func(*workOrder){
		"replay":   func(o *workOrder) { o.Replay = &replayJob{} },
		"postgres": func(o *workOrder) { o.Driver = "postgres" },
	} {
		o := workOrder{Schema: orderSchema, WorkerID: "w", Command: []string{"true"}, TimeoutMS: 1000, Nonce: randomHex(16), Expires: time.Now().UTC().Add(orderValidity)}
		change(&o)
		o.Signature = signWith(j.key, o.digest())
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
	if err := p.Check(t.Context(), j.k.Dir); err != nil {
		t.Fatal(err)
	}
	j.k.Profile = p
	want := func(what, script string, code int) {
		t.Helper()
		if a := j.run(script); a.ExitCode == nil || *a.ExitCode != code {
			t.Errorf("%s: %+v", what, a)
		}
	}
	want("the exit code", "exit 4", 4)
	want("the files", "test -x tool.sh && echo x > new && cat new", 0)
	want("no route out", "test $(cat /proc/net/route | wc -l) -le 1", 0) // the header
	want("no process of the host", "test $(ls -d /proc/[0-9]* | wc -l) -lt 10", 0)
	if !p.FilesExposed() {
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
	if _, err := p.run(ctx, []string{"sh", "-c", "sleep 6; echo x > late"}, marker, nil, &tail{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	time.Sleep(5 * time.Second)
	if _, err := os.Stat(filepath.Join(marker, "late")); err == nil {
		t.Error("the command went on after it was killed")
	}
	_ = os.RemoveAll(marker)
}
