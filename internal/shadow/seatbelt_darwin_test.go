package shadow

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The seatbelt profile, with the sandbox of this macOS.
func TestSeatbeltProfileLive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a profile does not run as root")
	}
	if out, err := exec.Command(seatbeltProgram, "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput(); err != nil {
		t.Skipf("this process may not use the sandbox, perhaps because it is in one: %v %s", err, out)
	}
	p, err := NewSandboxProfile(SandboxSeatbelt, "", runtime.GOOS, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	if p.UseNamespaceHelper(NetworkLoopback, "x") == nil || p.UseLinkHelper("/x") == nil || p.Linked() == nil {
		t.Error("the profile promises a network")
	}
	secrets, tools := shortDir(t), t.TempDir()
	key := filepath.Join(secrets, "worker.key")
	for _, file := range []string{key, filepath.Join(tools, "tool")} {
		if err := os.WriteFile(file, []byte("#!/bin/sh\necho works\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.AllowRead(tools); err != nil {
		t.Fatal(err)
	}
	p.Secrets = []string{key}
	j := newJobs(t, 0)
	if err := p.Check(t.Context(), j.k.Dir); err != nil {
		t.Fatal(err)
	}
	j.k.Profile = p
	want := func(what, script string, code int) {
		t.Helper()
		a := j.run(script)
		if a.ExitCode == nil || *a.ExitCode != code {
			t.Errorf("%s: %+v, want exit %d", what, a, code)
		}
	}
	want("the exit code", "exit 4", 4)
	want("the files", "test -x tool.sh && echo x > new && cat new && mkdir a && mv new a/ && rm -r a", 0)
	want("a temporary directory of its own", `echo x > $TMPDIR/t && test "$HOME" = "$TMPDIR" && cat $HOME/t`, 0)
	want("a tool", tools+"/tool", 0)
	want("not to change a tool", "echo x >> "+tools+"/tool 2>/dev/null || exit 7", 7)
	want("not the worker's key", "cat "+key+" 2>/dev/null || exit 7", 7)
	want("not by a link", "ln -s "+key+" k && cat k 2>/dev/null || exit 7", 7)
	want("not by another name", "ln "+key+" k2 2>/dev/null; cat k2 2>/dev/null || exit 7", 7)
	want("no list of its directory", "ls "+secrets+" >/dev/null 2>&1 || exit 7", 7)
	want("not to write", "sh -c 'echo x >> "+key+"' 2>/dev/null || exit 7", 7)
	want("not to add to the machine", "touch /tmp/seigo-escape 2>/dev/null || exit 7", 7)
	want("no signal to the worker", "kill -0 "+strconv.Itoa(os.Getpid())+" 2>/dev/null || exit 7", 7)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sock := filepath.Join(secrets, "s")
	u, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	for what, family := range map[string]string{"the host's loopback": "AF_INET, SOCK_STREAM, 0); connect(S, pack_sockaddr_in(" + port + `, inet_aton("127.0.0.1")))`,
		"a Unix socket": `AF_UNIX, SOCK_STREAM, 0); connect(S, pack_sockaddr_un("` + sock + `"))`} {
		script := "use Socket; socket(S, " + family + " or exit 7;"
		if out, err := exec.Command("perl", "-e", script).CombinedOutput(); err != nil {
			t.Fatalf("control: %s: %v %s", what, err, out)
		}
		want(what, "perl -e '"+script+"'", 7)
	}

	fd := inherited(t)
	if err := KeepFilesHere(); err != nil { // as the worker does when it starts
		t.Fatal(err)
	}
	want("no inherited file", "cat /dev/fd/"+strconv.Itoa(fd)+" 2>/dev/null || exit 7", 7)

	open := *p
	open.readable = []string{secrets}
	if err := open.Check(t.Context(), j.k.Dir); err == nil || !strings.Contains(err.Error(), "could read") {
		t.Errorf("a readable key was accepted: %v", err)
	}
}
