package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// The real program gets SIGTERM while one call is at a target that hangs. It ends
// by itself, in time, and the call is on record. A second signal ends it at once.
func TestServeStops(t *testing.T) {
	bin := buildSeigo(t)
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		<-release
	}))
	defer target.Close()
	defer close(release)
	yaml := "version: 1\ntargets:\n  slow:\n    base_url: " + target.URL + "\n    timeout: 60s\n    policy: {default: allow}\n"
	for name, c := range map[string]struct {
		drain   string
		signals int
		within  time.Duration
		state   string
	}{
		"one signal":  {"300ms", 1, 15 * time.Second, store.StateUncertain},
		"two signals": {"10m", 2, 10 * time.Second, store.StateDispatched},
	} {
		dir, addr := t.TempDir(), freeAddr(t)
		if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		said := &bytes.Buffer{}
		cmd := exec.Command(bin, "serve", "--listen", addr, "--state", filepath.Join(dir, "state"), "--insecure-local-dev", "--drain-timeout", c.drain)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, cleanEnv(), said, said
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		ended := make(chan error, 1)
		go func() { ended <- cmd.Wait() }()
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		up := false
		for end := time.Now().Add(20 * time.Second); !up && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if resp, err := http.Get("http://" + addr + "/v1/health"); err == nil {
				_ = resp.Body.Close()
				up = true
			}
		}
		go func() {
			if resp, err := http.Post("http://"+addr+"/proxy/slow/orders", "application/json", strings.NewReader(`{"n":1}`)); err == nil {
				_ = resp.Body.Close()
			}
		}()
		select {
		case <-arrived:
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-ended
			t.Fatalf("%s: the call did not reach the target:\n%s", name, said)
		}
		for i := range c.signals {
			if i > 0 {
				time.Sleep(500 * time.Millisecond) // the first one has to arrive
			}
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case err := <-ended:
			if (err == nil) != (c.signals == 1) {
				t.Errorf("%s: %v\n%s", name, err, said)
			}
		case <-time.After(c.within):
			_ = cmd.Process.Kill()
			<-ended
			t.Fatalf("%s: still there after %s:\n%s", name, c.within, said)
		}
		st, err := store.Open(filepath.Join(dir, "state"))
		if err != nil {
			t.Fatal(err)
		}
		runs, err := st.ListRuns(t.Context(), 10)
		_ = st.Close()
		if err != nil || len(runs) != 1 || runs[0].State != c.state {
			t.Errorf("%s: %+v, %v, want one run that is %s\n%s", name, runs, err, c.state, said)
		}
	}
	for _, bad := range []string{"-1s", "11m"} {
		cmd := exec.Command(bin, "serve", "--insecure-local-dev", "--drain-timeout", bad)
		cmd.Dir, cmd.Env = t.TempDir(), cleanEnv()
		if out, _ := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "drain-timeout") {
			t.Errorf("--drain-timeout %s: exit %d, %s", bad, cmd.ProcessState.ExitCode(), out)
		}
	}
}
