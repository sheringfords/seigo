package main

// The runbooks of docs/operations.md, with the real program.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// site is one installation: a directory, a target and the seigo program.
type site struct {
	t      *testing.T
	bin    string
	dir    string
	world  *standIn
	url    string
	server *exec.Cmd
	ended  chan struct{} // closed when server has ended
	lose   atomic.Bool   // the target's next answer is lost
	env    []string      // more variables for every command
	flags  []string      // more flags for serve
}

func newSite(t *testing.T) *site {
	s := &site{t: t, bin: buildSeigo(t), dir: t.TempDir(), world: &standIn{}}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.lose.Load() {
			s.world.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		s.world.ServeHTTP(w, r)
	}))
	t.Cleanup(up.Close)
	if err := os.WriteFile(filepath.Join(s.dir, "seigo.yaml"), fmt.Appendf(nil, firstOpConfig, up.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.stop() })
	return s
}

// start waits until the server answers, or until the program ends. A busy host
// may take long; only a program that ended has failed. Somebody else can take the
// port between freeAddr and here, which is no failure either.
func (s *site) start() {
	s.t.Helper()
	for {
		addr := freeAddr(s.t)
		cmd, said := exec.Command(s.bin, append([]string{"serve", "--listen", addr, "--state", ".seigo"}, s.flags...)...), &bytes.Buffer{}
		cmd.Dir, cmd.Env, cmd.Stderr = s.dir, append(cleanEnv("SEIGO_AGENT_TOKEN=a-token", "SEIGO_OPERATOR_TOKEN=o-token"), s.env...), said
		if err := cmd.Start(); err != nil {
			s.t.Fatal(err)
		}
		ended := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(ended)
		}()
		s.server, s.ended, s.url = cmd, ended, "http://"+addr
		if s.answers() {
			return
		}
		if !strings.Contains(said.String(), "address already in use") {
			s.t.Fatalf("the server did not start: %s", said.String())
		}
	}
}

// answers waits for the server's first answer. It returns false if the program
// ended before.
func (s *site) answers() bool {
	client := http.Client{Timeout: 10 * time.Second}
	for {
		select {
		case <-s.ended:
			return false
		case <-time.After(20 * time.Millisecond):
		}
		if resp, err := client.Get(s.url + "/v1/health"); err == nil {
			_ = resp.Body.Close()
			return true
		}
	}
}

func (s *site) stop() {
	if s.server != nil {
		_ = s.server.Process.Signal(syscall.SIGTERM)
		<-s.ended
		s.server = nil
	}
}

func (s *site) http(method, path, token, key, body string, extra ...string) (int, http.Header, []byte) {
	s.t.Helper()
	req, err := http.NewRequest(method, s.url+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("X-Seigo-Key", key)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, raw
}

// pay sends an effect as an agent and returns its run and state.
func (s *site) pay(key string, amount int) (run, state string) {
	s.t.Helper()
	_, h, raw := s.http("POST", "/proxy/first-op/pay", "a-token", key, fmt.Sprintf(`{"amount":%d}`, amount))
	if run = h.Get("X-Seigo-Run-Id"); run == "" {
		var out struct {
			RunID string `json:"run_id"`
		}
		_ = json.Unmarshal(raw, &out)
		run = out.RunID
	}
	return run, h.Get("X-Seigo-State")
}

func (s *site) save(run, what string) string {
	s.t.Helper()
	status, _, raw := s.http("GET", "/v1/runs/"+run+"/"+what, "o-token", "", "")
	file := filepath.Join(s.t.TempDir(), what+".json")
	if err := os.WriteFile(file, raw, 0o600); err != nil || status != 200 {
		s.t.Fatalf("%s of %s: %d %s %v", what, run, status, raw, err)
	}
	return file
}

func (s *site) seigo(want int, args ...string) string {
	s.t.Helper()
	cmd := exec.Command(s.bin, args...)
	cmd.Dir, cmd.Env = s.dir, append(cleanEnv(), s.env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, _ := cmd.Output()
	if cmd.ProcessState.ExitCode() != want {
		s.t.Errorf("%v: exit %d, want %d\n%s%s", args, cmd.ProcessState.ExitCode(), want, out, stderr.String())
	}
	return string(out)
}

func (s *site) sh(script string) {
	s.t.Helper()
	cmd := exec.Command("sh", "-euc", script)
	cmd.Dir = s.dir
	if out, err := cmd.CombinedOutput(); err != nil {
		s.t.Fatalf("%s: %v\n%s", script, err, out)
	}
}

func TestBackupAndRestore(t *testing.T) {
	s := newSite(t)
	s.start()
	done, _ := s.pay("k-done", 1)
	held, _ := s.pay("k-held", 500)
	s.lose.Store(true)
	lost, state := s.pay("k-lost", 2)
	s.lose.Store(false)
	if state != "UNCERTAIN" || s.world.count() != 2 {
		t.Fatalf("%s, %d calls", state, s.world.count())
	}

	// The server runs. This is what the sqlite3 program does.
	s.sh("umask 077; mkdir backup; cp .seigo/signing.key .seigo/signing.pub seigo.yaml backup/")
	db, err := sql.Open("sqlite", filepath.Join(s.dir, ".seigo", "seigo.db")+"?_pragma=busy_timeout(60000)")
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("VACUUM INTO ?", filepath.Join(s.dir, "backup", "seigo.db"))
	if _ = db.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := s.pay("k-after", 3)
	s.stop()

	s.sh("mv .seigo damaged; umask 077; mkdir .seigo; cp backup/seigo.db backup/signing.key backup/signing.pub .seigo/")
	s.start()
	calls := s.world.count()
	if run, state := s.pay("k-done", 1); run != done || state != "REPORTED_SUCCESS" {
		t.Errorf("a finished effect: %s %s", run, state)
	}
	if run, state := s.pay("k-lost", 2); run != lost || state != "UNCERTAIN" {
		t.Errorf("an uncertain effect: %s %s", run, state)
	}
	if run, state := s.pay("k-held", 500); run != held || state != "AWAITING_APPROVAL" {
		t.Errorf("a held effect: %s %s", run, state)
	}
	if n := s.world.count(); n != calls {
		t.Errorf("%d effects were sent again", n-calls)
	}
	if status, _, _ := s.http("POST", "/v1/runs/"+held+"/approve", "o-token", "", "{}"); status != 200 || s.world.count() != calls+1 {
		t.Errorf("approving after the restore: %d", status)
	}
	s.seigo(0, "verify", s.save(done, "proof"), "--key", "backup/signing.pub")
	s.seigo(0, "verify", s.save(held, "proof"), "--key", "backup/signing.pub")
	s.seigo(0, "receipt", "verify", s.save(held, "receipt"), "--trusted-key", "backup/signing.pub", "--require-terminal")
	// The limit that the runbook warns about: what happened after the backup is
	// unknown, so it is sent again.
	if run, _ := s.pay("k-after", 3); run == after || s.world.count() != calls+2 {
		t.Error("an effect after the backup is known: the runbook is out of date")
	}
}

func TestKeyChange(t *testing.T) {
	s := newSite(t)
	s.start()
	done, _ := s.pay("k-done", 1)
	held, _ := s.pay("k-held", 500)
	receipt := s.save(done, "receipt")
	status, _, lease := s.http("POST", "/v1/leases", "o-token", "", `{"allowed_actions":["http:first-op:post:/pay"],"max_calls":5,"ttl_seconds":600}`)
	if status != 200 && status != 201 {
		t.Fatalf("lease: %d %s", status, lease)
	}
	amount := 3
	withLease := func(key string) int {
		amount++ // two of the same would be near-duplicates
		status, _, _ := s.http("POST", "/proxy/first-op/pay", "a-token", key, fmt.Sprintf(`{"amount":%d}`, amount), "X-Seigo-Lease", strings.TrimSpace(string(lease)))
		return status
	}
	if status := withLease("k-lease-1"); status != 200 {
		t.Fatalf("a lease before the change: %d", status)
	}
	s.stop()
	s.sh("mv .seigo/signing.pub old.pub; mv .seigo/signing.key retired-signing.key")
	s.start()

	calls := s.world.count()
	if run, state := s.pay("k-done", 1); run != done || state != "REPORTED_SUCCESS" || s.world.count() != calls {
		t.Errorf("a finished effect after the change: %s %s, %d calls", run, state, s.world.count()-calls)
	}
	// The run that was open gets events of both keys.
	if status, _, out := s.http("POST", "/v1/runs/"+held+"/approve", "o-token", "", "{}"); status != 200 {
		t.Fatalf("approve: %d %s", status, out)
	}
	fresh, _ := s.pay("k-new", 1)
	const key = ".seigo/signing.pub"
	s.seigo(0, "receipt", "verify", receipt, "--trusted-key", "old.pub")
	s.seigo(1, "receipt", "verify", receipt, "--trusted-key", key)
	for _, run := range []string{done, held} {
		file := s.save(run, "proof")
		s.seigo(0, "verify", file, "--key", key, "--key", "old.pub")
		s.seigo(1, "verify", file, "--key", key)
		s.seigo(1, "verify", file, "--key", "old.pub")
	}
	s.seigo(0, "verify", s.save(fresh, "proof"), "--key", key)
	if status, _, _ := s.http("GET", "/v1/runs/"+done+"/receipt", "o-token", "", ""); status == 200 {
		t.Error("the new key signed a receipt over the old one's events: the runbook is out of date")
	}
	calls = s.world.count()
	if status := withLease("k-lease-2"); status != http.StatusForbidden || s.world.count() != calls {
		t.Errorf("a lease of the old key: %d", status)
	}
}
