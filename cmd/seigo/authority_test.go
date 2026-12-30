package main

import (
	"bytes"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// eventThatIsAnchored records a run and anchors its event, as a server does.
func eventThatIsAnchored(t *testing.T, state, path string) {
	t.Helper()
	st, err := store.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(state)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Format(time.RFC3339Nano)
	r := store.RunRecord{ID: "anchored", ActionName: "a", IdempotencyKey: "anchored", InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if _, _, err := st.CreateRunWithEventIfNotExists(t.Context(), id, r, store.AdmittedEvent(r, "t")); err != nil {
		t.Fatal(err)
	}
	if _, err := notify.PublishAnchors(t.Context(), st, id, &notify.FileAnchor{Path: path, Keys: proof.TrustEd25519(id.PublicKey)}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// The real command refuses a database that is behind its checkpoint, and starts
// once with the operator's word for it.
func TestServeRefusesARestoredDatabase(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "seigo")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dir := t.TempDir()
	state, file := filepath.Join(dir, "state"), filepath.Join(dir, "authority.json")
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte("version: 1\ntargets: {crm: {base_url: \"http://127.0.0.1:1\", policy: {default: deny}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	last := syscall.SIGTERM
	// serve reports whether the server came up; it is stopped again, by the signal last.
	serve := func(args ...string) (bool, string) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		var stderr bytes.Buffer
		cmd := exec.Command(bin, append([]string{"serve", "--listen", addr, "--state", state}, args...)...)
		cmd.Dir, cmd.Stderr, cmd.Env = dir, &stderr, cleanEnv("SEIGO_AGENT_TOKEN=a-token", "SEIGO_OPERATOR_TOKEN=o-token")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		up := false
		for end := time.Now().Add(60 * time.Second); !up && time.Now().Before(end); {
			select {
			case <-done:
				return false, stderr.String()
			case <-time.After(50 * time.Millisecond):
			}
			if resp, err := http.Get("http://" + addr + "/healthz"); err == nil {
				_ = resp.Body.Close()
				up = resp.StatusCode == http.StatusOK
			}
		}
		_ = cmd.Process.Signal(last)
		<-done
		return up, stderr.String()
	}
	if up, out := serve("--authority-checkpoint", filepath.Join(state, "authority.json")); up || !strings.Contains(out, "inside the state directory") {
		t.Fatalf("a checkpoint next to the database: up=%v %s", up, out)
	}
	if up, out := serve("--authority-checkpoint", file); !up {
		t.Fatal(out)
	}
	db := filepath.Join(state, store.DBFilename)
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(db + side); err == nil {
			t.Fatalf("%s%s is left after a clean stop; the copy below would not be a backup", db, side)
		}
	}
	backup, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if up, out := serve("--authority-checkpoint", file); !up {
		t.Fatal(out)
	}
	if err := os.WriteFile(db, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	up, out := serve("--authority-checkpoint", file)
	accept := regexp.MustCompile(`--accept-restored-database (\d+)`).FindStringSubmatch(out)
	if up || accept == nil {
		t.Fatalf("a restored database: up=%v %s", up, out)
	}
	if up, out := serve("--authority-checkpoint", file, "--accept-restored-database", accept[1]); !up {
		t.Fatal(out)
	}
	if up, _ := serve("--authority-checkpoint", file, "--accept-restored-database", accept[1]); up {
		t.Fatal("the operator's word for one restore was good for a second start")
	}
	// An anchor log shows the same, also without a checkpoint. This one holds an event
	// that the copy of the database does not have.
	anchored := filepath.Join(dir, "anchor.log")
	if up, out := serve("--anchor-file", anchored, "--authority-checkpoint", file); !up {
		t.Fatal(out)
	}
	begun, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	eventThatIsAnchored(t, state, anchored)
	if err := os.WriteFile(db, begun, 0o600); err != nil {
		t.Fatal(err)
	}
	if up, out := serve("--anchor-file", anchored, "--authority-checkpoint", file); up || !strings.Contains(out, "anchor") || !strings.Contains(out, store.ErrRegressed.Error()) {
		t.Fatalf("a database behind its anchor: up=%v %s", up, out)
	}
	// What each stop does to the incarnation, with the program that operators run.
	const goesOn = "goes on after a clean stop"
	for _, c := range []struct {
		name string
		end  syscall.Signal // of this server
		args []string
		want string // about the stop before it
	}{
		{"after a restore was accepted", syscall.SIGTERM, []string{"--authority-checkpoint", file}, goesOn},
		{"after a clean stop", syscall.SIGTERM, []string{"--authority-checkpoint", file}, goesOn},
		{"by the operator's wish", syscall.SIGTERM, []string{"--authority-checkpoint", file, "--rotate-incarnation"}, "reason=--rotate-incarnation"},
		{"before a crash", syscall.SIGKILL, []string{"--authority-checkpoint", file}, goesOn},
		{"after a crash", syscall.SIGTERM, []string{"--authority-checkpoint", file}, `reason="the last stop of this server was not clean"`},
		{"after a clean stop again", syscall.SIGTERM, []string{"--authority-checkpoint", file}, goesOn},
		{"without a checkpoint", syscall.SIGTERM, nil, `reason="without --authority-checkpoint`},
	} {
		last = c.end
		if up, out := serve(c.args...); !up || !strings.Contains(out, c.want) {
			t.Fatalf("%s: up=%v, no %q in\n%s", c.name, up, c.want, out)
		}
	}
}
