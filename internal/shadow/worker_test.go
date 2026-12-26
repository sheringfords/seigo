package shadow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sheringfords/seigo/internal/config"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func signed(key ed25519.PrivateKey, o workOrder) string {
	d, err := o.digest()
	sig, err := signWith(key, d, err)
	if err != nil {
		panic(err)
	}
	return sig
}

func TestWorkerAdmitsOnlyFreshOrders(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &Worker{ID: "w", Authority: pub}
	k.init()
	admit := func(change func(*workOrder)) string {
		o := workOrder{Schema: orderSchema, WorkerID: "w", Nonce: randomHex(16), Expires: time.Now().UTC().Add(orderValidity)}
		change(&o)
		o.Signature = signed(key, o)
		raw, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.admit(raw); err != nil {
			return err.Error()
		}
		return ""
	}
	if got := admit(func(*workOrder) {}); got != "" {
		t.Fatal(got)
	}
	for want, change := range map[string]func(*workOrder){
		"expired":        func(o *workOrder) { o.Expires = time.Now().UTC().Add(-time.Second) },
		"clocks":         func(o *workOrder) { o.Expires = time.Now().UTC().Add(24 * time.Hour) },
		"another worker": func(o *workOrder) { o.WorkerID = "v" },
		"malformed":      func(o *workOrder) { o.Schema = "x" },
	} {
		if got := admit(change); !strings.Contains(got, want) {
			t.Errorf("%s: %q", want, got)
		}
	}
}

// The answers are right, but the candidate is gone before the last one.
func TestReplayAnsweredBySomebodyElse(t *testing.T) {
	work, scratch := t.TempDir(), t.TempDir()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = os.WriteFile(filepath.Join(work, "stop"), nil, 0o600)
		time.Sleep(time.Second)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"a":1}`)
	}))
	defer other.Close()
	item := TrafficItem{ID: "1", Exchange: Exchange{Kind: "http", Method: "GET", Path: "/", Expect: Expect{Status: 200, ContentType: "application/json", Body: []byte(`{"a":1}`)}}}
	job := replayJob{Candidate: "c", Items: []TrafficItem{item}, Config: config.ShadowReplay{}}
	command := []string{"sh", "-c", `echo ` + strings.TrimPrefix(other.URL, "http://") + ` > "$SEIGO_SHADOW_ADDR_FILE"; while [ ! -e stop ]; do sleep 0.05; done`}
	rep, err := job.run(context.Background(), func(ctx context.Context) (*candidateServer, error) {
		return serve(ctx, command, work, scratch, []string{"PATH=" + os.Getenv("PATH")}, io.Discard)
	})
	if !errors.Is(err, errStopped) || rep != nil {
		t.Errorf("%+v, %v", rep, err)
	}
}

// jobs is a worker behind HTTP that takes orders for a command.
type jobs struct {
	t   *testing.T
	k   *Worker
	key ed25519.PrivateKey
	url string
}

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newJobs(t *testing.T, group int) jobs {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := &Worker{ID: "w", Incarnation: 1, Key: key, Authority: pub, Group: group, Log: os.Stderr}
	if group != 0 {
		k.Sandbox = []string{"env"}
	}
	remove, err := k.Prepare(shortDir(t)) // sockets have short paths
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(k)
	t.Cleanup(func() {
		srv.Close()
		if err := remove(); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(k.Dir); !errors.Is(err, fs.ErrNotExist) {
			t.Error("the worker left its directory")
		}
	})
	return jobs{t, k, key, srv.URL}
}

func (j jobs) run(script string) *Attestation {
	j.t.Helper()
	src, dir := j.t.TempDir(), j.t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "tool.sh"), []byte("exit 0\n"), 0o755); err != nil {
		j.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "plain"), nil, 0o644); err != nil {
		j.t.Fatal(err)
	}
	tree, err := packTree(src, filepath.Join(dir, "tree.tar"))
	if err != nil {
		j.t.Fatal(err)
	}
	o := workOrder{Schema: orderSchema, WorkerID: "w", SessionID: "s", Candidate: "c", Command: []string{"sh", "-c", script}, TimeoutMS: 20000,
		InTree: true, Tree: tree, Nonce: randomHex(16), Expires: time.Now().UTC().Add(orderValidity)}
	o.Signature = signed(j.key, o)
	raw, err := json.Marshal(o)
	if err != nil {
		j.t.Fatal(err)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := writeOrder(form, raw, map[string]string{"tree": filepath.Join(dir, "tree.tar")}); err != nil {
		j.t.Fatal(err)
	}
	resp, err := http.Post(j.url+VerifierPath, form.FormDataContentType(), &body)
	if err != nil {
		j.t.Fatal(err)
	}
	defer resp.Body.Close()
	a := &Attestation{}
	if err := json.NewDecoder(resp.Body).Decode(a); err != nil || resp.StatusCode != 200 {
		j.t.Fatalf("status %d, %v", resp.StatusCode, err)
	}
	if left, _ := filepath.Glob(filepath.Join(j.k.Dir, "*")); len(left) > 0 {
		j.t.Errorf("the job left %v", left)
	}
	return a
}

// A command that succeeds may not leave a process behind to watch or change
// the next job.
func TestWorkerEndsWhatACommandLeavesBehind(t *testing.T) {
	j := newJobs(t, 0)
	pidFile := filepath.Join(t.TempDir(), "pid")
	a := j.run(`(trap "" HUP TERM; while :; do sleep 0.1; done) >/dev/null 2>&1 & echo $! > ` + pidFile + `; exit 0`)
	if a.ExitCode == nil || *a.ExitCode != 0 || len(a.Failures) > 0 {
		t.Fatalf("%+v", a)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	if a := j.run(fmt.Sprintf("! kill -0 %d", pid)); a.ExitCode == nil || *a.ExitCode != 0 {
		t.Errorf("the first job's process sees the second job: %+v", a)
	}
}

func TestWorkerFilesAreClosedToOthers(t *testing.T) {
	for _, group := range []int{0, os.Getgid()} {
		j := newJobs(t, group)
		sync := t.TempDir()
		ready, leave := filepath.Join(sync, "ready"), filepath.Join(sync, "leave")
		seen := make(chan int)
		go func() {
			n := 0
			defer func() { _ = os.WriteFile(leave, nil, 0o600); seen <- n }()
			for i := 0; ; i++ {
				if _, err := os.Lstat(ready); err == nil {
					break
				}
				if i > 1000 {
					t.Error("the command did not start")
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			_ = filepath.WalkDir(j.k.Dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					t.Error(err)
					return nil
				}
				info, err := d.Info()
				if err != nil {
					t.Error(err)
					return nil
				}
				n++
				if info.Mode()&0o007 != 0 || group == 0 && info.Mode()&0o070 != 0 {
					t.Errorf("group %d: %s has mode %s", group, path, info.Mode())
				}
				if path == j.k.Dir && info.Mode()&0o040 != 0 {
					t.Errorf("group %d can list the worker's directory", group)
				}
				return nil
			})
		}()
		a := j.run(`test -r tool.sh && : > ` + ready + `; while [ ! -e ` + leave + ` ]; do sleep 0.02; done`)
		if n := <-seen; n < 7 || a.ExitCode == nil || *a.ExitCode != 0 {
			t.Errorf("group %d: %d files, %+v", group, n, a)
		}
	}
}

// Links in a job's directory lead nowhere: neither sharing nor removing it
// touches what they name.
func TestWorkerFollowsNoLinks(t *testing.T) {
	outside, job := t.TempDir(), t.TempDir()
	key := filepath.Join(outside, "worker.key")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(outside, 0o700) }()
	dir := filepath.Join(job, "tree")
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "sub"), 0o700), os.Symlink(key, filepath.Join(dir, "sub", "file")), os.Symlink(outside, filepath.Join(dir, "dir")),
		os.WriteFile(filepath.Join(dir, "own"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		for path, want := range map[string]fs.FileMode{key: 0o600, outside: 0o500} {
			if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %s is %v, %v", when, path, info.Mode(), err)
			}
		}
	}
	k := &Worker{Group: os.Getgid()}
	if err := k.share(dir); err != nil {
		t.Fatal(err)
	}
	unchanged("after sharing")
	if info, _ := os.Lstat(filepath.Join(dir, "own")); info.Mode().Perm() != 0o660 {
		t.Errorf("own file: %s", info.Mode())
	}
	if err := os.Chmod(filepath.Join(dir, "sub"), 0o500); err != nil { // as a candidate might
		t.Fatal(err)
	}
	if err := removeAll(job); err != nil {
		t.Fatal(err)
	}
	unchanged("after removal")
	if _, err := os.Lstat(job); !errors.Is(err, fs.ErrNotExist) {
		t.Error("the job was not removed")
	}
}
