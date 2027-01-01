package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

// killPoint is where a call is when the process that sends it gets SIGKILL.
type killPoint string

const (
	inTheRequest killPoint = "in the middle of the request"
	afterEffect  killPoint = "after the effect, before the answer"
	inTheAnswer  killPoint = "in the middle of the answer"
	nobodyDies   killPoint = ""
)

// slowTarget is a target on a plain TCP socket. It decides itself how much of a request
// it reads and how much of an answer it writes, and it kills the sender in between.
type slowTarget struct {
	t         *testing.T
	l         net.Listener
	knowsKeys bool

	mu      sync.Mutex
	at      killPoint
	kill    func()
	calls   int            // requests of which at least the head came
	cut     int            // requests that never came whole
	applied map[string]int // by Idempotency-Key
}

func newSlowTarget(t *testing.T, at killPoint, knowsKeys bool) *slowTarget {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &slowTarget{t: t, l: l, at: at, knowsKeys: knowsKeys, applied: map[string]int{}}
	var conns sync.WaitGroup
	conns.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns.Go(func() { s.serve(c) })
		}
	})
	t.Cleanup(func() { _ = l.Close(); conns.Wait() })
	return s
}

func (s *slowTarget) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	req, err := http.ReadRequest(bufio.NewReaderSize(c, 1024))
	if err != nil {
		return // nothing that a target would act on
	}
	s.mu.Lock()
	s.calls++
	at, kill := s.at, s.kill
	s.at = nobodyDies
	s.mu.Unlock()
	if at == inTheRequest {
		if _, err := io.CopyN(io.Discard, req.Body, 1000); err != nil {
			s.t.Errorf("the body: %v", err)
		}
		kill()
	}
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		s.mu.Lock()
		s.cut++
		s.mu.Unlock()
		return
	}
	key := req.Header.Get("Idempotency-Key")
	s.mu.Lock()
	if !s.knowsKeys || s.applied[key] == 0 {
		s.applied[key]++
	}
	s.mu.Unlock()
	const head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n"
	switch at {
	case afterEffect:
		kill()
		return
	case inTheAnswer:
		_, _ = io.WriteString(c, head+`{"ok"`)
		time.Sleep(50 * time.Millisecond) // it is on its way through the sender
		kill()
		return
	}
	_, _ = io.WriteString(c, head+`{"ok":true}`)
}

func (s *slowTarget) seen() (calls, cut, applied int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.applied {
		applied += n
	}
	return s.calls, s.cut, applied
}

// The real program is killed with SIGKILL while a call is on the wire, not between two
// commits. Another one starts on the same database. A target gets the call once, and the
// run says that its outcome is unknown. Only a target that knows keys gets it again,
// under the same key, and applies it once.
func TestKillInTheMiddleOfASend(t *testing.T) {
	bin := buildSeigo(t)
	for _, at := range []killPoint{inTheRequest, afterEffect, inTheAnswer} {
		for _, knowsKeys := range []bool{false, true} {
			for _, db := range []string{"sqlite", "postgres"} {
				t.Run(fmt.Sprintf("%s, knows keys %t, %s", at, knowsKeys, db), func(t *testing.T) {
					killMidSend(t, bin, at, knowsKeys, db)
				})
			}
		}
	}
}

func killMidSend(t *testing.T, bin string, at killPoint, knowsKeys bool, db string) {
	dsn := ""
	s := &site{t: t, bin: bin, dir: t.TempDir(), world: &standIn{}}
	if db == "postgres" {
		dsn = store.TestPostgres(t)
		s.env = []string{"SEIGO_DSN=" + dsn}
	}
	to := newSlowTarget(t, at, knowsKeys)
	effect := ""
	if knowsKeys {
		effect = "\n    effect: idempotent\n    dedupe_retention: 24h\n    mcp_idempotency: {key: arguments.idempotency_key, supported: true}"
	}
	s.write("seigo.yaml", fmt.Sprintf("version: 1\ntargets:\n  pay:\n    base_url: http://%s%s\n    policy: {default: allow}\n", to.l.Addr(), effect), 0o600)
	t.Cleanup(func() { s.stop() })
	s.start()
	victim, ended := s.server.Process, s.ended
	to.mu.Lock()
	to.kill = func() {
		_ = victim.Kill()
		<-ended
	}
	to.mu.Unlock()

	// More than the buffers of both sockets take, so the sender is still writing when
	// the target has read the first thousand bytes. Do not make the buffers smaller
	// instead: a segment on the loopback of Linux has 64 KiB, and with a smaller window
	// the rest of the body takes longer than the call may.
	body := `{"memo":"` + strings.Repeat("x", int(server.DefaultMaxBodyBytes)-1024) + `"}`
	send := func() (int, []byte, error) {
		req, err := http.NewRequest("POST", s.url+"/proxy/pay/charge", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for name, v := range map[string]string{"Authorization": "Bearer a-token", "Content-Type": "application/json", "X-Seigo-Key": "k-1"} {
			req.Header.Set(name, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		return resp.StatusCode, raw, err
	}
	if code, raw, err := send(); err == nil {
		t.Fatalf("a dead server answered %d %s", code, raw)
	}
	<-s.ended
	s.server = nil

	// What a dead process left: the run says that a call may be out.
	run := s.withStore(dsn, func(be store.Backend) store.RunRecord {
		runs, err := be.ListRuns(t.Context(), 10)
		if err != nil || len(runs) != 1 || runs[0].State != store.StateDispatched {
			t.Fatalf("%d runs, %+v, %v", len(runs), runs, err)
		}
		store.AgeClaim(t, be, runs[0].ID, time.Hour) // nobody waits for the end of the claim
		return runs[0]
	})
	want := func(when string, calls, cut, applied int) {
		t.Helper()
		c, x, a := to.seen()
		for end := time.Now().Add(5 * time.Second); x < cut && time.Now().Before(end); c, x, a = to.seen() {
			time.Sleep(10 * time.Millisecond) // the target hears of the end of the connection a little later
		}
		if c != calls || x != cut || a != applied {
			t.Fatalf("%s: %d calls, %d of them cut off, applied %d times; want %d, %d, %d", when, c, x, a, calls, cut, applied)
		}
	}
	cut, applied := 0, 1
	if at == inTheRequest {
		cut, applied = 1, 0
	}
	want("after the crash", 1, cut, applied)

	s.start()
	// The claim is over, so the next call with the key finds out what became of the run.
	code, raw, err := send()
	if err != nil {
		t.Fatal(err)
	}
	if knowsKeys {
		if code != 200 || !bytes.Contains(raw, []byte(`"ok":true`)) {
			t.Fatalf("%d %s", code, raw)
		}
		want("the same key again", 2, cut, 1)
		s.wantState(run.ID, store.StateReported)
	} else {
		if code < 400 || !bytes.Contains(raw, []byte(run.ID)) {
			t.Fatalf("%d %s", code, raw)
		}
		for range 3 {
			_, _, _ = send()
		}
		want("the same key again", 1, cut, applied)
		s.wantState(run.ID, store.StateUncertain)
	}
	key := filepath.Join(".seigo", "signing.pub")
	s.seigo(0, "verify", s.save(run.ID, "proof"), "--key", key)
}

// withStore opens the database of the site, which no server uses at that time.
func (s *site) withStore(dsn string, do func(store.Backend) store.RunRecord) store.RunRecord {
	s.t.Helper()
	be, _, err := store.OpenBackend(context.Background(), filepath.Join(s.dir, ".seigo"), dsn)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = be.Close() }()
	return do(be)
}

func (s *site) wantState(run, want string) {
	s.t.Helper()
	_, _, raw := s.http("GET", "/v1/runs/"+run, "o-token", "", "")
	var got struct{ Run struct{ State string } }
	if err := json.Unmarshal(raw, &got); err != nil || got.Run.State != want {
		s.t.Fatalf("the run is %q, want %s, %v", got.Run.State, want, err)
	}
}
