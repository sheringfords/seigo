package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func stopProxy(t *testing.T, timeout time.Duration) (*Proxy, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	p, err := New(Options{Scope: "s", Store: st, Identity: id, WorkDir: dir, CallTimeout: timeout, PolicyDefault: config.DefaultAllow})
	if err != nil {
		t.Fatal(err)
	}
	return p, st
}

func soon[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: nothing for 20 seconds", what)
		panic("unreachable")
	}
}

func theRun(t *testing.T, st *store.Store) store.RunRecord {
	t.Helper()
	runs, err := st.ListRuns(context.Background(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0]
}

const payCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}` + "\n"

// A session that is stopped while its client says nothing ends, although the
// read of the client's input cannot be cancelled.
func TestIdleSessionStops(t *testing.T) {
	p, _ := stopProxy(t, time.Minute)
	clientIn, keepOpen := io.Pipe()
	defer func() { _ = keepOpen.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.RunCommand(ctx, clientIn, io.Discard, nil, "cat", nil) }()
	time.Sleep(50 * time.Millisecond)
	stopped := time.Now()
	cancel()
	if err := soon(t, "the session", done); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(stopped); took >= stopTime {
		t.Fatalf("it ended after %s, and not by itself", took)
	}
}

// Nor does a client that no longer reads hold a stopped session.
func TestSessionWithAClientThatDoesNotReadStops(t *testing.T) {
	t.Parallel()
	p, _ := stopProxy(t, time.Minute)
	clientIn, client := io.Pipe()
	unread, clientOut := io.Pipe()
	defer func() { _ = unread.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.RunCommand(ctx, clientIn, clientOut, nil, "cat", nil) }()
	// Refused by the proxy itself, so an answer is due at once.
	if _, err := io.WriteString(client, `{"jsonrpc":"2.0","id":1,"method":"not/allowed"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, cancel)
	if err := soon(t, "the session", done); err != nil {
		t.Fatal(err)
	}
}

// A session that is stopped during a call records the call before it ends, and
// does not wait for a client that does not read.
func TestStoppedSessionRecordsTheCallInFlight(t *testing.T) {
	p, st := stopProxy(t, time.Minute)
	clientIn, client := io.Pipe()
	downOut, _ := io.Pipe()
	downIn, target := io.Pipe()
	_, neverRead := io.Pipe() // the client does not read its answer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Serve(ctx, clientIn, neverRead, downOut, target) }()
	go func() { _, _ = io.WriteString(client, payCall) }()
	arrived := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(downIn).ReadString('\n')
		arrived <- line
	}()
	if line := soon(t, "the target", arrived); !strings.Contains(line, `"pay"`) {
		t.Fatalf("the target got %q", line)
	}
	cancel()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if run := theRun(t, st); run.State == store.StateUncertain {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("the run is still %s", run.State)
		}
	}
}

// A downstream server that does not read its input cannot hold a call, and the
// lock of the input, for longer than the call may take.
func TestDownstreamThatDoesNotRead(t *testing.T) {
	p, st := stopProxy(t, 200*time.Millisecond)
	downOut, _ := io.Pipe()
	_, target := io.Pipe() // nobody reads: a write blocks
	out := &strings.Builder{}
	done := make(chan error, 1)
	go func() {
		done <- p.Serve(context.Background(), strings.NewReader(payCall+strings.Replace(payCall, `"n":1`, `"n":2`, 1)), out, downOut, target)
	}()
	if err := soon(t, "the session", done); err != nil {
		t.Fatal(err)
	}
	runs, err := st.ListRuns(context.Background(), 10)
	if err != nil || len(runs) != 2 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	for _, run := range runs {
		if run.State != store.StateUncertain {
			t.Errorf("a run is %s (%s)", run.State, run.ErrorSummary)
		}
	}
	if n := strings.Count(out.String(), "\n"); n != 2 {
		t.Errorf("%d answers: %s", n, out)
	}
}

// Another proxy on the same store, in this process or on another host, leaves a
// run alone while its lease holds, and takes it over after that.
func TestLiveRunOfAnotherProxyIsLeftAlone(t *testing.T) {
	p, st := stopProxy(t, time.Minute)
	ctx := context.Background()
	at := p.nowUTC()
	for name, c := range map[string]struct {
		expires time.Time
		want    string
	}{"live": {time.Now().Add(time.Minute), store.StateDispatched}, "over": {time.Now().Add(-time.Second), store.StateUncertain}} {
		run := store.RunRecord{ID: name, ActionName: "mcp:s:pay", IdempotencyKey: name, InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}
		if err := st.CreateRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		if claim, err := permit.Dispatch(ctx, st, &run, store.StatePending, permit.Lease{Owner: "another", ExpiresAt: c.expires.UTC().Format(time.RFC3339Nano), Now: at}); err != nil || claim == nil {
			t.Fatalf("claim: %v %v", claim, err)
		}
		run.DispatchPID = os.Getpid()
		if err := p.recoverIfStaleDispatched(ctx, &run); err != nil {
			t.Fatal(err)
		}
		stored, err := st.GetRunByID(ctx, name)
		if err != nil || stored.State != c.want || run.State != c.want {
			t.Errorf("%s: the run is %s, want %s (%v)", name, stored.State, c.want, err)
		}
	}
}

// A call goes out under a claim that is good, or not at all.
func TestForwardNeedsAClaim(t *testing.T) {
	p, st := stopProxy(t, time.Minute)
	ctx := context.Background()
	at := p.nowUTC()
	run := store.RunRecord{ID: "r", ActionName: "mcp:s:pay", IdempotencyKey: "r", InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	claim, err := permit.Dispatch(ctx, st, &run, store.StatePending, permit.Lease{Owner: p.ownerID, ExpiresAt: "2099-01-01T00:00:00Z", Now: at})
	if err != nil || claim == nil {
		t.Fatalf("claim: %v %v", claim, err)
	}
	if err := claim.Use(ctx, run); err != nil {
		t.Fatal(err)
	}
	sent := 0
	send := func(context.Context, json.RawMessage, []byte) ([]byte, error) {
		sent++
		return nil, errors.New("no")
	}
	out, _ := json.Marshal(p.forwardClaimedCall(ctx, json.RawMessage("1"), run, claim, toolCallParams{Name: "pay"}, []byte(payCall), send, nil))
	if stored, _ := st.GetRunByID(ctx, "r"); sent != 0 || stored.State != store.StateDispatched || !strings.Contains(string(out), "operation_in_flight") {
		t.Fatalf("a claim that was used: sent %d times, the run is %s: %s", sent, stored.State, out)
	}
	out, _ = json.Marshal(p.forwardClaimedCall(ctx, json.RawMessage("1"), run, nil, toolCallParams{Name: "pay"}, []byte(payCall), send, nil))
	if stored, _ := st.GetRunByID(ctx, "r"); sent != 0 || stored.State != store.StateFailed || !strings.Contains(string(out), "dispatch_claim_refused") {
		t.Fatalf("no claim: sent %d times, the run is %s: %s", sent, stored.State, out)
	}
}
