package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// drainEnv is a server on a real listener, in front of a target that answers
// when it is told to.
type drainEnv struct {
	s        *Server
	h        *http.Server
	base     string
	arrived  chan struct{} // a call is at the target
	free     func()        // the target answers, now and from now on
	hungUp   chan struct{} // a call was cut off
	serveErr chan error
}

func newDrainEnv(t *testing.T) *drainEnv {
	t.Helper()
	e := &drainEnv{arrived: make(chan struct{}, 8), hungUp: make(chan struct{}, 8), serveErr: make(chan error, 1)}
	release := make(chan struct{})
	e.free = sync.OnceFunc(func() { close(release) })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		e.arrived <- struct{}{}
		select {
		case <-release:
			_, _ = w.Write([]byte(`{"ok":true}`))
		case <-r.Context().Done():
			e.hungUp <- struct{}{}
		}
	}))
	t.Cleanup(upstream.Close)
	t.Cleanup(e.free) // first: Close waits for the calls
	e.s = v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: upstream.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Timeout: "5m"}}},
		Auth: AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor"}}})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.base = "http://" + l.Addr().String()
	e.h = &http.Server{Handler: e.s, ReadHeaderTimeout: 10 * time.Second}
	go func() { e.serveErr <- e.h.Serve(l) }()
	t.Cleanup(func() { _ = e.h.Close() })
	return e
}

type drainAnswer struct {
	status int
	body   string
	err    error
}

func (e *drainEnv) send(ctx context.Context, key string) <-chan drainAnswer {
	out := make(chan drainAnswer, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, e.base+"/proxy/pay/charge", strings.NewReader(`{"amount":1}`))
		req.Header.Set("Authorization", "Bearer agent-test-token")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			out <- drainAnswer{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		out <- drainAnswer{resp.StatusCode, string(raw), err}
	}()
	return out
}

func within[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: nothing for 20 seconds", what)
		panic("unreachable")
	}
}

func (e *drainEnv) onlyRun(t *testing.T) store.RunRecord {
	t.Helper()
	runs, err := e.s.store.ListRuns(context.Background(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0]
}

// A call that is at its target when the server is told to stop is answered,
// recorded and told to its caller, while nothing new comes in.
func TestShutdownLetsCallsInFlightSettle(t *testing.T) {
	e := newDrainEnv(t)
	answer := e.send(context.Background(), "k1")
	within(t, "the target", e.arrived)

	done := make(chan error, 1)
	go func() { done <- e.s.Shutdown(e.h, time.Minute) }()
	within(t, "the server", e.s.stopping)
	// A connection that is open already gets a refusal that can be repeated.
	w := httptest.NewRecorder()
	e.s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("a request during the shutdown: %d %v", w.Code, w.Header())
	}
	if err := e.s.Sweep(context.Background(), store.Leadership{Owner: "o", Epoch: 1, ExpiresAt: e.s.now().Add(time.Minute)}); err == nil {
		t.Fatal("a sweep began during the shutdown")
	}
	select {
	case err := <-done:
		t.Fatalf("the shutdown did not wait for the call: %v", err)
	case <-time.After(closeTime + 500*time.Millisecond): // longer than for the last bytes
	}

	e.free()
	if err := within(t, "the shutdown", done); err != nil {
		t.Fatal(err)
	}
	if a := within(t, "the caller", answer); a.err != nil || a.status != http.StatusOK || !strings.Contains(a.body, `"ok":true`) {
		t.Fatalf("answer: %+v", a)
	}
	if run := e.onlyRun(t); run.State != store.StateReported {
		t.Fatalf("the run is %s (%s)", run.State, run.ErrorSummary)
	}
	if err := within(t, "the listener", e.serveErr); err != http.ErrServerClosed {
		t.Fatal(err)
	}
}

// A target that hangs does not hold the server. Its call is cut off when the
// budget is used up, and the run says that nobody knows what happened.
func TestShutdownCutsOffATargetThatHangs(t *testing.T) {
	e := newDrainEnv(t)
	answer := e.send(context.Background(), "k1")
	within(t, "the target", e.arrived)
	began := time.Now()
	if err := e.s.Shutdown(e.h, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took < 200*time.Millisecond || took > 200*time.Millisecond+settleTime+closeTime+recordTime+closeTime {
		t.Fatalf("the shutdown took %s", took)
	}
	within(t, "the end of the call", e.hungUp)
	if a := within(t, "the caller", answer); a.err != nil || a.status != http.StatusBadGateway || !strings.Contains(a.body, "uncertain_outcome") {
		t.Fatalf("answer: %+v", a)
	}
	run := e.onlyRun(t)
	if run.State != store.StateUncertain || !strings.Contains(run.ErrorSummary, "the server stopped") || run.DispatchOwner != "" {
		t.Fatalf("the run is %s, owner %q (%s)", run.State, run.DispatchOwner, run.ErrorSummary)
	}
	if n := e.s.active.wait(context.Background()); n != 0 {
		t.Fatalf("%d requests are left", n)
	}
}

// A caller that hung up long ago does not make its call invisible: the shutdown
// waits for it like for any other.
func TestShutdownWaitsForACallWithoutCaller(t *testing.T) {
	e := newDrainEnv(t)
	ctx, hangUp := context.WithCancel(context.Background())
	answer := e.send(ctx, "k1")
	within(t, "the target", e.arrived)
	hangUp()
	if a := within(t, "the caller", answer); a.err == nil {
		t.Fatalf("answer: %+v", a)
	}
	time.AfterFunc(100*time.Millisecond, e.free)
	if err := e.s.Shutdown(e.h, time.Minute); err != nil {
		t.Fatal(err)
	}
	if run := e.onlyRun(t); run.State != store.StateReported {
		t.Fatalf("the run is %s (%s)", run.State, run.ErrorSummary)
	}
}

// An event stream has no end of its own, so the shutdown ends it.
func TestShutdownEndsEventStreams(t *testing.T) {
	e := newDrainEnv(t)
	req, _ := http.NewRequest(http.MethodGet, e.base+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer operator-test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream: %d", resp.StatusCode)
	}
	done := make(chan error, 1)
	go func() { done <- e.s.Shutdown(e.h, time.Hour) }()
	if err := within(t, "the shutdown", done); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("the stream was broken off, not ended: %v", err)
	}
}

// inFlight is used by many requests while a shutdown waits.
func TestInFlight(t *testing.T) {
	var f inFlight
	var entered, left atomic.Int64
	done := make(chan struct{})
	const callers = 16
	for range callers {
		go func() {
			defer func() { done <- struct{}{} }()
			for f.enter() {
				entered.Add(1)
				left.Add(1)
				f.leave()
			}
		}()
	}
	for entered.Load() < 100 {
		time.Sleep(time.Millisecond)
	}
	if !f.enter() {
		t.Fatal("closed too early")
	}
	if !f.close() || f.close() {
		t.Fatal("close reports the first time only")
	}
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	for range callers {
		within(t, "a caller", done)
	}
	if n := f.wait(short); n != 1 {
		t.Fatalf("%d left, want 1", n)
	}
	time.AfterFunc(10*time.Millisecond, f.leave)
	if n := f.wait(context.Background()); n != 0 || entered.Load() != left.Load() {
		t.Fatal(fmt.Sprint(n, entered.Load(), left.Load()))
	}
}
