package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

func fifo(q config.QueueConfig) func(*config.Config) {
	return func(c *config.Config) { c.ConcurrencyMode, c.ConcurrencyQueue = config.ModeFIFO, &q }
}

// patient is a queue whose CoDel accepts every wait of a test.
var patient = config.QueueConfig{QueueTimeout: "20s", CoDelTarget: "1m", CoDelInterval: "1m"}

// send calls the server without a network and returns when it has answered. headers
// are name, value, name, value.
func (e *overloadEnv) send(ctx context.Context, token, path, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	testintent.Add(r)
	e.s.ServeHTTP(w, r)
	return w
}

func (e *overloadEnv) queued(want int) {
	e.t.Helper()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		n, _ := e.s.concurrency.QueueLoad()
		if n == want {
			return
		}
		if time.Since(start) > 20*time.Second {
			e.t.Fatalf("%d calls wait for a lock, want %d", n, want)
		}
	}
}

// hold takes the lock of a resource of tenant one, as another call would.
func (e *overloadEnv) hold(resource string) (release func()) {
	e.t.Helper()
	tok, err := e.s.concurrency.Acquire(context.Background(), guard.LockKey("one", resource), "other-run", "other", 0, time.Minute)
	if err != nil {
		e.t.Fatal(err)
	}
	return sync.OnceFunc(func() { _ = e.s.concurrency.Abort(context.Background(), tok) })
}

func overloaded(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "1" && strings.Contains(w.Body.String(), "seigo_overloaded")
}

const resourceKey = "X-Seigo-Resource-Key"

// Twenty calls for one resource all succeed. The target gets them in the order in which
// they came, with the fence epochs 1 to 20.
func TestQueueServesWritersInOrder(t *testing.T) {
	const writers = 20
	var mu sync.Mutex
	var order []string
	var epochs []uint64
	all := make(chan struct{})
	e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {FenceTokenHeader: true}}, func(w http.ResponseWriter, r *http.Request) {
		<-all // the first call holds the lock until the others wait
		tok, err := protocol.ParseFenceToken(r.Header.Get(protocol.HeaderFenceToken))
		if err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		order, epochs = append(order, r.URL.Path), append(epochs, tok.Epoch)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}, fifo(patient))
	var wg sync.WaitGroup
	for i := range writers {
		path := fmt.Sprintf("/%02d", i)
		wg.Go(func() {
			if w := e.send(t.Context(), "a", "/proxy/api"+path, `{"n":1}`, resourceKey, "acct"); w.Code != http.StatusOK {
				t.Errorf("writer %s: %d %s", path, w.Code, w.Body)
			}
		})
		if i == 0 {
			e.arrived(path)
		} else {
			e.queued(i)
		}
	}
	close(all)
	wg.Wait()
	if len(order) != writers || !slices.IsSorted(order) {
		t.Errorf("served in the order %v", order)
	}
	for i, epoch := range epochs {
		if epoch != uint64(i+1) {
			t.Fatalf("fence epochs %v", epochs)
		}
	}
	e.queued(0)
	e.idle()
}

func (e *overloadEnv) arrived(path string) {
	e.t.Helper()
	for start := time.Now(); e.hit(path) == 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > 20*time.Second {
			e.t.Fatalf("no call at %s", path)
		}
	}
}

// A call that finds no place in line, or no turn in time, gets a 503 before it has a
// run. It can be sent again under the same key.
func TestQueueShedsBeforeARun(t *testing.T) {
	const tool = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{}}}`
	ok := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"content":[]}}`)
	}
	nothing := func(t *testing.T, e *overloadEnv, runs int) {
		t.Helper()
		if got := e.runs(); len(got) != runs {
			t.Fatalf("%d runs, want %d: %+v", len(got), runs, got)
		}
	}
	t.Run("full", func(t *testing.T) {
		q := patient
		q.MaxQueueDepth = 1
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, ok, fifo(q))
		release := e.hold("acct")
		defer release()
		done := make(chan *httptest.ResponseRecorder)
		go func() { done <- e.send(t.Context(), "a", "/proxy/api/1", `{}`, resourceKey, "acct") }()
		e.queued(1)
		if w := e.send(t.Context(), "a", "/proxy/api/2", `{}`, resourceKey, "acct"); !overloaded(w) || !strings.Contains(w.Body.String(), "retry_same") || w.Header().Get("X-Seigo-Run-Id") != "" {
			t.Fatalf("REST: %d %v %s", w.Code, w.Header(), w.Body)
		}
		if w := e.send(t.Context(), "a", "/mcp/api", tool, resourceKey, "acct"); !strings.Contains(w.Body.String(), `"id":7`) || !strings.Contains(w.Body.String(), "seigo_overloaded") {
			t.Fatalf("MCP: %d %s", w.Code, w.Body)
		}
		nothing(t, e, 0)
		// Whoever needs another lock, or none, does not wait.
		for _, h := range [][]string{{resourceKey, "other"}, nil} {
			if w := e.send(t.Context(), "a", "/proxy/api/3"+fmt.Sprint(len(h)), `{}`, h...); w.Code != http.StatusOK {
				t.Fatalf("beside the line: %d %s", w.Code, w.Body)
			}
		}
		release()
		if w := <-done; w.Code != http.StatusOK {
			t.Fatalf("the one that waited: %d %s", w.Code, w.Body)
		}
		if w := e.send(t.Context(), "a", "/proxy/api/2", `{}`, resourceKey, "acct"); w.Code != http.StatusOK || e.hit("/2") != 1 {
			t.Fatalf("again: %d %s", w.Code, w.Body)
		}
	})
	t.Run("tenant", func(t *testing.T) {
		q := patient
		q.MaxTenantQueued = 1
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, ok, fifo(q))
		defer e.hold("x")()
		defer e.hold("y")()
		tok, err := e.s.concurrency.Acquire(t.Context(), guard.LockKey("two", "x"), "other-run", "other", 0, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go e.send(ctx, "a", "/proxy/api/1", `{}`, resourceKey, "x")
		e.queued(1)
		if w := e.send(ctx, "a", "/proxy/api/2", `{}`, resourceKey, "y"); !overloaded(w) {
			t.Fatalf("a second call of the tenant waits: %d %s", w.Code, w.Body)
		}
		done := make(chan *httptest.ResponseRecorder)
		go func() { done <- e.send(ctx, "b", "/proxy/api/3", `{}`, resourceKey, "x") }()
		e.queued(2)
		_ = e.s.concurrency.Abort(ctx, tok)
		if w := <-done; w.Code != http.StatusOK {
			t.Fatalf("another tenant: %d %s", w.Code, w.Body)
		}
	})
	t.Run("late", func(t *testing.T) {
		q := patient
		q.QueueTimeout = "50ms"
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, ok, fifo(q))
		defer e.hold("acct")()
		if w := e.send(t.Context(), "a", "/proxy/api/1", `{}`, resourceKey, "acct"); !overloaded(w) {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		nothing(t, e, 0)
	})
	t.Run("standing", func(t *testing.T) {
		q := patient
		q.CoDelTarget, q.CoDelInterval = "1ms", "10ms"
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(30 * time.Millisecond)
			ok(w, r)
		}, fifo(q))
		release := e.hold("acct")
		defer release()
		const calls = 10
		answers := make(chan *httptest.ResponseRecorder, calls)
		for i := range calls {
			go func() { answers <- e.send(t.Context(), "a", fmt.Sprint("/proxy/api/", i), `{}`, resourceKey, "acct") }()
			e.queued(i + 1)
		}
		release()
		served := 0
		for range calls {
			switch w := <-answers; {
			case w.Code == http.StatusOK:
				served++
			case !overloaded(w):
				t.Errorf("%d %s", w.Code, w.Body)
			}
		}
		if served < 2 || served == calls {
			t.Errorf("%d of %d calls were served", served, calls)
		}
		nothing(t, e, served)
	})
	t.Run("caller leaves", func(t *testing.T) {
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, ok, fifo(patient))
		release := e.hold("acct")
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.send(ctx, "a", "/proxy/api/1", `{}`, resourceKey, "acct")
		}()
		e.queued(1)
		cancel()
		<-done
		if n, _ := e.s.concurrency.QueueLoad(); n != 0 {
			t.Fatalf("%d wait", n)
		}
		release()
		nothing(t, e, 0)
		if e.hit("/1") != 0 {
			t.Fatal("sent for a caller that is gone")
		}
		e.idle()
	})
	t.Run("server stops", func(t *testing.T) {
		e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, ok, fifo(patient))
		defer e.hold("acct")()
		done := make(chan *httptest.ResponseRecorder)
		go func() { done <- e.send(t.Context(), "a", "/proxy/api/1", `{}`, resourceKey, "acct") }()
		e.queued(1)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		begun := time.Now()
		if err := e.s.Drain(ctx); err != nil || time.Since(begun) > 8*time.Second {
			t.Errorf("drained after %s: %v", time.Since(begun), err)
		}
		if w := <-done; !overloaded(w) {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		nothing(t, e, 0)
	})
}

// Only a call that is about to be sent waits.
func TestQueueIsForCallsThatAreSent(t *testing.T) {
	q := patient
	q.QueueTimeout = "300ms"
	stuck := make(chan struct{})
	e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}, "gated": {RequireApproval: true}}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-stuck
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}, fifo(q))
	ctx := t.Context()

	// A repetition of a call that is under way is told so, and of one that is over
	// gets the answer, while others hold the lock.
	done := make(chan *httptest.ResponseRecorder)
	slow := func() *httptest.ResponseRecorder {
		return e.send(ctx, "a", "/proxy/api/slow", `{}`, resourceKey, "acct")
	}
	go func() { done <- slow() }()
	e.arrived("/slow")
	if w := slow(); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "operation_in_flight") {
		t.Errorf("while it runs: %d %s", w.Code, w.Body)
	}
	close(stuck)
	if w := <-done; w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	release := e.hold("acct")
	defer release()
	if w := slow(); w.Code != http.StatusOK || w.Header().Get("X-Seigo-Deduplicated") != "true" {
		t.Errorf("when it is over: %d %s", w.Code, w.Body)
	}

	// A call that a person has to approve waits for the person first.
	w := e.send(ctx, "b", "/proxy/gated/pay", `{}`, resourceKey, "acct")
	run := w.Header().Get("X-Seigo-Run-Id")
	if w.Code != http.StatusAccepted || run == "" {
		t.Fatalf("held: %d %s", w.Code, w.Body)
	}
	tok, err := e.s.concurrency.Acquire(ctx, guard.LockKey("two", "acct"), "other-run", "other", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if w := e.send(ctx, "op", "/v1/runs/"+run+"/approve", ""); !overloaded(w) {
		t.Errorf("approved while the lock is held: %d %s", w.Code, w.Body)
	}
	if r, err := e.store.GetRunByID(ctx, run); err != nil || r.State != store.StateAwaitingApproval {
		t.Fatalf("%+v %v", r, err)
	}
	_ = e.s.concurrency.Abort(ctx, tok)
	if w := e.send(ctx, "op", "/v1/runs/"+run+"/approve", ""); w.Code != http.StatusOK || e.hit("/pay") != 1 {
		t.Errorf("approved again: %d %s", w.Code, w.Body)
	}
}

// Without concurrency_mode: fifo nothing waits.
func TestLockedResourceIsAConflictByDefault(t *testing.T) {
	e := newOverloadEnv(t, config.OverloadConfig{}, map[string]config.TargetConfig{"api": {}}, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	defer e.hold("acct")()
	if w := e.send(t.Context(), "a", "/proxy/api/1", `{}`, resourceKey, "acct"); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "resource_conflict") || w.Header().Get("Retry-After") != "" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if runs := e.runs(); len(runs) != 1 || runs[0].State != store.StateRetryableConflict {
		t.Fatalf("%+v", runs)
	}
}
