package server

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// waitEnv is one server on a store, with the callers of hardeningTenants.
type waitEnv struct {
	t *testing.T
	s *Server
	attributeEnv
	front *httptest.Server
}

func newWaitEnv(t *testing.T, st store.Backend, change ...func(*config.Config)) *waitEnv {
	t.Helper()
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"api": {BaseURL: "http://127.0.0.1:1", Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}
	for _, f := range change {
		f(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := &waitEnv{t: t, s: New(Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard, Auth: hardeningTenants()})}
	e.front = httptest.NewServer(e.s)
	t.Cleanup(e.front.Close)
	e.attributeEnv = attributeEnv{t: t, s: e.s, url: e.front.URL}
	return e
}

// waitingRun makes a run of agent a that waits for an approval.
func waitingRun(t *testing.T, st store.Backend, id string) {
	t.Helper()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	r := store.RunRecord{ID: id, TenantID: "acme", PrincipalID: "a", ActionName: "x", IdempotencyKey: id, InputHash: "h", State: store.StatePending,
		Inputs: map[string]string{"_seigo_submitter": "a"}, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateRun(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	moveTo(t, st, id, store.StatePending, store.StateAwaitingApproval)
}

func moveTo(t *testing.T, st store.Backend, id, from, to string) {
	t.Helper()
	if ok, err := st.TransitionRunState(context.Background(), id, from, to, "", time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")); err != nil || !ok {
		t.Errorf("%s to %s: %v %v", from, to, ok, err)
	}
}

// inBus waits until n requests wait.
func (e *waitEnv) inBus(n int) {
	e.t.Helper()
	for begun := time.Now(); ; time.Sleep(time.Millisecond) {
		e.s.waits.mu.Lock()
		have := e.s.waits.n
		e.s.waits.mu.Unlock()
		if have == n {
			return
		}
		if time.Since(begun) > 10*time.Second {
			e.t.Fatalf("%d wait, not %d", have, n)
		}
	}
}

// hears waits until the server has its notifications, if its database sends any.
func (e *waitEnv) hears(yes bool) {
	e.t.Helper()
	if _, ok := e.s.store.(runBus); !ok {
		return
	}
	for begun := time.Now(); ; time.Sleep(time.Millisecond) {
		e.s.waits.mu.Lock()
		heard := e.s.waits.heard
		e.s.waits.mu.Unlock()
		if heard == yes {
			return
		}
		if time.Since(begun) > 10*time.Second {
			e.t.Fatalf("notifications: %v, not %v", heard, yes)
		}
	}
}

func stateOf(out map[string]any) string {
	run, _ := out["run"].(map[string]any)
	state, _ := run["State"].(string)
	return state
}

func TestWaitAnswers(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newWaitEnv(t, st)
		waitingRun(t, st, "r")
		begun := time.Now()
		if code, out := e.do("a-token", http.MethodGet, "/v1/runs/r/wait?timeout=300ms", "", nil); code != http.StatusOK || out["settled"] != false || stateOf(out) != store.StateAwaitingApproval {
			t.Fatalf("%d %v", code, out)
		}
		if took := time.Since(begun); took < 300*time.Millisecond || took > 5*time.Second {
			t.Fatalf("waited %s", took)
		}
		if code, out := e.do("a-token", http.MethodGet, "/v1/runs/r/wait?timeout=0s", "", nil); code != http.StatusOK || out["settled"] != false {
			t.Fatalf("%d %v", code, out)
		}
		for _, bad := range []string{"timeout=56s", "timeout=-1s", "timeout=5", "timeout=", "timeout=1s&timeout=2s", "timeuot=1s", "timeout=%zz"} {
			if code, out := e.do("a-token", http.MethodGet, "/v1/runs/r/wait?"+bad, "", nil); code != http.StatusBadRequest {
				t.Errorf("%s: %d %v", bad, code, out)
			}
		}
		// The approval comes while two wait, and the run is sent before it settles.
		var wg sync.WaitGroup
		for _, token := range []string{"a-token", "a-op-token"} {
			wg.Go(func() {
				code, out := e.do(token, http.MethodGet, "/v1/runs/r/wait?timeout=20s", "", nil)
				if code != http.StatusOK || out["settled"] != true || stateOf(out) != store.StateVerified {
					t.Errorf("%s: %d %v", token, code, out)
				}
			})
		}
		e.inBus(2)
		moveTo(t, st, "r", store.StateAwaitingApproval, store.StateDispatched)
		time.Sleep(120 * time.Millisecond)
		e.inBus(2) // this state is not the last one
		moveTo(t, st, "r", store.StateDispatched, store.StateVerified)
		begun = time.Now()
		wg.Wait()
		if code, out := e.do("a-token", http.MethodGet, "/v1/runs/r/wait", "", nil); code != http.StatusOK || out["settled"] != true || time.Since(begun) > 10*time.Second {
			t.Fatalf("%d %v after %s", code, out, time.Since(begun))
		}
	})
}

// Nobody waits for a run that they may not read, and nothing is registered for them.
func TestWaitKeepsTenantsApart(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newWaitEnv(t, st)
		waitingRun(t, st, "r")
		for token, want := range map[string]int{"b-token": 404, "b-op-token": 404, "a2-token": 403, "nobody": 401} {
			begun := time.Now()
			code, out := e.do(token, http.MethodGet, "/v1/runs/r/wait?timeout=20s", "", nil)
			if code != want || out["run"] != nil || time.Since(begun) > 10*time.Second {
				t.Errorf("%s: %d %v", token, code, out)
			}
		}
		if code, _ := e.do("a-token", http.MethodGet, "/v1/runs/none/wait?timeout=20s", "", nil); code != http.StatusNotFound {
			t.Errorf("no such run: %d", code)
		}
		if _, err := st.(store.RelationalStore).BeginLife(t.Context(), store.AuthorityLease, time.Now()); err != nil {
			t.Fatal(err)
		}
		if n, err := st.(store.RelationalStore).RetireAwakeables(t.Context(), time.Now()); err != nil || n != 0 {
			t.Fatalf("%d awakeables: %v", n, err)
		}
	})
}

// The run settles at any moment of the request: before it, between its steps, and
// while it waits. Whoever missed it would sit there until the timeout.
func TestWaitLosesNoWakeUp(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newWaitEnv(t, st)
		const runs = 120
		for i := range runs {
			waitingRun(t, st, fmt.Sprint("r", i))
		}
		var wg sync.WaitGroup
		places := make(chan struct{}, 24)
		for i := range runs {
			places <- struct{}{}
			wg.Go(func() {
				defer func() { <-places }()
				id := fmt.Sprint("r", i)
				var both sync.WaitGroup
				both.Go(func() {
					time.Sleep(time.Duration(rand.IntN(30)) * time.Millisecond)
					moveTo(t, st, id, store.StateAwaitingApproval, store.StateFailed)
				})
				begun := time.Now()
				code, out := e.do("a-token", http.MethodGet, "/v1/runs/"+id+"/wait?timeout=50s", "", nil)
				if code != http.StatusOK || out["settled"] != true || time.Since(begun) > 20*time.Second {
					t.Errorf("%s: %d %v after %s", id, code, out["settled"], time.Since(begun))
				}
				both.Wait()
			})
		}
		wg.Wait()
		e.inBus(0)
		noneStay(t, e.s.waits) // no goroutine stays when nobody waits
	})
}

// waitHook changes a run between the steps of a wait.
type waitHook struct {
	store.Backend
	before, after func()
}

func (h waitHook) RegisterAwakeable(ctx context.Context, a store.Awakeable) (string, error) {
	h.before()
	defer h.after()
	return h.Backend.RegisterAwakeable(ctx, a)
}

// The poll of the bus is off here, so only the order of the steps can help.
func TestWaitSeesAChangeBetweenItsSteps(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	waitingRun(t, st, "before")
	waitingRun(t, st, "after")
	nothing := func() {}
	for id, h := range map[string]waitHook{
		"before": {st, func() { moveTo(t, st, "before", store.StateAwaitingApproval, store.StateFailed) }, nothing},
		"after":  {st, nothing, nothing},
	} {
		e := newWaitEnv(t, st)
		if id == "after" {
			h.after = func() {
				moveTo(t, st, id, store.StateAwaitingApproval, store.StateFailed)
				e.s.waits.changed(id) // the notification comes before the waiter sleeps
			}
		}
		e.s.store = h
		e.s.waits.store = deafStore{st}
		begun := time.Now()
		if err := e.s.waitForRun(t.Context(), id, 10*time.Second); err != nil || time.Since(begun) > 5*time.Second {
			t.Errorf("%s: %v after %s", id, err, time.Since(begun))
		}
	}
}

// deafStore tells the bus nothing.
type deafStore struct{ store.Backend }

func (deafStore) RunStates(context.Context, []string) (map[string]string, error) {
	return nil, context.DeadlineExceeded
}

// One server changes the run, and another one, with connections of its own, wakes its
// waiter long before it would read the database by itself.
func TestWaitWakesAcrossServers(t *testing.T) {
	dsn := store.TestPostgres(t)
	open := func() *store.PostgresStore {
		pg, err := store.OpenPostgres(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.Close() })
		return pg
	}
	here, there := open(), open()
	e := newWaitEnv(t, here)
	const rounds = 41
	for i := range rounds + 1 {
		waitingRun(t, there, fmt.Sprint("r", i))
	}
	// One who waits all the time keeps the connection open.
	var keep sync.WaitGroup
	keep.Go(func() { e.do("a-token", http.MethodGet, fmt.Sprintf("/v1/runs/r%d/wait?timeout=50s", rounds), "", nil) })
	e.inBus(1)
	e.hears(true)
	var took []time.Duration
	for i := range rounds {
		id := fmt.Sprint("r", i)
		done := make(chan time.Time, 1)
		go func() {
			if code, out := e.do("a-token", http.MethodGet, "/v1/runs/"+id+"/wait?timeout=50s", "", nil); code != http.StatusOK || out["settled"] != true {
				t.Errorf("%s: %d %v", id, code, out)
			}
			done <- time.Now()
		}()
		e.inBus(2)
		e.awaits(id)
		begun := time.Now()
		moveTo(t, there, id, store.StateAwaitingApproval, store.StateFailed)
		took = append(took, (<-done).Sub(begun))
	}
	moveTo(t, there, fmt.Sprint("r", rounds), store.StateAwaitingApproval, store.StateFailed)
	keep.Wait()
	slices.Sort(took)
	t.Logf("from the start of the change to the answer: median %s, longest %s", took[rounds/2], took[rounds-1])
	if took[rounds/2] >= 50*time.Millisecond {
		t.Errorf("the median is %s", took[rounds/2])
	}
}

// awaits waits until somebody sleeps for run.
func (e *waitEnv) awaits(run string) {
	e.t.Helper()
	for begun := time.Now(); time.Since(begun) < 10*time.Second; time.Sleep(time.Millisecond) {
		e.s.waits.mu.Lock()
		asleep := false
		for w := range e.s.waits.waiters[run] {
			asleep = w.seen != ""
		}
		e.s.waits.mu.Unlock()
		if asleep {
			return
		}
	}
	e.t.Fatalf("nobody waits for %s", run)
}

// A server that loses its connection reads the database until it has another.
func TestWaitOutlivesABrokenConnection(t *testing.T) {
	dsn := store.TestPostgres(t)
	pg, err := store.OpenPostgres(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Close() }()
	e := newWaitEnv(t, pg)
	admin, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	waitingRun(t, pg, "r1")
	waitingRun(t, pg, "r2")
	answered := func(id string) <-chan struct{} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if code, out := e.do("a-token", http.MethodGet, "/v1/runs/"+id+"/wait?timeout=50s", "", nil); code != http.StatusOK || out["settled"] != true {
				t.Errorf("%s: %d %v", id, code, out)
			}
		}()
		return done
	}
	first, second := answered("r1"), answered("r2")
	e.inBus(2)
	e.hears(true)
	kill := `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE query = 'LISTEN seigo_runs' AND datname = current_database()`
	var n int
	if err := admin.QueryRow(t.Context(), kill).Scan(&n); err != nil || n == 0 {
		t.Fatal(n, err)
	}
	moveTo(t, pg, "r1", store.StateAwaitingApproval, store.StateFailed)
	select {
	case <-first:
	case <-time.After(20 * time.Second):
		t.Fatal("the change is lost")
	}
	e.hears(true) // again
	moveTo(t, pg, "r2", store.StateAwaitingApproval, store.StateFailed)
	<-second
	noneStay(t, e.s.waits)
}

// noneStay fails if a goroutine of the bus outlives the last waiter.
func noneStay(t *testing.T, b *waitBus) {
	t.Helper()
	gone := make(chan struct{})
	go func() {
		b.alive.Wait()
		close(gone)
	}()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the goroutines of the bus stay after the last waiter")
	}
}

// A server that stops answers those who wait at once.
func TestShutdownEndsWaits(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open()
		e := newWaitEnv(t, st)
		waitingRun(t, st, "r")
		type answer struct {
			code int
			out  map[string]any
		}
		done := make(chan answer, 1)
		go func() {
			code, out := e.do("a-token", http.MethodGet, "/v1/runs/r/wait?timeout=50s", "", nil)
			done <- answer{code, out}
		}()
		e.awaits("r")
		begun := time.Now()
		if err := e.s.Shutdown(e.front.Config, time.Minute); err != nil {
			t.Fatal(err)
		}
		a := <-done
		if a.code != http.StatusOK || a.out["settled"] != false || time.Since(begun) > 10*time.Second {
			t.Fatalf("%d %v after %s", a.code, a.out, time.Since(begun))
		}
		noneStay(t, e.s.waits)
	})
}

// Those who wait have places of their own, and one caller cannot have all. Whoever
// hangs up gives the place back.
func TestWaitsAreBounded(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	e := newWaitEnv(t, st, func(c *config.Config) {
		c.Overload = &config.OverloadConfig{WaitSlots: 4, DataSlots: 1, QueueWait: "50ms"}
	})
	waitingRun(t, st, "r")
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	wait := func(ctx context.Context, token, timeout string) int {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.url+"/v1/runs/r/wait?timeout="+timeout, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { wait(ctx, "a-token", "50s") })
	}
	e.inBus(3)
	if code := wait(t.Context(), "a-token", "10ms"); code != http.StatusServiceUnavailable {
		t.Errorf("a fourth place for one caller: %d", code)
	}
	if code := wait(t.Context(), "a-op-token", "10ms"); code != http.StatusOK {
		t.Errorf("another caller: %d", code)
	}
	if code, _ := e.do("a-token", http.MethodGet, "/v1/runs/r", "", nil); code != http.StatusOK {
		t.Errorf("the only data slot is taken by a wait: %d", code)
	}
	hangUp()
	wg.Wait()
	e.inBus(0)
	noneStay(t, e.s.waits)
	if code := wait(t.Context(), "a-token", "10ms"); code != http.StatusOK {
		t.Errorf("the places are not free again: %d", code)
	}
	// The bus has a bound of its own.
	for range 4 {
		if w := e.s.waits.join("r"); w == nil {
			t.Fatal("no room")
		} else {
			defer e.s.waits.leave(w)
		}
	}
	if e.s.waits.join("r") != nil {
		t.Error("the bus takes more than it may")
	}
}
