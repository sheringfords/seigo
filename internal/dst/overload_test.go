package dst_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// Overload in virtual time (testing/synctest). The arrivals and service times come from
// a seed, so a run can be repeated exactly.

// call is one call of a simulated load.
type call struct {
	at, takes time.Duration // when it arrives, and how long it holds its lock

	tries  int
	ok     bool
	waited time.Duration // in line, at the try that was served
	ended  time.Duration
}

// exp draws from an exponential distribution.
func exp(rng *dst.SimRNG, mean time.Duration) time.Duration {
	return max(1, time.Duration(-math.Log(1-rng.Float64())*float64(mean)))
}

// poisson is the arrivals of a phase that offers load times what one lock can serve.
func poisson(rng *dst.SimRNG, from, to, service time.Duration, load float64) (out []*call) {
	for at := from; ; {
		at += exp(rng, time.Duration(float64(service)/load))
		if at >= to {
			return out
		}
		out = append(out, &call{at: at, takes: exp(rng, service)})
	}
}

// runLine lets the calls compete for one key. A call that is turned away comes again
// after a second, as Retry-After says, up to tries times in all.
func runLine(t *testing.T, calls []*call, o concurrency.QueueOptions, tries int) {
	synctest.Test(t, func(t *testing.T) {
		c := concurrency.NewController()
		c.UseQueue(o)
		start := time.Now()
		var wg sync.WaitGroup
		for i, one := range calls {
			wg.Go(func() {
				time.Sleep(one.at)
				for one.tries < tries && !one.ok {
					if one.tries++; one.tries > 1 {
						time.Sleep(time.Second + time.Duration(i)*time.Microsecond) // no two at the same moment
					}
					begun := time.Now()
					who := concurrency.Claimant{RunID: fmt.Sprint("run-", i), AgentID: "agent"}
					toks, err := c.AcquireAll(t.Context(), who, []concurrency.LockRequest{{ResourceKey: "k"}}, time.Minute)
					if err != nil {
						if !errors.Is(err, concurrency.ErrQueueShed) {
							t.Error(err)
						}
						continue
					}
					one.waited = time.Since(begun)
					time.Sleep(one.takes)
					if _, err := c.Commit(t.Context(), toks[0]); err != nil {
						t.Error(err)
					}
					one.ok = true
				}
				one.ended = time.Since(start)
			})
		}
		wg.Wait()
	})
}

type summary struct {
	calls, served, repeated int
	mean, worst             time.Duration // wait of those that were served
}

func summarize(calls []*call, from, to time.Duration) (s summary) {
	var sum time.Duration
	for _, c := range calls {
		if c.at < from || c.at >= to {
			continue
		}
		s.calls++
		if c.tries > 1 {
			s.repeated++
		}
		if c.ok {
			s.served++
			sum += c.waited
			s.worst = max(s.worst, c.waited)
		}
	}
	s.mean = sum / time.Duration(max(s.served, 1))
	return s
}

func queue(codel bool) concurrency.QueueOptions {
	o := concurrency.QueueOptions{Depth: 1000, PerTenant: 1000, Timeout: 5 * time.Second}
	if codel {
		o.Shedder = func() concurrency.Shedder {
			return admission.NewCoDel(admission.DefaultCoDelTarget, admission.DefaultCoDelInterval)
		}
	}
	return o
}

// A burst that drains within an interval loses nobody. Work that keeps coming faster
// than it is done is cut, and the lock stays busy all the same.
func TestCoDelGoodBurstVsStandingQueue(t *testing.T) {
	rng := dst.NewSimRNG(41)
	const service = 2 * time.Millisecond
	var bursts, standing []*call
	for b := range 50 { // 30 calls at once take 60 ms, and there are 250 ms to the next burst
		for range 30 {
			bursts = append(bursts, &call{at: time.Duration(b)*250*time.Millisecond + rng.Jitter(time.Millisecond, 0.5), takes: service})
		}
	}
	runLine(t, bursts, queue(true), 1)
	if s := summarize(bursts, 0, time.Hour); s.served != s.calls || s.worst < 50*time.Millisecond {
		t.Errorf("bursts: %+v", s)
	}
	const long = 10 * time.Second
	for at := time.Duration(0); at < long; at += service / 2 { // twice what the lock can serve
		standing = append(standing, &call{at: at + rng.Jitter(service/4, 0.5), takes: service})
	}
	runLine(t, standing, queue(true), 1)
	s := summarize(standing, 0, long)
	last := summarize(standing, long-time.Second, long)
	if s.served == s.calls || s.served < int(long/service)*95/100 {
		t.Errorf("standing queue: %+v", s)
	}
	uncut := make([]*call, len(standing))
	for i, c := range standing {
		uncut[i] = &call{at: c.at, takes: c.takes}
	}
	runLine(t, uncut, queue(false), 1)
	without := summarize(uncut, long-time.Second, long)
	if last.mean > without.mean/2 {
		t.Errorf("in the last second a call waits %s with CoDel and %s without", last.mean, without.mean)
	}
	t.Logf("standing queue: %+v; in the last second a call waits %s, and %s without CoDel", s, last.mean, without.mean)
}

// A burst of three times what a lock can serve comes and goes. Those who are turned away
// come again, which is what keeps a system down after its trigger is gone. Here the
// waits are what they were before once the lock has caught up, near Kingman's formula
// for a queue at that load.
func TestDST_KingmanBurstOverloadNoMetastability(t *testing.T) {
	const (
		service = 10 * time.Millisecond
		load    = 0.6
		burst   = 60 * time.Second
		calm    = 63 * time.Second
		// The burst brings 9 s of work in 3 s. Of the 6 s that are left, the lock does
		// 0.4 s each second beside the usual load: 15 s, and a few more for the retries.
		recovered = 83 * time.Second
		end       = 143 * time.Second
	)
	for seed := range uint64(6) {
		arrive := func() []*call {
			rng := dst.NewSimRNG(seed + 1)
			calls := poisson(rng, 0, burst, service, load)
			calls = append(calls, poisson(rng, burst, calm, service, 3)...)
			return append(calls, poisson(rng, calm, end, service, load)...)
		}
		calls := arrive()
		runLine(t, calls, queue(true), 6)
		// Kingman: E[W] = rho/(1-rho) * (ca^2+cs^2)/2 * service, with ca = cs = 1 for
		// arrivals and service times that are exponential.
		kingman := time.Duration(load / (1 - load) * float64(service))
		before, during, after := summarize(calls, 0, burst), summarize(calls, burst, calm), summarize(calls, recovered, end)
		if before.mean > 2*kingman || after.mean > 2*kingman {
			t.Errorf("seed %d: a call waits %s before the burst and %s after it, Kingman says %s", seed, before.mean, after.mean, kingman)
		}
		if after.served < after.calls*99/100 {
			t.Errorf("seed %d: after the burst: %+v", seed, after)
		}
		uncut := arrive()
		runLine(t, uncut, queue(false), 6)
		if without := summarize(uncut, burst, calm); during.mean >= without.mean || during.repeated == 0 {
			t.Errorf("seed %d: in the burst %+v, without CoDel %+v", seed, during, without)
		}
		t.Logf("seed %d: before %+v, burst %+v, after %+v", seed, before, during, after)

		again := arrive()
		runLine(t, again, queue(true), 6)
		for i := range calls {
			if *calls[i] != *again[i] {
				t.Fatalf("seed %d is not deterministic: call %d: %+v and %+v", seed, i, *calls[i], *again[i])
			}
		}
	}
}

// However much one tenant sends, a tenant within its share always finds room.
func TestByteBudgetNoTenantStarvation(t *testing.T) {
	const kib = 1 << 10
	for seed := range uint64(20) {
		run := func() (trace string, greedyShed int) {
			clock, rng := dst.NewSimClock(time.Time{}), dst.NewSimRNG(seed+1)
			sched := dst.NewScheduler(rng.Uint64(), clock)
			budget := admission.NewByteBudget(8*1024*kib, 1024*kib)
			for tenant := range 6 {
				for agent := range 6 {
					greedy := tenant == 0
					o := admission.Owner{Tenant: fmt.Sprint("tenant-", tenant), Agent: fmt.Sprint("agent-", agent)}
					draws := rng.Fork(o.Tenant + o.Agent)
					sched.Go(o.Tenant+"/"+o.Agent, func(task *dst.Task) {
						for range 50 {
							// Six calm agents need 6*160 KiB at most, within the share of 1 MiB.
							size := int64(1+draws.Intn(160)) * kib
							if greedy {
								size = int64(1+draws.Intn(1024)) * kib
							}
							h := budget.Hold(o)
							if !h.Grow(size) {
								if !greedy {
									t.Errorf("seed %d: %v found no room for %d KiB: %+v", seed, o, size/kib, budget.Load())
								}
								greedyShed++
							}
							if l := budget.Load(); l.Used > l.Limit {
								t.Errorf("seed %d: %+v", seed, l)
							}
							task.Sleep(draws.Jitter(10*time.Millisecond, 0.9))
							h.Release()
							task.Yield()
						}
					})
				}
			}
			if err := sched.Run(1 << 20); err != nil {
				t.Fatal(err)
			}
			if l := budget.Load(); l.Used != 0 {
				t.Errorf("seed %d: %d bytes left", seed, l.Used)
			}
			return sched.TraceHash(), greedyShed
		}
		trace, shed := run()
		if again, _ := run(); again != trace {
			t.Errorf("seed %d is not deterministic", seed)
		}
		if shed == 0 {
			t.Errorf("seed %d: the greedy tenant always found room, so the test shows nothing", seed)
		}
	}
}

// While calls that wait for a lock fill the whole data lane, nobody waits for a slot of
// the control lane.
func TestControlPlaneLaneIsolationUnderSaturation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, q := config.DefaultOverload, config.DefaultLockQueue
		data := admission.NewBulkhead(l.Data, (3*l.Data+3)/4, l.Wait)
		data.UseCoDel(q.Target, q.Interval)
		control := admission.NewBulkhead(l.Control, l.Control, l.Wait)
		c := concurrency.NewController()
		c.UseQueue(concurrency.QueueOptions{Depth: q.Depth, PerTenant: q.PerTenant, Timeout: q.Timeout})
		rng := dst.NewSimRNG(23)
		ctx, stop := context.WithCancel(t.Context())
		full := 0
		for agent := range 4 {
			draws := rng.Fork(fmt.Sprint(agent))
			go func() {
				for n := 0; ctx.Err() == nil; n++ {
					go func() {
						o := admission.Owner{Agent: fmt.Sprint("agent-", agent)}
						leave, ok := data.Enter(ctx, o)
						if !ok {
							return
						}
						defer leave()
						toks, err := c.AcquireAll(ctx, concurrency.Claimant{RunID: fmt.Sprint(agent, "-", n), AgentID: o.Agent},
							[]concurrency.LockRequest{{ResourceKey: "hot"}}, time.Minute)
						if err != nil {
							return
						}
						time.Sleep(500 * time.Millisecond) // a slow target
						_ = c.Abort(ctx, toks[0])
					}()
					time.Sleep(exp(draws, 20*time.Millisecond))
				}
			}()
		}
		time.Sleep(2 * time.Second)
		for i := range 200 {
			if data.Load().Used == int64(l.Data) {
				full++
			}
			begun := time.Now()
			leave, ok := control.Enter(ctx, admission.Owner{Agent: "operator"})
			if !ok || time.Since(begun) != 0 {
				t.Fatalf("operator %d waited %s for a slot (%v)", i, time.Since(begun), ok)
			}
			time.Sleep(5 * time.Millisecond)
			leave()
			time.Sleep(exp(rng, 50*time.Millisecond))
		}
		if full < 150 {
			t.Errorf("the data lane was full at %d of 200 looks: the test shows little", full)
		}
		stop()
		time.Sleep(time.Minute)
		if n, _ := c.QueueLoad(); n != 0 || data.Load().Used != 0 || control.Load().Used != 0 {
			t.Errorf("left behind: %d waiting, %+v, %+v", n, data.Load(), control.Load())
		}
	})
}

// A whole server in virtual time: agents storm one resource of a slow target, and an
// operator stops them. The control plane answers at once at every moment of the storm,
// and a call is either served, or turned away without a run.
func TestDST_ControlPlaneLivenessUnderWriteStorm(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		var mu sync.Mutex
		reached, atOnce, most := 0, 0, 0
		target := roundTrip(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			reached++
			atOnce++
			most = max(most, atOnce)
			mu.Unlock()
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			atOnce--
			mu.Unlock()
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: r}, nil
		})
		cfg := &config.Config{Version: 1, ConcurrencyMode: config.ModeFIFO, Targets: map[string]config.TargetConfig{
			"api": {BaseURL: "http://target.test", Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		s := server.New(server.Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard,
			HTTPClient: &http.Client{Transport: target}, Auth: server.AuthConfig{
				AgentTokens:    map[string]string{"a": "agent-a", "b": "agent-b", "c": "agent-c"},
				OperatorTokens: map[string]string{"op": "operator"}}})
		send := func(token, method, path, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-Seigo-Resource-Key", "ledger")
			w := httptest.NewRecorder()
			testintent.Add(r)
			s.ServeHTTP(w, r)
			return w
		}
		rng := dst.NewSimRNG(7)
		answers := map[int]int{}
		var wg sync.WaitGroup
		for _, agent := range []string{"a", "b", "c"} {
			draws := rng.Fork(agent)
			wg.Go(func() {
				for n := range 120 { // of each agent, for about 6 seconds
					wg.Go(func() {
						w := send(agent, "POST", fmt.Sprintf("/proxy/api/%s/%d", agent, n), `{"n":1}`)
						if w.Code == http.StatusServiceUnavailable && (w.Header().Get("Retry-After") == "" || w.Header().Get("X-Seigo-Run-Id") != "") {
							t.Errorf("turned away with %v", w.Header())
						}
						mu.Lock()
						answers[w.Code]++
						mu.Unlock()
					})
					time.Sleep(exp(draws, 50*time.Millisecond))
				}
			})
		}
		var worst time.Duration
		for i := range 40 {
			time.Sleep(exp(rng, 100*time.Millisecond))
			for _, c := range [][3]string{{"POST", "/v1/quarantine", fmt.Sprintf(`{"target":"stray-%d","reason":"storm"}`, i)}, {"GET", "/v1/quarantine", ""}, {"GET", "/v1/runs?limit=5", ""}} {
				begun := time.Now()
				if w := send("op", c[0], c[1], c[2]); w.Code != http.StatusOK {
					t.Errorf("%s %s: %d %s", c[0], c[1], w.Code, w.Body)
				}
				worst = max(worst, time.Since(begun))
			}
		}
		// In virtual time only waiting takes time.
		if worst > 20*time.Millisecond {
			t.Errorf("an operator waited %s", worst)
		}
		wg.Wait()
		if answers[200] == 0 || answers[503] == 0 || answers[200]+answers[503] != 360 {
			t.Errorf("answers: %v", answers)
		}
		runs, err := st.ListRuns(t.Context(), 1000)
		if err != nil {
			t.Fatal(err)
		}
		if len(runs) != answers[200] || reached != answers[200] || most != 1 {
			t.Errorf("%d runs, %d calls at the target, %d at once, answers %v", len(runs), reached, most, answers)
		}
		// The agent is stopped now.
		if w := send("op", "POST", "/v1/quarantine", `{"target":"agent-a","reason":"storm"}`); w.Code != http.StatusOK {
			t.Errorf("%d %s", w.Code, w.Body)
		}
		if w := send("a", "POST", "/proxy/api/late", `{}`); w.Code != http.StatusForbidden {
			t.Errorf("after the quarantine: %d %s", w.Code, w.Body)
		}
		var health struct {
			Queue struct{ Waiting, Shed int } `json:"resource_queue"`
		}
		if w := send("op", "GET", "/v1/health?deep=1", ""); json.Unmarshal(w.Body.Bytes(), &health) != nil || health.Queue.Waiting != 0 || health.Queue.Shed == 0 {
			t.Errorf("health: %s", w.Body)
		}
		if err := s.Drain(t.Context()); err != nil {
			t.Error(err)
		}
		t.Logf("answers %v, the slowest answer to an operator took %s", answers, worst)
	})
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The process that holds a lock is killed. When the lock ends, the first in line gets it
// with the next fence epoch, and the second one after that. A holder that was only
// stopped, and wakes up then, changes nothing.
func TestDST_CrashedHolderWakesTheFirstWaiter(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for seed := range uint64(5) {
		clock, rng := dst.NewSimClock(time.Time{}), dst.NewSimRNG(seed+1)
		key := []concurrency.LockRequest{{ResourceKey: fmt.Sprint("ledger-", seed)}}
		process := func(be store.Backend) *concurrency.Controller {
			c := concurrency.NewControllerWithBackend(be)
			c.UseClock(clock.Now, clock.After)
			c.UseQueue(concurrency.QueueOptions{Depth: 10, PerTenant: 10, Timeout: 2 * time.Minute})
			return c
		}
		first := dst.NewFaultyBackend(st, nil)
		dying, stopped, alive := process(first), process(st), process(st)
		ttl := 10*time.Second + time.Duration(rng.Intn(20000))*time.Millisecond
		dead, err := dying.AcquireAll(t.Context(), concurrency.Claimant{RunID: "dead"}, key, ttl)
		if err != nil {
			t.Fatal(err)
		}
		begun := clock.Now()
		clock.Advance(rng.Jitter(time.Second, 0.5))
		type turn struct {
			n   int
			tok concurrency.FenceToken
			at  time.Duration
			err error
		}
		turns := make(chan turn, 3)
		for n := range 3 {
			go func() {
				toks, err := alive.AcquireAll(t.Context(), concurrency.Claimant{RunID: fmt.Sprint("run-", n), AgentID: "a"}, key, ttl)
				if err != nil {
					turns <- turn{n: n, err: err}
					return
				}
				turns <- turn{n, toks[0], clock.Since(begun), nil}
			}()
			for waiting := 0; waiting != n+1; waiting, _ = alive.QueueLoad() {
				time.Sleep(time.Millisecond)
			}
		}
		first.Kill()
		if _, err := dying.Commit(t.Context(), dead[0]); !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatal(err)
		}
		next := func() turn {
			got := <-turns
			if got.err != nil {
				t.Fatal(got.err)
			}
			return got
		}
		ends := begun.Add(ttl)
		for len(turns) == 0 && clock.Now().Before(ends) {
			// Each of the four calls has a timer for its patience, and the first in line one
			// for its next look at the lock.
			clock.BlockUntil(5)
			clock.RunNext()
		}
		one := next()
		if one.n != 0 || one.tok.FenceEpoch != dead[0].FenceEpoch+1 || one.at < ttl || one.at > ttl+time.Second {
			t.Fatalf("seed %d: after %s number %d with epoch %d; the lock lasted %s", seed, one.at, one.n, one.tok.FenceEpoch, ttl)
		}
		// Its store works again, and its token does not.
		if _, err := stopped.Commit(t.Context(), dead[0]); !errors.Is(err, concurrency.ErrInvalidFence) {
			t.Fatalf("seed %d: the dead holder committed: %v", seed, err)
		}
		if err := stopped.Abort(t.Context(), dead[0]); err != nil || alive.ValidateFence(t.Context(), one.tok) != nil {
			t.Fatalf("seed %d: the dead holder freed the lock of its successor: %v", seed, err)
		}
		epochs := []uint64{one.tok.FenceEpoch}
		for held := one; len(epochs) < 3; {
			if _, err := alive.Commit(t.Context(), held.tok); err != nil {
				t.Fatal(err)
			}
			held = next()
			if held.n != len(epochs) {
				t.Fatalf("seed %d: number %d came after %v", seed, held.n, epochs)
			}
			epochs = append(epochs, held.tok.FenceEpoch)
		}
		if !slices.Equal(epochs, []uint64{2, 3, 4}) {
			t.Fatalf("seed %d: fence epochs %v", seed, epochs)
		}
	}
}
