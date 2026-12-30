package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// clock is the time of a server under test.
type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// worker is a server whose target "slow" does its work while the test looks at it.
type worker struct {
	*grantWorld
	clock  *clock
	work   func(run store.RunRecord, owner string, generation int64)
	header http.Header
}

func newWorker(t *testing.T, target config.TargetConfig, be store.Backend) *worker {
	t.Helper()
	w := &worker{grantWorld: &grantWorld{t: t}, clock: &clock{at: time.Now().UTC()}}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.sent, w.header = append(w.sent, r.Method), r.Header.Clone()
		w.mu.Unlock()
		runs, err := be.ListRuns(r.Context(), 1)
		if err != nil || len(runs) != 1 {
			t.Errorf("%d runs, %v", len(runs), err)
		} else if w.work != nil {
			gen, _ := strconv.ParseInt(r.Header.Get(protocol.HeaderDispatchGeneration), 10, 64)
			w.work(runs[0], r.Header.Get(protocol.HeaderDispatchOwner), gen)
		}
		_, _ = io.WriteString(rw, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	target.BaseURL = up.URL
	if target.Policy == nil {
		target.Policy = &config.PolicyConfig{Default: config.DefaultAllow}
	}
	w.cfg = &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"slow": target}, AgentTargets: config.Grants{"alice": {"slow"}, "bob": {"slow"}}}
	w.srv = v07Server(t, Options{Config: w.cfg, Store: be, Now: w.clock.now, Auth: AuthConfig{
		AgentTokens: map[string]string{"tok-alice": "alice", "tok-bob": "bob"}, OperatorTokens: map[string]string{"tok-op": "op"}}})
	return w
}

func (w *worker) beat(token string, run store.RunRecord, owner string, generation int64) (int, map[string]any) {
	return w.do(token, http.MethodPost, "/v1/runs/"+run.ID+"/heartbeat", fmt.Sprintf(`{"dispatch_owner":%q,"dispatch_generation":%d}`, owner, generation))
}

func theRun(t *testing.T, be store.Backend) store.RunRecord {
	t.Helper()
	runs, err := be.ListRuns(context.Background(), 2)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0]
}

// The worker keeps its claim with the owner and the generation that the call brought,
// and nobody else can do it for the worker.
func TestHeartbeatEndpoint(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		w := newWorker(t, config.TargetConfig{Timeouts: config.Timeouts{AttemptTimeout: "20s", HeartbeatTimeout: "5s"}}, be)
		// By the clock of the store, so on PostgreSQL about as much passes.
		pass := func(d time.Duration) {
			w.clock.add(d)
			store.PassTime(t, be, d)
		}
		_, own := be.(*store.Store)
		w.work = func(run store.RunRecord, owner string, gen int64) {
			if id := w.header.Get(protocol.HeaderRunID); id != run.ID {
				t.Errorf("the call names the run %q, and it is %q", id, run.ID)
			}
			if owner == "" || owner != run.DispatchOwner || gen != run.DispatchGeneration {
				t.Errorf("the call names the claim %q, %d, and the run has %q, %d", owner, gen, run.DispatchOwner, run.DispatchGeneration)
			}
			pass(4 * time.Second)
			before := theRun(t, be)
			for name, c := range map[string]struct {
				token, owner string
				gen          int64
				want         int
			}{
				"no credential":    {"", owner, gen, http.StatusUnauthorized},
				"another agent":    {"tok-bob", owner, gen, http.StatusForbidden},
				"stale generation": {"tok-alice", owner, gen + 1, http.StatusConflict},
				"another owner":    {"tok-alice", "somebody", gen, http.StatusConflict},
				"no generation":    {"tok-alice", owner, 0, http.StatusBadRequest},
				"no owner":         {"tok-alice", " ", gen, http.StatusBadRequest},
			} {
				code, out := w.beat(c.token, run, c.owner, c.gen)
				if code != c.want || code == http.StatusConflict && out["error"] != feedback.CodeLeaseLost {
					t.Errorf("%s: %d %v", name, code, out)
				}
			}
			if got := theRun(t, be); got.LeaseExpiresAt != before.LeaseExpiresAt || got.LastHeartbeatAt != "" {
				t.Errorf("a refused heartbeat changed the run: %+v", got.Limits)
			}
			if code, _ := w.do("tok-alice", http.MethodPost, "/v1/runs/none/heartbeat", `{"dispatch_owner":"a","dispatch_generation":1}`); code != http.StatusNotFound {
				t.Errorf("a run that is not there: %d", code)
			}
			if code, _ := w.do("tok-alice", http.MethodPost, "/v1/runs/"+run.ID+"/heartbeat", `{"dispatch_owner":"a","dispatch_generation":1,"until":"2100"}`); code != http.StatusBadRequest {
				t.Errorf("an unknown field: %d", code)
			}

			for i, token := range []string{"tok-alice", "tok-op"} {
				code, out := w.beat(token, run, owner, gen)
				got := theRun(t, be)
				ends, err := time.Parse(time.RFC3339Nano, got.LeaseExpiresAt)
				off := ends.Sub(w.clock.now().Add(5 * time.Second))
				if !own {
					off = time.Until(ends) - 5*time.Second
				}
				if code != http.StatusOK || out["lease_expires_at"] != got.LeaseExpiresAt || err != nil || own && off != 0 || off.Abs() > 2*time.Second {
					t.Errorf("%s: %d %v, the lease ends at %s, %s off", token, code, out, got.LeaseExpiresAt, off)
				}
				if i == 0 {
					pass(4 * time.Second)
				}
			}
			// Up to the deadline of the attempt and no further.
			last := map[string]any{}
			for range 20 {
				pass(4 * time.Second)
				code, out := w.beat("tok-alice", run, owner, gen)
				if code != http.StatusOK {
					if code != http.StatusConflict || last["lease_expires_at"] != last["attempt_deadline_at"] {
						t.Errorf("%d %v after %v", code, out, last)
					}
					return
				}
				last = out
			}
			t.Error("the heartbeats keep the claim for ever")
		}
		w.do("tok-alice", http.MethodPost, "/proxy/slow/x", `{"a":1}`)
		if w.arrived() != 1 {
			t.Fatalf("%d calls", w.arrived())
		}
	})
}

// A run in another tenant does not exist for the caller.
func TestHeartbeatStaysInItsTenant(t *testing.T) {
	be := newBackend(t)
	w := newWorker(t, config.TargetConfig{Timeouts: config.Timeouts{HeartbeatTimeout: "5s"}}, be)
	at := w.clock.now().Format(time.RFC3339Nano)
	run := store.RunRecord{ID: "foreign", TenantID: "other", ActionName: "x", IdempotencyKey: "foreign", InputHash: "h", Inputs: map[string]string{"_seigo_submitter": "alice"},
		State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if err := be.CreateRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"tok-alice", "tok-op"} {
		if code, out := w.beat(token, run, "one", 1); code != http.StatusNotFound {
			t.Errorf("%s: %d %v", token, code, out)
		}
	}
}

func newBackend(t *testing.T) store.Backend {
	t.Helper()
	be, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	return be
}

// Without a heartbeat_timeout a target learns nothing of the claim.
func TestClaimIsNamedOnlyForHeartbeats(t *testing.T) {
	be := newBackend(t)
	w := newWorker(t, config.TargetConfig{}, be)
	if code, out := w.do("tok-alice", http.MethodPost, "/proxy/slow/x", `{"a":1}`); code != http.StatusOK {
		t.Fatalf("%d %v", code, out)
	}
	for _, name := range []string{protocol.HeaderRunID, protocol.HeaderDispatchOwner, protocol.HeaderDispatchGeneration} {
		if got := w.header.Values(name); len(got) != 0 {
			t.Errorf("the target got %s: %v", name, got)
		}
	}
}

// The sweep fails what waited for its approval too long, by the clock of the server,
// and no approval sends it any more.
func TestApprovalEndsAtTheTotalDeadline(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be, ctx := open(), context.Background()
		w := newWorker(t, config.TargetConfig{RequireApproval: true, Timeouts: config.Timeouts{TotalDeadline: "10m"}}, be)
		w.do("tok-alice", http.MethodPost, "/proxy/slow/x", `{"a":1}`)
		sweep := func() store.RunRecord {
			t.Helper()
			if err := w.srv.Sweep(ctx, testLeadership(t, be)); err != nil {
				t.Fatal(err)
			}
			return theRun(t, be)
		}
		w.clock.add(10*time.Minute - time.Second)
		if run := sweep(); run.State != store.StateAwaitingApproval {
			t.Fatalf("before the deadline the run is %s: %s", run.State, run.ErrorSummary)
		}
		w.clock.add(time.Second)
		run := sweep()
		if run.State != store.StateFailed || !strings.HasPrefix(run.ErrorSummary, feedback.CodeDeadlinePassed) {
			t.Fatalf("at the deadline the run is %s: %s", run.State, run.ErrorSummary)
		}
		if code, out := w.do("tok-op", http.MethodPost, "/v1/runs/"+run.ID+"/approve", `{"actor":"op"}`); code < 400 || w.arrived() != 0 {
			t.Errorf("approved afterwards: %d %v, %d calls", code, out, w.arrived())
		}
	})
}
