package sim

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

// A worker is silent for longer than its heartbeat timeout while the target still has
// its request. Another server ends the claim. The late success of the worker settles the
// run at the same generation, and until then nobody sends the call again on the word of a probe before the attempt
// timeout and its grace have passed since the claim ended. The target knows no keys,
// so a second call would be applied.
func TestStalledWorkerIsFencedOutInSimulation(t *testing.T) {
	const attempt, heartbeat, grace = 30 * time.Second, 5 * time.Second, 5 * time.Second
	for seed := uint64(1); seed <= 8; seed++ {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			ctx := context.Background()
			applied, written, calls := 0, false, 0
			var stall func()
			target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if !written {
						w.WriteHeader(http.StatusNotFound)
					}
					_, _ = io.WriteString(w, `{"status":"committed"}`)
					return
				}
				calls++
				if calls == 1 {
					stall()
				}
				applied++
				written = true
				_, _ = io.WriteString(w, `{"ok":true}`)
			})
			env, err := dst.NewEnv(seed, dst.FaultConfig{}, target, nil)
			if err != nil {
				t.Fatal(err)
			}
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			const base = "http://dst-target.internal"
			probe := config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", URL: base + "/v1/status/{{.idempotency_key}}", CommittedStatus: []int{200}, AbsentStatus: []int{404}}
			cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {
				BaseURL: base, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable", AllowTimedAbsentRetry: true, Reconcile: &probe,
				Timeouts: config.Timeouts{AttemptTimeout: attempt.String(), HeartbeatTimeout: heartbeat.String()},
			}}}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			life := func(name string) *server.Server {
				return server.New(server.Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: env.Identity, HTTPClient: env.HTTP, OwnerID: name, Now: env.Clock.Now,
					NewRunID: func() string { return fmt.Sprintf("run_%016x", env.RNG.Uint64()) },
					Drivers:  map[string]reconcile.Driver{"pay": &reconcile.HTTPDriver{URL: probe.URL, JSONField: probe.JSONField, JSONEquals: probe.JSONEquals, CommittedStatus: probe.CommittedStatus, AbsentStatus: probe.AbsentStatus, Timeout: time.Second, Client: env.HTTP}}})
			}
			first, second := life("first"), life("second")
			do := func(s *server.Server, path, body string) int {
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-Seigo-Key", "one")
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, r)
				return rec.Code
			}
			submit := func(s *server.Server) int { return do(s, "/proxy/pay/v1/charges", `{"amount":1}`) }
			run := func() store.RunRecord {
				t.Helper()
				r, err := st.GetRunByIdempotencyKey(ctx, "one")
				if err != nil {
					t.Fatal(err)
				}
				return *r
			}
			sweep := func() {
				t.Helper()
				leader, err := store.NewLeader(st, "sweeper", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				lead, won, err := leader.TryAcquire(ctx)
				if err != nil || !won {
					t.Fatal(won, err)
				}
				if err := second.Sweep(ctx, lead); err != nil {
					t.Fatal(err)
				}
				if err := leader.Release(ctx); err != nil {
					t.Fatal(err)
				}
			}
			held := func(when string) {
				t.Helper()
				if r := run(); r.State != store.StateUncertain || r.DispatchGeneration != 1 || calls != 1 {
					t.Fatalf("%s: the run is %s, generation %d, %d calls", when, r.State, r.DispatchGeneration, calls)
				}
			}

			stall = func() {
				env.Clock.Advance(heartbeat - time.Second)
				sweep()
				if r := run(); r.State != store.StateDispatched {
					t.Fatalf("before the heartbeat timeout the run is %s", r.State)
				}
				env.Clock.Advance(time.Second + time.Duration(env.RNG.Intn(5))*time.Second)
				sweep()
				held("after the heartbeat timeout")
				// The probe finds nothing at any time in the window: the request is on its way.
				rest := attempt + grace - time.Second
				for rest > 0 {
					submit(second)
					do(second, "/v1/runs/"+run().ID+"/probe", "")
					held("in the quiescence window")
					step := min(rest, time.Duration(1+env.RNG.Intn(12))*time.Second)
					env.Clock.Advance(step)
					rest -= step
				}
				submit(second)
				held("one second before the window ends")
			}
			submit(first)
			if r := run(); r.State != store.StateReconciled || r.ReconciliationDisposition != store.DispositionSucceeded || r.DispatchGeneration != 1 || calls != 1 {
				t.Fatalf("after the late success the run is %s (%s), generation %d, %d calls", r.State, r.ReconciliationDisposition, r.DispatchGeneration, calls)
			}

			env.Clock.Advance(time.Minute)
			submit(second)
			if r := run(); r.State != store.StateReconciled || r.ReconciliationDisposition != store.DispositionSucceeded || calls != 1 || applied != 1 {
				t.Fatalf("the run ended as %s (%s) after %d calls, applied %d times", r.State, r.ReconciliationDisposition, calls, applied)
			}
			events, err := st.ListEvents(ctx, run().ID)
			if err != nil {
				t.Fatal(err)
			}
			late := 0
			for _, ev := range events {
				if ev.EventType != proof.EventTargetReported {
					continue
				}
				if late++; !strings.Contains(ev.Summary, "after the claim of this generation had ended") {
					t.Errorf("the evidence does not say that the answer was late: %s", ev.Summary)
				}
			}
			if late != 1 {
				t.Errorf("%d reports of the target in the evidence, want the late one", late)
			}
		})
	}
}
