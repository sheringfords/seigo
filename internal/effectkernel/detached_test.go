package effectkernel

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

// hold takes n connections, or the only right to write of SQLite, and returns what
// gives them back.
func hold(t *testing.T, ctx context.Context, be store.Backend, n int) (release func()) {
	t.Helper()
	busy, end := context.WithCancel(context.Background())
	taken, done := make(chan struct{}, n), make(chan struct{}, n)
	for i := range n {
		go func() {
			_ = be.UpdateKV(ctx, "busy", fmt.Sprint(t.Name(), i), func([]byte, bool) ([]byte, error) {
				taken <- struct{}{}
				<-busy.Done()
				return []byte(`{}`), nil
			})
			done <- struct{}{}
		}()
	}
	for range n {
		<-taken
	}
	return func() {
		end()
		for range n {
			<-done
		}
	}
}

// When a caller has left and nothing can be written, giving back its lock and its lease
// ends by itself, and is not taken for done. An operator keeps the connections of
// operators.
func TestSettlementOfABudgetEnds(t *testing.T) {
	agents := func(ctx context.Context) context.Context { return ctx }
	for name, c := range map[string]struct {
		pg          bool
		caller      func(context.Context) context.Context
		busy        func(context.Context) context.Context
		connections int
		given       bool
	}{
		"sqlite":                              {false, agents, agents, 1, false},
		"an agent, and agents are busy":       {true, agents, agents, 3, false},
		"an operator, and agents are busy":    {true, store.ForOperators, agents, 3, true},
		"an operator, and operators are busy": {true, store.ForOperators, store.ForOperators, 2, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			var be store.Backend
			if c.pg {
				pg, err := store.OpenPostgresWith(ctx, store.TestPostgres(t), store.PostgresOptions{Connections: 3, OperatorConnections: 2})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pg.Close() })
				be = pg
			} else {
				st, err := store.Open(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				be = st
			}
			id := testIdentity(t)
			k := process(be, id, "one", 0)
			run := propose(k, "a", &testCall{target: &target{}}).Run
			req := guard.Request{RunID: run.ID, AgentID: "agent", ActionName: "pay", DefaultResource: "pay", ResourceKey: "account", OwnerID: "one", RawLease: issueLease(t, id, be, 1, time.Hour)}
			terms := Terms{Scope: "pay", Timeout: time.Minute, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}
			budget, err := k.ReserveBudget(ctx, run, req, terms)
			if err != nil {
				t.Fatal(err)
			}
			if budget.fence == nil || budget.lease == nil {
				t.Fatalf("control: there is nothing to give back: %+v", budget)
			}
			release := hold(t, c.busy(ctx), be, c.connections)
			gone, leave := context.WithDeadline(c.caller(ctx), time.Now().Add(-time.Second))
			defer leave()
			ended := make(chan error, 1)
			begun := time.Now()
			go func() { ended <- k.SettleBudget(gone, budget, GivenUp) }()
			select {
			case err = <-ended:
			case <-time.After(40 * time.Second):
				t.Error("the settlement waits as long as others are busy")
				release()
				return
			}
			took := time.Since(begun)
			release()
			if (err == nil) != c.given {
				t.Errorf("after %s: %v", took, err)
			}
			if c.given && took > 5*time.Second {
				t.Errorf("it waited %s for others", took)
			}
			// Whoever comes next gets the lock and the call of the lease only if both were given back.
			next := propose(k, "b", &testCall{target: &target{}}).Run
			next.ID, req.RunID = "run-next", "run-next"
			if _, err := k.ReserveBudget(ctx, next, req, terms); (err == nil) != c.given {
				t.Errorf("the next call: %v", err)
			}
		})
	}
}
