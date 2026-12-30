package linearize_test

// Multi-agent anomaly checks (v0.8 Phase B item 3). The anomaly
// definitions are Seigo's own operationalization of the names in
// arXiv:2606.17182 (see anomalies.go); the paper itself was not consulted.
//
// Evidence classes:
//   - TestAnomalyChecker*: the checker itself, on hand-built histories
//     (negative controls: each anomaly is detected, and the per-run check
//     misses the coupled ones).
//   - TestRealFrontierClaimHistoryIsLinearizable: implementation, concurrent
//     store.ClaimResourceFrontier calls on SQLite (and PostgreSQL when
//     SEIGO_TEST_PG_DSN is set), checked against FrontierModel.
//   - TestRealMultiAgentGatesProduceNoAnomalies: implementation primitives
//     (store run admission and dispatch-lease CAS, the persisted resource
//     fence, epoch.Coordinator, ClaimResourceFrontier), composed by the test
//     in the order the server's pre-dispatch gate composes them. The server
//     composition itself is exercised by internal/server Phase B tests and
//     the internal/sim multi-agent DST.

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/linearize"
	"github.com/sheringfords/seigo/internal/store"
)

type ev = linearize.AnomalyEvent

func admit(run, session string, ep uint64, res, tool, contract string) ev {
	return ev{Kind: linearize.EvAdmit, Run: run, Session: session, Epoch: ep, Resource: res, Tool: tool, Contract: contract}
}
func apply(run string, gen uint64) ev { return ev{Kind: linearize.EvApply, Run: run, Gen: gen} }

func TestAnomalyCheckerDetectsEachClass(t *testing.T) {
	cases := []struct {
		name  string
		class string
		h     []ev
	}{
		{"double apply", linearize.AnomalyStaleGeneration, []ev{
			admit("a", "", 0, "", "", ""), apply("a", 1), apply("a", 1)}},
		{"superseded generation applies", linearize.AnomalyStaleGeneration, []ev{
			admit("a", "", 0, "", "", ""), {Kind: linearize.EvGrant, Run: "a", Gen: 1}, {Kind: linearize.EvGrant, Run: "a", Gen: 2}, apply("a", 1)}},
		{"tool redefined", linearize.AnomalyPhantomTool, []ev{
			admit("a", "", 0, "", "refund", "v1"), {Kind: linearize.EvContract, Tool: "refund", Contract: "v2"}, apply("a", 1)}},
		{"tool vanished", linearize.AnomalyPhantomTool, []ev{
			admit("a", "", 0, "", "refund", "v1"), {Kind: linearize.EvContract, Tool: "refund", Contract: ""}, apply("a", 1)}},
		{"abandoned before egress", linearize.AnomalyCausalCascade, []ev{
			admit("a", "s", 1, "", "", ""), {Kind: linearize.EvAbandon, Session: "s", Epoch: 1}, {Kind: linearize.EvEgress, Run: "a"}, apply("a", 1)}},
		{"older epoch after newer", linearize.AnomalyReordering, []ev{
			admit("a", "s", 1, "R", "", ""), admit("b", "s", 2, "R", "", ""), apply("b", 1), apply("a", 1)}},
	}
	for _, c := range cases {
		got := linearize.CountAnomalies(linearize.CheckAnomalies(c.h))
		if got[c.class] != 1 {
			t.Errorf("%s: %v", c.name, got)
		}
		total := 0
		for _, n := range got {
			total += n
		}
		if total != 1 {
			t.Errorf("%s: unexpected extra anomalies %v", c.name, got)
		}
	}
}

func TestAnomalyCheckerAcceptsCleanHistories(t *testing.T) {
	h := []ev{
		admit("a", "s", 1, "R", "refund", "v1"),
		{Kind: linearize.EvGrant, Run: "a", Gen: 1},
		{Kind: linearize.EvEgress, Run: "a"},
		// In flight when its epoch is abandoned: not an anomaly.
		{Kind: linearize.EvAbandon, Session: "s", Epoch: 1},
		apply("a", 1),
		admit("b", "s", 2, "R", "refund", "v1"),
		{Kind: linearize.EvEgress, Run: "b"},
		apply("b", 1),
		// Equal epochs on one resource are not reordering.
		admit("c", "s", 2, "R", "", ""),
		apply("c", 0),
	}
	if as := linearize.CheckAnomalies(h); len(as) != 0 {
		t.Fatalf("clean history flagged: %v", as)
	}
}

// Negative control: the per-run check cannot see the coupled anomalies.
func TestAnomalyCheckerPerRunMissesCoupledAnomalies(t *testing.T) {
	h := []ev{
		admit("a", "s", 1, "R", "refund", "v1"),
		admit("b", "s", 2, "R", "", ""),
		{Kind: linearize.EvContract, Tool: "refund", Contract: "v2"},
		{Kind: linearize.EvAbandon, Session: "s", Epoch: 1},
		apply("b", 1),
		apply("a", 1),
	}
	coupled := linearize.CountAnomalies(linearize.CheckAnomalies(h))
	perRun := linearize.CountAnomalies(linearize.CheckAnomaliesPerRun(h))
	for _, class := range []string{linearize.AnomalyPhantomTool, linearize.AnomalyCausalCascade, linearize.AnomalyReordering} {
		if coupled[class] != 1 || perRun[class] != 0 {
			t.Errorf("%s: coupled=%d perRun=%d", class, coupled[class], perRun[class])
		}
	}
}

type frontierStore interface {
	ClaimResourceFrontier(ctx context.Context, tenant, resource string, epoch uint64, runID, now string) (store.ResourceFrontier, error)
}

func TestRealFrontierClaimHistoryIsLinearizable(t *testing.T) {
	for name, be := range backends(t) {
		fs := be.(frontierStore)
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			pfx := fmt.Sprintf("linfront-%d-", time.Now().UnixNano())
			model := linearize.FrontierModel()
			var rec linearize.Recorder[linearize.FrontierInput, linearize.FrontierOutput]
			var wg sync.WaitGroup
			for c := 0; c < 10; c++ {
				wg.Add(1)
				go func(c int) {
					defer wg.Done()
					rng := rand.New(rand.NewSource(int64(c)))
					for i := 0; i < 4; i++ {
						res := fmt.Sprintf("%sres-%d", pfx, rng.Intn(2))
						in := linearize.FrontierInput{Resource: res, Epoch: uint64(1 + rng.Intn(5))}
						op := rec.Invoke(c, in)
						f, err := fs.ClaimResourceFrontier(ctx, "t", res, in.Epoch, fmt.Sprintf("r-%d-%d", c, i), time.Now().UTC().Format(time.RFC3339Nano))
						switch {
						case err == nil:
							rec.Return(op, linearize.FrontierOutput{OK: true, Epoch: f.Epoch})
						case errors.Is(err, store.ErrStaleResourceFrontier):
							rec.Return(op, linearize.FrontierOutput{OK: false, Epoch: f.Epoch})
						}
					}
				}(c)
			}
			wg.Wait()
			hist := rec.History()
			r, err := linearize.Check(model, hist, 2_000_000)
			if err != nil || !r.Conclusive || !r.Linearizable {
				t.Fatalf("frontier claims not linearizable (err=%v conclusive=%v):\n%s", err, r.Conclusive, linearize.Explain(model, hist, r.Longest))
			}
			t.Logf("%d frontier claims linearizable; %d states explored", len(hist), r.Explored)
		})
	}
}

// historyLog is the observed total order. Ledger operations (AdmitEgress,
// Abandon) of one session update one row and are serialized by the store;
// the log lock around call+append only makes the log match that order.
type historyLog struct {
	mu sync.Mutex
	h  []ev
}

func (l *historyLog) add(e ev) {
	l.mu.Lock()
	l.h = append(l.h, e)
	l.mu.Unlock()
}

func TestRealMultiAgentGatesProduceNoAnomalies(t *testing.T) {
	for name, be := range backends(t) {
		b := be.(store.Backend)
		t.Run(name, func(t *testing.T) {
			h := runMultiAgent(t, b, true)
			if as := linearize.CheckAnomalies(h); len(as) != 0 {
				var lines []string
				for _, a := range as {
					lines = append(lines, a.String())
				}
				t.Fatalf("anomalies:\n%s", strings.Join(lines, "\n"))
			}
		})
	}
}

// Negative control on the real composition: the same agents with the
// egress and frontier gates removed produce causal-cascade and reordering
// anomalies, so the zero above is not an artefact of a weak workload.
func TestRealMultiAgentWithoutGatesShowsAnomalies(t *testing.T) {
	for name, be := range backends(t) {
		b := be.(store.Backend)
		t.Run(name, func(t *testing.T) {
			// Real scheduling decides the interleaving, so one run may miss
			// a class; the control repeats the workload up to five times and
			// requires both classes across the runs.
			total := map[string]int{}
			for round := 0; round < 5 && (total[linearize.AnomalyCausalCascade] == 0 || total[linearize.AnomalyReordering] == 0); round++ {
				for k, v := range linearize.CountAnomalies(linearize.CheckAnomalies(runMultiAgent(t, b, false))) {
					total[k] += v
				}
			}
			if total[linearize.AnomalyCausalCascade] == 0 || total[linearize.AnomalyReordering] == 0 {
				t.Fatalf("ungated agents showed no anomalies: %v", total)
			}
			t.Logf("ungated: %v", total)
		})
	}
}

func runMultiAgent(t *testing.T, b store.Backend, gated bool) []ev {
	t.Helper()
	name := map[bool]string{true: "gated", false: "ungated"}[gated]
	ctx := context.Background()
	pfx := fmt.Sprintf("ma-%d-", time.Now().UnixNano())
	session := pfx + "session"
	coord := &epoch.Coordinator{KV: b, Authorities: []string{"operator"}}
	fences := concurrency.NewControllerWithBackend(b)
	if err := coord.Activate(ctx, session, 1); err != nil {
		t.Fatal(err)
	}
	log := &historyLog{}
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Operator: abandons or advances the current epoch, once the agents have
	// admitted a few runs into it. By time alone, epochs on a loaded machine
	// end before anything is admitted.
	var admitted atomic.Int64
	opDone := make(chan struct{})
	go func() {
		defer close(opDone)
		rng := rand.New(rand.NewSource(99))
		seen := int64(0)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Duration(8+rng.Intn(8)) * time.Millisecond):
			}
			if admitted.Load() < seen+3 {
				continue
			}
			seen = admitted.Load()
			l, err := coord.Ledger(ctx, session)
			if err != nil {
				continue
			}
			log.mu.Lock()
			if rng.Intn(2) == 0 {
				if _, err := coord.Abandon(ctx, "operator", session, l.Current, l.Current+1, "cp", "test rollback"); err == nil {
					log.h = append(log.h, ev{Kind: linearize.EvAbandon, Session: session, Epoch: l.Current})
				}
			} else {
				_ = coord.Advance(ctx, session, l.Current, l.Current+1)
			}
			log.mu.Unlock()
		}
	}()

	// frontier is the newest epoch applied per resource; fast counts the
	// agents other than the slow planner that are still running.
	var frontierMu sync.Mutex
	frontier := map[string]uint64{}
	var fast atomic.Int64
	fast.Store(5)
	for a := 0; a < 6; a++ {
		wg.Add(1)
		go func(a int) {
			defer wg.Done()
			if a != 0 {
				defer fast.Add(-1)
			}
			rng := rand.New(rand.NewSource(int64(a)))
			owner := fmt.Sprintf("agent-%d", a)
			for i := 0; i < 30; i++ {
				// Agents at the same step collide on a few keys (the same run).
				key := fmt.Sprintf("%skey-%d-%d", pfx, i, rng.Intn(3))
				if a == 0 {
					key = fmt.Sprintf("%sslow-%d", pfx, i) // the slow planner's own runs
				}
				res := fmt.Sprintf("%sres-%d", pfx, rng.Intn(2))
				now := time.Now().UTC().Format(time.RFC3339Nano)
				l, err := coord.Ledger(ctx, session)
				if err != nil {
					continue
				}
				ep := l.Current
				run, created, err := b.CreateRunIfNotExists(ctx, store.RunRecord{ID: key + "-run", ActionName: "ma", IdempotencyKey: key, State: store.StatePending, CreatedAt: now, UpdatedAt: now,
					Inputs: map[string]string{"epoch": fmt.Sprint(ep), "resource": res}})
				if err != nil {
					continue
				}
				if created {
					// Under the lock: another agent may already see the run and
					// send it, and its events must not come before this one.
					log.mu.Lock()
					err := coord.RegisterIntent(ctx, session, run.ID, ep, "")
					if err == nil {
						log.h = append(log.h, admit(run.ID, session, ep, res, "", ""))
					}
					log.mu.Unlock()
					if err != nil {
						_, _ = b.TransitionRunState(ctx, run.ID, store.StatePending, store.StateFailed, "stale epoch at admission", now)
						continue
					}
					admitted.Add(1)
				}
				// Planning latency between admission and dispatch: the window
				// in which other agents and the operator move on.
				// Agent 0 is a slow planner: its runs reach dispatch after a
				// faster agent has applied a newer epoch on the same
				// resource. It waits for that instead of a fixed time, which
				// a loaded machine can outlast.
				time.Sleep(time.Duration(rng.Intn(4)) * time.Millisecond)
				overtaken := func() bool {
					frontierMu.Lock()
					defer frontierMu.Unlock()
					return frontier[res] > ep
				}
				for a == 0 && fast.Load() > 0 && !overtaken() {
					time.Sleep(time.Millisecond)
				}
				// Every agent that sees the run tries to dispatch it;
				// only the lease CAS winner may send.
				gen, ok, err := b.ClaimDispatchLease(ctx, run.ID, store.StatePending, owner, time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano), now)
				if err != nil || !ok {
					continue
				}
				log.add(ev{Kind: linearize.EvGrant, Run: run.ID, Gen: uint64(gen)})
				runEp, res := uint64(0), run.Inputs["resource"]
				fmt.Sscan(run.Inputs["epoch"], &runEp)
				var tok concurrency.FenceToken
				for try := 0; try < 200; try++ {
					if tok, err = fences.Acquire(ctx, res, run.ID, owner, 0, time.Minute); err == nil {
						break
					}
					time.Sleep(time.Millisecond)
				}
				outcome := store.StateFailed
				if err == nil {
					var egressErr error
					if gated {
						log.mu.Lock()
						egressErr = coord.AdmitEgress(ctx, session, run.ID)
						if egressErr == nil {
							log.h = append(log.h, ev{Kind: linearize.EvEgress, Run: run.ID})
						}
						log.mu.Unlock()
					}
					if egressErr == nil {
						var ferr error
						if gated {
							_, ferr = b.ClaimResourceFrontier(ctx, "t", res, runEp, run.ID, now)
						}
						if ferr == nil {
							log.add(apply(run.ID, uint64(gen))) // the effect lands, under the fence
							frontierMu.Lock()
							frontier[res] = max(frontier[res], runEp)
							frontierMu.Unlock()
							outcome = store.StateReported
						}
					}
					_ = fences.Abort(ctx, tok)
				}
				run.State = outcome
				_ = b.CompleteDispatchedRun(ctx, owner, gen, run)
				// A zombie retry of the same run never gets a lease.
				if _, again, _ := b.ClaimDispatchLease(ctx, run.ID, store.StatePending, owner+"-zombie", now, now); again {
					log.add(ev{Kind: linearize.EvGrant, Run: run.ID, Gen: uint64(gen) + 1})
					log.add(apply(run.ID, uint64(gen)+1))
				}
			}
		}(a)
	}
	wg.Wait()
	close(stop)
	<-opDone

	counts := map[linearize.AnomalyEventKind]int{}
	for _, e := range log.h {
		counts[e.Kind]++
	}
	if counts[linearize.EvApply] < 10 || counts[linearize.EvAbandon] == 0 {
		t.Fatalf("degenerate history: %v", counts)
	}
	t.Logf("%s: %d events (%d applies, %d abandonments, %d grants)", name, len(log.h), counts[linearize.EvApply], counts[linearize.EvAbandon], counts[linearize.EvGrant])
	return log.h
}
