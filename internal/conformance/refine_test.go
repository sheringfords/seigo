package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/sim"
	"github.com/sheringfords/seigo/internal/store"
)

var traceFaults = dst.FaultConfig{
	NetworkDropRate:    0.08,
	NetworkTimeoutRate: 0.08,
	Network5xxRate:     0.04,
	StorageBusyRate:    0.03,
	StorageCrashRate:   0.03,
	StorageKillRate:    0.02,
}

// explained explains all runs of a history and writes them for TLC
// (scripts/check_tlc.sh). It returns how often each action was seen.
func explained(t *testing.T, name, source string, changes []store.RunChange, dedupes bool) map[string]int {
	t.Helper()
	var runs [][]SpecStep
	seen := map[string]int{}
	for _, one := range ByRun(changes) {
		steps, err := Explain(one, dedupes)
		if err != nil {
			t.Fatalf("%s: run %s does what the spec does not allow: %v", name, one[0].Run, err)
		}
		runs = append(runs, steps)
		for _, s := range steps {
			if s.Seen != nil {
				seen[s.Act]++
			}
		}
	}
	exportTraceFiles(t, name, changes, func(name string) (string, string) { return RefinementModule(name, source, runs, dedupes) })
	return seen
}

// Every change that the server commits in the simulation, with faults of the network
// and the store and with kills, is a step of the spec.
func TestServerRefinesKernelSpec(t *testing.T) {
	total := map[string]int{}
	for _, seed := range []uint64{20260301, 42, 99999, 7, 1234} {
		var changes []store.RunChange
		rep, err := sim.RunDST(context.Background(), sim.DSTOptions{Seed: seed, Steps: 120, Faults: &traceFaults, HealRounds: 3, Changes: &changes})
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if !rep.OK() {
			t.Fatalf("seed %d: DST violations:\n%s", seed, rep.FormatTable())
		}
		for act, n := range explained(t, fmt.Sprintf("KernelTrace_%d", seed), fmt.Sprintf("the simulation of the server, seed %d", seed), changes, false) {
			total[act] += n
		}
	}
	for _, act := range []string{"RequestApproval", "Claim", "ReportSuccess", "LeaseExpire", "RetryUncertain", "ProbeCommitted"} {
		if total[act] == 0 {
			t.Errorf("no run did %s, so nothing was checked about it", act)
		}
	}
	t.Logf("changes that were explained: %v", total)
}

// sharedTarget is what several replicas send to. It writes what it applies into the
// list of changes, before it answers.
type sharedTarget struct {
	t       *testing.T
	be      store.Backend
	dedupes bool
	refuses atomic.Bool
	mu      sync.Mutex
	applied map[string]int
}

func (s *sharedTarget) receive(key string) (ok bool) {
	if s.refuses.Load() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dedupes || s.applied[key] == 0 {
		s.applied[key]++
	}
	if err := store.NoteEffect(context.Background(), s.be, key); err != nil {
		s.t.Error(err)
	}
	return true
}

// replicaCall is one call. The process may die before or after the target has it.
type replicaCall struct {
	to         *sharedTarget
	approval   bool
	diesBefore bool
	diesAfter  bool
}

func (c replicaCall) Terms(store.RunRecord) effectkernel.Terms {
	t := effectkernel.Terms{Actor: "test", Scope: "test:*", Policy: &config.PolicyConfig{Default: config.DefaultAllow}, RequireApproval: c.approval, Timeout: 20 * time.Second,
		Authorized: effectkernel.Note{Summary: "authorized"}, Dispatched: effectkernel.Note{Summary: "dispatched"}}
	if c.to.dedupes {
		t.Effect, t.Retention = config.EffectIdempotent, 24*time.Hour
	}
	return t
}

func (replicaCall) Check(context.Context, store.RunRecord) *admission.Refusal { return nil }
func (replicaCall) Gate(context.Context, store.RunRecord) *admission.Refusal  { return nil }

func (c replicaCall) Send(_ context.Context, run store.RunRecord, _ *concurrency.FenceToken) effectkernel.Report {
	if c.diesBefore {
		return effectkernel.Report{State: "dies"} // no such state: nothing is recorded
	}
	if !c.to.receive(run.IdempotencyKey) {
		return effectkernel.Report{State: store.StateFailed, Reason: "refused"}
	}
	if c.diesAfter {
		return effectkernel.Report{State: "dies"}
	}
	return effectkernel.Report{State: store.StateReported, Output: "ok",
		Evidence: []effectkernel.Evidence{{Type: proof.EventTargetReported, Actor: "target", Note: effectkernel.Note{Summary: "reported"}}}}
}

func identity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// replica is one process of Seigo whose clock is late by so much.
func replica(be store.Backend, id *proof.Identity, name string, late time.Duration) *effectkernel.Kernel {
	now := func() time.Time { return time.Now().Add(late) }
	return &effectkernel.Kernel{Store: be, Identity: id, Guards: guard.New(be, id), Owner: name, Active: &effectkernel.Active{}, Now: now, Wall: now}
}

func proposal(k *effectkernel.Kernel, key string) *effectkernel.Proposal {
	at := k.Now().UTC().Format(effectkernel.EventTime)
	return &effectkernel.Proposal{AdmittedBy: "test",
		Guard: guard.Request{AgentID: "agent", ActionName: "pay", DefaultResource: key, OwnerID: k.Owner},
		Run: store.RunRecord{ID: "run-" + key + "-" + k.Owner, ActionName: "pay", IdempotencyKey: key, InputHash: "hash", Inputs: map[string]string{},
			State: store.StatePending, CreatedAt: at, UpdatedAt: at}}
}

func submit(k *effectkernel.Kernel, key string, call replicaCall) effectkernel.Outcome {
	return submitCall(k, key, call)
}

// Several replicas on one database race for the same keys, die in the middle, and
// take over from each other. All that they commit together is still one run of the
// spec.
func TestReplicasRefineKernelSpec(t *testing.T) {
	for _, dedupes := range []bool{false, true} {
		t.Run(fmt.Sprintf("target knows keys %v", dedupes), func(t *testing.T) {
			store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
				ctx, id, watched := context.Background(), identity(t), open()
				if err := store.WatchRuns(ctx, watched); err != nil {
					t.Fatal(err)
				}
				to := &sharedTarget{t: t, be: watched, dedupes: dedupes, applied: map[string]int{}}
				const replicas = 4
				stores := make([]store.Backend, replicas)
				for i := range stores {
					stores[i] = open()
				}
				calls := map[string]replicaCall{
					"plain": {to: to}, "held": {to: to, approval: true},
					"before": {to: to, diesBefore: true}, "after": {to: to, diesAfter: true},
				}
				// The first round has the crashes. In the next ones nobody dies and the
				// claims of the dead have run out.
				for round := range 3 {
					if round > 0 {
						for key := range calls {
							expire(t, watched, key)
						}
					}
					var wg sync.WaitGroup
					for i, be := range stores {
						k := replica(be, id, fmt.Sprintf("replica-%d-life-%d", i, round), time.Duration(round)*time.Hour)
						for key, call := range calls {
							if round > 0 {
								call.diesBefore, call.diesAfter = false, false
							}
							wg.Go(func() {
								out := submit(k, key, call)
								if out.Kind == effectkernel.Held || out.Run.State == store.StateAwaitingApproval {
									k.Approve(ctx, out.Run, call, effectkernel.Approval{By: "operator"})
								}
							})
						}
					}
					wg.Wait()
				}
				to.refuses.Store(true)
				submit(replica(watched, id, "last", 0), "refused", replicaCall{to: to})

				for key, n := range to.applied {
					if n > 1 {
						t.Errorf("%s was applied %d times", key, n)
					}
				}
				changes, err := store.RunChanges(ctx, watched)
				if err != nil {
					t.Fatal(err)
				}
				name := fmt.Sprintf("KernelTrace_%s_%v", filepath.Base(t.Name()), dedupes)
				got := explained(t, name, "replicas on one database", changes, dedupes)
				want := []string{"RequestApproval", "Claim", "ReportSuccess", "ReportFailure", "LeaseExpire"}
				if dedupes {
					want = append(want, "RetryUncertain")
				}
				for _, act := range want {
					if got[act] == 0 {
						t.Errorf("no run did %s: %v", act, got)
					}
				}
			})
		})
	}
}

// expire lets the time of the claim of a run pass, by the clock of the store.
func expire(t *testing.T, be store.Backend, key string) {
	t.Helper()
	run, err := be.GetRunByIdempotencyKey(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	store.AgeClaim(t, be, run.ID, time.Hour)
}

// commitCutter is a proxy to PostgreSQL that lets one COMMIT through and then cuts
// the connection, before the client learns that it worked.
type commitCutter struct {
	net.Listener
	server string
	passes atomic.Int64 // commits that still pass; the one after them is cut
	cut    atomic.Int64
}

func newCommitCutter(t *testing.T, server string) *commitCutter {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &commitCutter{Listener: l, server: server}
	p.passes.Store(1 << 40)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *commitCutter) serve(client net.Conn) {
	defer func() { _ = client.Close() }()
	server, err := net.Dial("tcp", p.server)
	if err != nil {
		return
	}
	defer func() { _ = server.Close() }()
	var last atomic.Bool // the answer to the COMMIT is not passed on
	go func() {
		defer func() { _ = client.Close() }()
		buf := make([]byte, 64<<10)
		for {
			n, err := server.Read(buf)
			// PostgreSQL has committed when it says so, not before.
			if last.Load() && strings.Contains(string(buf[:n]), "COMMIT\x00") {
				p.cut.Add(1)
				return
			}
			if _, werr := client.Write(buf[:n]); err != nil || werr != nil {
				return
			}
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, err := client.Read(buf)
		if strings.Contains(strings.ToLower(string(buf[:n])), "commit\x00") && p.passes.Add(-1) == -1 {
			last.Store(true)
		}
		if _, werr := server.Write(buf[:n]); err != nil || werr != nil {
			return
		}
	}
}

// PostgreSQL commits and the connection breaks before the answer. The replica that
// asked cannot know whether it worked. Whichever commit it is, the call is sent at
// most once, another replica finds a state that is true, and all changes together
// are steps of the spec.
func TestCommitWithoutAnswer(t *testing.T) {
	dsn := store.TestPostgres(t)
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, id := context.Background(), identity(t)
	direct, err := store.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = direct.Close() })
	if err := store.WatchRuns(ctx, direct); err != nil {
		t.Fatal(err)
	}
	proxy := newCommitCutter(t, u.Host)
	u.Host = proxy.Addr().String()
	through, err := store.OpenPostgres(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = through.Close() })

	to := &sharedTarget{t: t, be: direct, applied: map[string]int{}}
	states := map[string]int{}
	cuts := 0
	for n := range int64(40) {
		key := fmt.Sprintf("cut-%02d", n)
		proxy.passes.Store(n)
		before := proxy.cut.Load()
		out := submit(replica(through, id, "first", 0), key, replicaCall{to: to})
		wasCut := proxy.cut.Load() > before
		proxy.passes.Store(1 << 40)
		if wasCut {
			cuts++
		} else if out.Kind != effectkernel.Sent || out.Err != nil {
			t.Fatalf("%s: nothing was cut and the call ended as %+v", key, out)
		}

		// Another replica has a connection that works. It asks at once, and again when
		// the claim has run out.
		for i, late := range []time.Duration{0, time.Hour} {
			if late > 0 {
				expire(t, direct, key)
			}
			submit(replica(direct, id, fmt.Sprintf("second-%d", i), late), key, replicaCall{to: to})
		}
		run, err := direct.GetRunByIdempotencyKey(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		states[run.State]++
		applied := to.applied[key]
		switch run.State {
		case store.StateReported:
			if applied != 1 {
				t.Errorf("%s is a success and was applied %d times", key, applied)
			}
		case store.StateFailed:
			if applied != 0 {
				t.Errorf("%s failed and was applied %d times", key, applied)
			}
		case store.StateUncertain:
			if applied > 1 {
				t.Errorf("%s was applied %d times", key, applied)
			}
		default:
			t.Errorf("%s stays %s", key, run.State)
		}
		if !wasCut {
			break // a call has no more commits than that
		}
	}
	if cuts < 4 {
		t.Fatalf("only %d commits were cut", cuts)
	}
	changes, err := store.RunChanges(ctx, direct)
	if err != nil {
		t.Fatal(err)
	}
	got := explained(t, "KernelTrace_commit_without_answer", "replicas that lose the connection after a COMMIT", changes, false)
	t.Logf("%d commits cut, the runs ended as %v, changes %v", cuts, states, got)
}

// history is a good run: it is approved, its answer is lost, a probe finds nothing,
// and the retry works.
func history() []store.RunChange {
	return []store.RunChange{
		{Run: "x", State: store.StatePending},
		{Run: "x", State: store.StateAwaitingApproval},
		{Run: "x", State: store.StateDispatched, Owner: "a", Generation: 1},
		{Run: "x", State: store.StateDispatched, Owner: "a", Generation: 1, Used: true},
		{Run: "x", State: store.StateUncertain, Owner: "a", Generation: 1},
		{Run: "x", State: store.StateDispatched, Owner: "b", Generation: 2, Retries: 1},
		{Run: "x", Effect: true},
		{Run: "x", State: store.StateReported, Owner: "b", Generation: 2, Retries: 1},
	}
}

// Explain refuses what the spec does not allow, and TLC refuses steps with a false
// row even when Explain is not asked.
func TestRefinementRejectsWhatTheSpecForbids(t *testing.T) {
	good, err := Explain(history(), false)
	if err != nil {
		t.Fatal(err)
	}
	applied := store.RunChange{Run: "x", Effect: true}
	for name, change := range map[string]func([]store.RunChange) []store.RunChange{
		"does not begin PENDING":           func(h []store.RunChange) []store.RunChange { return h[1:] },
		"leaves out the claim":             func(h []store.RunChange) []store.RunChange { return slices.Delete(h, 2, 4) },
		"unknown and nothing was sent":     func(h []store.RunChange) []store.RunChange { return slices.Delete(h, 3, 4) },
		"goes on after its end":            func(h []store.RunChange) []store.RunChange { return append(h, h[5]) },
		"claims no success for the target": func(h []store.RunChange) []store.RunChange { return slices.Delete(h, 6, 7) },
		"sends again what was applied":     func(h []store.RunChange) []store.RunChange { return append(h[:5:5], applied, h[5]) },
		"an effect that no claim sent":     func(h []store.RunChange) []store.RunChange { return append(h, applied) },
		"fails and the target applied it":  func(h []store.RunChange) []store.RunChange { h[7].State = store.StateFailed; return h },
		"a later claim that was not used fails": func(h []store.RunChange) []store.RunChange {
			failed := h[7]
			failed.State = store.StateFailed
			return append(h[:5:5], failed)
		},
		"another owner without a new claim": func(h []store.RunChange) []store.RunChange {
			return slices.Insert(h, 3, store.RunChange{Run: "x", State: store.StateDispatched, Owner: "z", Generation: 1})
		},
	} {
		if steps, err := Explain(change(history()), false); err == nil {
			t.Errorf("%s: explained as %+v", name, steps)
		}
	}

	for name, falsify := range map[string]func(s []SpecStep, at int) []SpecStep{
		"NegKernelTrace_generation": func(s []SpecStep, at int) []SpecStep {
			row := *s[at].Seen
			row.Generation = 1
			s[at].Seen = &row
			return s
		},
		"NegKernelTrace_no_send": func(s []SpecStep, at int) []SpecStep {
			return slices.DeleteFunc(s, func(x SpecStep) bool { return x.Act == "Send" })
		},
		"NegKernelTrace_in_flight": func(s []SpecStep, at int) []SpecStep {
			return slices.DeleteFunc(s, func(x SpecStep) bool { return x.Act == "LateDrop" })
		},
	} {
		steps := slices.Clone(good)
		at := slices.IndexFunc(steps, func(s SpecStep) bool { return s.Act == "RetryUncertain" })
		exportTraceFiles(t, name, falsify(steps, at), func(module string) (string, string) {
			return RefinementModule(module, "a control that has to fail", [][]SpecStep{falsify(slices.Clone(good), at)}, false)
		})
	}
	exportTraceFiles(t, "KernelTrace_control", good, func(name string) (string, string) {
		return RefinementModule(name, "the control without a fault", [][]SpecStep{good}, false)
	})
}

// exportTraceFiles writes <name>.json, <name>.tla and <name>.cfg into
// SEIGO_TLA_TRACE_DIR when it is set.
func exportTraceFiles(t *testing.T, name string, v any, render func(string) (string, string)) {
	t.Helper()
	dir := os.Getenv("SEIGO_TLA_TRACE_DIR")
	if dir == "" {
		return
	}
	raw, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	tla, cfg := render(name)
	for ext, body := range map[string]string{".json": string(raw), ".tla": tla, ".cfg": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name+ext), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
