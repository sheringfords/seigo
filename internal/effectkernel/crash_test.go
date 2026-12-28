package effectkernel

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// The same crashes and races on SQLite and on PostgreSQL. A process dies between
// two transactions, another one starts on the same database, and what it does with
// the same request has to follow from the rows alone.

// mortal is the store of a process that dies when it has made its last commit.
type mortal struct {
	store.Backend
	left  int  // commits that it still makes
	early bool // it dies before the commit after those, not after the last one
}

func (m *mortal) commit(do func() error) error {
	if m.left--; m.left < 0 {
		_ = m.Close()
		return errors.New("the process is dead")
	}
	err := do()
	if m.left == 0 && !m.early {
		_ = m.Close()
	}
	return err
}

func (m *mortal) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (run store.RunRecord, created bool, err error) {
	err = m.commit(func() error {
		run, created, err = m.Backend.CreateRunWithEventIfNotExists(ctx, id, r, ev)
		return err
	})
	return run, created, err
}

func (m *mortal) ClaimWithEvents(ctx context.Context, id *proof.Identity, req store.ClaimRequest) (gen int64, ok bool, err error) {
	err = m.commit(func() error {
		gen, ok, err = m.Backend.ClaimWithEvents(ctx, id, req)
		return err
	})
	return gen, ok, err
}

func (m *mortal) UseDispatch(ctx context.Context, id *proof.Identity, u store.DispatchUse, evs ...proof.Event) error {
	return m.commit(func() error { return m.Backend.UseDispatch(ctx, id, u, evs...) })
}

func (m *mortal) CompleteWithEvents(ctx context.Context, id *proof.Identity, owner string, gen int64, r store.RunRecord, evs ...proof.Event) error {
	return m.commit(func() error { return m.Backend.CompleteWithEvents(ctx, id, owner, gen, r, evs...) })
}

const muchLater = time.Hour // no claim lasts that long

func TestCrashBetweenCommits(t *testing.T) {
	var (
		atMostOnce = Terms{}
		knowsKeys  = Terms{Effect: config.EffectIdempotent, Retention: 24 * time.Hour}
	)
	all := []string{proof.EventAdmitted, proof.EventAuthorized, proof.EventDispatched, proof.EventTargetReported}
	for _, c := range []struct {
		name    string
		commits int
		arrives bool // the call reaches the target before the crash
		state   string
		events  []string
	}{
		{"after the admission", 1, false, store.StatePending, all[:1]},
		{"after the claim", 2, false, store.StateDispatched, all[:2]},
		{"before the call leaves", 3, false, store.StateDispatched, all[:3]},
		{"before the outcome is stored", 3, true, store.StateDispatched, all[:3]},
		{"before the caller is answered", 4, true, store.StateReported, all},
	} {
		for effect, terms := range map[string]Terms{"at most once": atMostOnce, "the target knows keys": knowsKeys} {
			t.Run(c.name+", "+effect, func(t *testing.T) {
				store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
					ctx, id := context.Background(), testIdentity(t)
					to := &target{knowsKeys: terms.Effect != ""}
					first := &testCall{target: to, terms: terms}
					if !c.arrives {
						first.before = runtime.Goexit
					}
					died := make(chan struct{})
					go func() { // the first life ends in the middle of this
						defer close(died)
						k := process(open(), id, "first", 0)
						k.Store = &mortal{Backend: k.Store, left: c.commits}
						k.Submit(ctx, propose(k, "pay", first))
					}()
					<-died

					// What one transaction says about the run it also proves.
					be := open()
					run, sent := runOf(t, be, "pay"), to.calls()
					if got := evidenceOf(t, be, id, run); run.State != c.state || !slices.Equal(got, c.events) || sent != map[bool]int{true: 1}[c.arrives] {
						t.Fatalf("after the crash the run is %s with %v, and %d calls came", run.State, got, sent)
					}

					// While the claim may still be good, nobody touches the run.
					call := &testCall{target: to, terms: terms}
					soon := process(be, id, "second", 0)
					out := soon.Submit(ctx, propose(soon, "pay", call))
					want := InFlight
					if c.state == store.StateReported {
						want = Settled
					}
					if out.Kind != want || to.calls() != sent || runOf(t, be, "pay").State != c.state {
						t.Fatalf("soon after: %+v, %d calls", out, to.calls())
					}
					if want == Settled {
						if out.Run.TargetOutput != `{"ok":true}` {
							t.Fatalf("the answer is lost: %+v", out.Run)
						}
						return
					}

					// Later the run is taken over. A call that may have left is not
					// repeated, or only under its key to a target that knows it.
					late := process(open(), id, "third", muchLater)
					out = late.Submit(ctx, propose(late, "pay", call))
					run = runOf(t, be, "pay")
					switch {
					case c.state == store.StatePending:
						if out.Kind != Sent || to.calls() != 1 || run.State != store.StateReported {
							t.Fatalf("later: %+v, %d calls", out, to.calls())
						}
					case terms.Effect == "":
						if out.Kind != Blocked || to.calls() != sent || run.State != store.StateUncertain {
							t.Fatalf("later: %+v, %d calls, the run is %s", out, to.calls(), run.State)
						}
						if got := evidenceOf(t, be, id, run); got[len(got)-1] != proof.EventUncertain {
							t.Fatalf("events %v", got)
						}
						// It stays so, whoever asks and whenever.
						again := process(open(), id, "fourth", 2*muchLater)
						if out := again.Submit(ctx, propose(again, "pay", call)); out.Kind != Blocked || to.calls() != sent || runOf(t, be, "pay").State != store.StateUncertain {
							t.Fatalf("once more: %+v, %d calls", out, to.calls())
						}
					default:
						if out.Kind != Sent || !out.Retried || to.calls() != sent+1 || run.State != store.StateReported || run.RetryCount != 1 {
							t.Fatalf("later: %+v, %d calls", out, to.calls())
						}
						for _, key := range to.keys {
							if key != "pay" {
								t.Fatalf("the target got the keys %q", to.keys)
							}
						}
					}
					if n := to.applied["pay"]; n > 1 {
						t.Fatalf("applied %d times", n)
					}
					evidenceOf(t, be, id, run)
				})
			})
		}
	}
}

// A change of a run whose evidence cannot be signed does not happen, in any of the
// transactions.
func TestNoChangeWithoutEvidence(t *testing.T) {
	unsignable := Note{Summary: "x", Details: map[string]any{"x": make(chan int)}}
	for _, c := range []struct {
		name   string
		breaks func(*Terms, *Report)
		state  string
		last   string
		calls  int
	}{
		{"claim", func(t *Terms, _ *Report) { t.Authorized = unsignable }, store.StatePending, proof.EventAdmitted, 0},
		// The claim is stored, so the run is settled as one that was not sent.
		{"use", func(t *Terms, _ *Report) { t.Dispatched = unsignable }, store.StateFailed, proof.EventFailed, 0},
		{"outcome", func(_ *Terms, r *Report) {
			r.Evidence = []Evidence{{Type: proof.EventTargetReported, Actor: "target", Note: unsignable}}
		}, store.StateDispatched, proof.EventDispatched, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
				be, id := open(), testIdentity(t)
				k, to := process(be, id, "one", 0), &target{}
				out := k.Submit(context.Background(), propose(k, "pay", &brokenCall{testCall{target: to}, c.breaks}))
				run := runOf(t, be, "pay")
				got := evidenceOf(t, be, id, run)
				if out.Kind == Sent || run.State != c.state || got[len(got)-1] != c.last || to.calls() != c.calls {
					t.Fatalf("%+v, the run is %s with %v, %d calls", out, run.State, got, to.calls())
				}
			})
		})
	}
}

type brokenCall struct {
	testCall
	change func(*Terms, *Report)
}

func (c *brokenCall) Terms(run store.RunRecord) Terms {
	t := c.testCall.Terms(run)
	c.change(&t, &Report{})
	return t
}

func (c *brokenCall) Send(ctx context.Context, run store.RunRecord, f *concurrency.FenceToken) Report {
	r := c.testCall.Send(ctx, run, f)
	c.change(&Terms{}, &r)
	return r
}

// Many processes that get the same request at once send it once. After a crash
// many of them take it over, and one sends it again.
func TestConcurrentProcessesSendOnce(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		id, to := testIdentity(t), &target{knowsKeys: true}
		terms := Terms{Effect: config.EffectIdempotent, Retention: 24 * time.Hour, Timeout: 20 * time.Second}
		everybody := func(key string, late time.Duration) (sent int64) {
			var n atomic.Int64
			var wg sync.WaitGroup
			for i := range 6 {
				k := process(open(), id, fmt.Sprintf("%s-%d-%s", key, i, late), late)
				wg.Go(func() {
					out := k.Submit(context.Background(), propose(k, key, &testCall{target: to, terms: terms}))
					switch out.Kind {
					case Sent:
						n.Add(1)
					case InFlight, Settled:
					default:
						t.Errorf("%+v", out)
					}
				})
			}
			wg.Wait()
			return n.Load()
		}
		if n := everybody("fresh", 0); n != 1 || to.calls() != 1 {
			t.Fatalf("%d of them sent it, %d calls", n, to.calls())
		}

		died := make(chan struct{})
		go func() {
			defer close(died)
			k := process(open(), id, "dies", 0)
			k.Store = &mortal{Backend: k.Store, left: 3}
			k.Submit(context.Background(), propose(k, "crashed", &testCall{target: to, terms: terms}))
		}()
		<-died
		if n := everybody("crashed", muchLater); n != 1 || to.calls() != 3 {
			t.Fatalf("%d of them took it over, %d calls", n, to.calls())
		}
		for _, key := range []string{"fresh", "crashed"} {
			run := runOf(t, open(), key)
			if to.applied[key] != 1 || run.State != store.StateReported {
				t.Errorf("%s: applied %d times, the run is %s", key, to.applied[key], run.State)
			}
			evidenceOf(t, open(), id, run)
		}
	})
}

// A capability lease pays for a dispatch once, also when the process dies between
// the charge and the claim, and an expired one pays for nothing.
func TestLeasePaysOnceAcrossACrash(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, id, to := context.Background(), testIdentity(t), &target{}
		submit := func(k *Kernel, key, raw string) Outcome {
			p := propose(k, key, &testCall{target: to})
			p.Guard.RawLease = raw
			guard.PersistToInputs(p.Run.Inputs, p.Guard)
			return k.Submit(ctx, p)
		}

		raw := issueLease(t, id, open(), 1, 24*time.Hour)
		first := process(open(), id, "first", 0)
		first.Store = &mortal{Backend: first.Store, left: 1, early: true}
		if out := submit(first, "pay", raw); out.Kind != Faulted {
			t.Fatalf("%+v", out)
		}
		late := process(open(), id, "second", muchLater)
		if out := submit(late, "pay", raw); out.Kind != Sent || to.calls() != 1 {
			t.Fatalf("the same dispatch was charged twice: %+v", out)
		}
		if out := submit(late, "another", raw); out.Kind != GuardRefused || !errors.Is(out.Err, guard.ErrLeaseDenied) || to.calls() != 1 {
			t.Fatalf("the lease paid for two calls: %+v", out)
		}

		short := issueLease(t, id, open(), 1, 300*time.Millisecond)
		time.Sleep(400 * time.Millisecond)
		out := submit(late, "expired", short)
		if run := runOf(t, open(), "expired"); out.Kind != GuardRefused || run.State != store.StateFailed || to.calls() != 1 {
			t.Fatalf("an expired lease: %+v, the run is %s", out, run.State)
		}
	})
}

// An approval sends a call once, also when the process dies after it took the run:
// the approver is not asked again, and the call is not sent again by itself.
func TestApprovalAcrossACrash(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, id, to, be := context.Background(), testIdentity(t), &target{}, open()
		call := &testCall{target: to, terms: Terms{RequireApproval: true}}
		k := process(be, id, "first", 0)
		if out := k.Submit(ctx, propose(k, "pay", call)); out.Kind != Held || to.calls() != 0 {
			t.Fatalf("%+v", out)
		}
		held := runOf(t, be, "pay")
		token := permit.Approval{TokenID: "token", RunID: held.ID, InputHash: held.InputHash, Approver: "supervisor"}
		given, err := permit.Redeem(ctx, be, token)
		if err != nil {
			t.Fatal(err)
		}
		dying := process(open(), id, "second", 0)
		dying.Store = &mortal{Backend: dying.Store, left: 1}
		if out := dying.Approve(ctx, held, call, Approval{By: "supervisor", Permit: given}); out.Kind == Sent || to.calls() != 0 {
			t.Fatalf("%+v, %d calls", out, to.calls())
		}
		got := evidenceOf(t, be, id, held)
		if run := runOf(t, be, "pay"); run.State != store.StateDispatched || got[len(got)-1] != proof.EventApproved {
			t.Fatalf("the run is %s with %v", run.State, got)
		}

		// The token is spent, and a new one does not help: the run waits no longer.
		if _, err := permit.Redeem(ctx, open(), token); !errors.Is(err, permit.ErrUsed) {
			t.Fatalf("the token works twice: %v", err)
		}
		late := process(open(), id, "third", muchLater)
		for i, stale := range []store.RunRecord{held, runOf(t, be, "pay")} {
			token.TokenID = fmt.Sprint("another", i)
			another, err := permit.Redeem(ctx, late.Store, token)
			if err != nil {
				t.Fatal(err)
			}
			if out := late.Approve(ctx, stale, call, Approval{By: "supervisor", Permit: another}); out.Kind == Sent || to.calls() != 0 {
				t.Fatalf("%+v, %d calls", out, to.calls())
			}
		}
		if out := late.Submit(ctx, propose(late, "pay", call)); out.Kind != Blocked || runOf(t, be, "pay").State != store.StateUncertain || to.calls() != 0 {
			t.Fatalf("%+v, %d calls", out, to.calls())
		}
	})
}
