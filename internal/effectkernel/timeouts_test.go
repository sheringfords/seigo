package effectkernel

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// absent is a target that says that it knows nothing of the write.
type absent struct{ asked int }

func (*absent) Name() string { return "absent" }

func (a *absent) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	a.asked++
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "absent", Reason: "not found"}
}

// A worker that stops its heartbeats loses its claim while its request is still on the
// way. Its late answer changes nothing, and nothing is sent again before the whole
// quiescence window of the attempt has passed.
func TestSilentWorkerIsFencedOut(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		k := process(be, id, "one", 0)
		to, probe := &target{}, &absent{}
		terms := Terms{Timeout: 30 * time.Second, Heartbeat: 2 * time.Second, Effect: config.EffectCompensatable, Driver: probe, TimedAbsentRetry: true}
		seen := map[string]string{}
		call := &testCall{target: to, terms: terms}
		later := func(after time.Duration) store.RunRecord {
			t.Helper()
			out := process(be, id, "two", after).Submit(ctx, propose(process(be, id, "two", after), "silent", &testCall{target: to, terms: terms}))
			if out.Err != nil {
				t.Fatalf("after %s: %+v", after, out)
			}
			return out.Run
		}
		call.after = func() { // the target has the request, and the worker is silent
			seen["with a heartbeat"] = later(time.Second).State
			run := later(3 * time.Second)
			seen["silent"] = run.State
			// 34s after the claim ended, longer than the heartbeat timeout by far.
			seen["in the window"] = later(37 * time.Second).State
		}
		out := k.Submit(ctx, propose(k, "silent", call))
		if want := map[string]string{"with a heartbeat": store.StateDispatched, "silent": store.StateUncertain, "in the window": store.StateUncertain}; !maps.Equal(seen, want) {
			t.Fatalf("%v, want %v", seen, want)
		}
		if to.calls() != 1 {
			t.Fatalf("%d calls in the quiescence window", to.calls())
		}
		if !errors.Is(out.Err, store.ErrLeaseLost) {
			t.Errorf("the late answer: %+v", out)
		}
		run := runOf(t, be, "silent")
		if run.State != store.StateUncertain || run.DispatchGeneration != 1 {
			t.Errorf("the late answer left the run %s, generation %d", run.State, run.DispatchGeneration)
		}
		events, err := be.ListEvents(ctx, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(events, func(e proof.Event) bool { return e.EventType == proof.EventUncertain })
		if i < 0 || events[i].Details["recovery_reason"] != "heartbeat_timeout" {
			t.Errorf("no evidence of the silence: %+v", events)
		}
		evidenceOf(t, be, id, run)

		// After the window the target is asked, and its answer counts.
		if run := later(39 * time.Second); run.State != store.StateReported || to.calls() != 2 || run.DispatchGeneration != 2 {
			t.Errorf("after the window: %s, generation %d, %d calls", run.State, run.DispatchGeneration, to.calls())
		}
	})
}

// The process that waits for the answer is no better than another one: the worker that
// it waits for is silent. Without a heartbeat timeout it keeps its claim.
func TestSilenceEndsTheClaimInItsOwnProcess(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		for heartbeat, want := range map[time.Duration]string{0: store.StateDispatched, 2 * time.Second: store.StateUncertain} {
			k, key := process(be, id, "one", 0), "own-"+heartbeat.String()
			call := &testCall{target: &target{}, terms: Terms{Timeout: 10 * time.Second, Heartbeat: heartbeat}}
			call.after = func() {
				self, run := process(be, id, "one", time.Minute), runOf(t, be, key)
				self.Active = k.Active
				if err := self.Recover(ctx, &run); err != nil || run.State != want {
					t.Errorf("heartbeat timeout %s: the run is %s, %v", heartbeat, run.State, err)
				}
			}
			k.Submit(ctx, propose(k, key, call))
		}
	})
}

// Heartbeats keep the claim, also in the process that sends, but not beyond the
// deadline of the attempt.
func TestHeartbeatsKeepTheClaim(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		k := process(be, id, "one", 0)
		to := &target{}
		call := &testCall{target: to, terms: Terms{Timeout: 5 * time.Second, Heartbeat: 2 * time.Second}}
		call.after = func() {
			run, start := runOf(t, be, "beats"), time.Now()
			for after := time.Second; after < 30*time.Second; after += time.Second {
				if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: run.ID, Owner: "one", Generation: 1, Now: start.Add(after)}); err != nil {
					t.Fatalf("after %s: %v", after, err)
				}
				if err := process(be, id, "two", after+time.Second/2).Recover(ctx, &run); err != nil || run.State != store.StateDispatched {
					t.Fatalf("after %s the run is %s, %v", after, run.State, err)
				}
			}
			deadline, err := time.Parse(time.RFC3339Nano, run.AttemptDeadlineAt)
			if err != nil || deadline.Sub(start) > 5*time.Second+leaseSlack {
				t.Errorf("the attempt ends at %s, %v", run.AttemptDeadlineAt, err)
			}
			if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: run.ID, Owner: "one", Generation: 1, Now: deadline}); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("a heartbeat after the attempt: %v", err)
			}
		}
		if out := k.Submit(ctx, propose(k, "beats", call)); out.Kind != Sent || out.Err != nil {
			t.Fatalf("%+v", out)
		}
		if got := runOf(t, be, "beats"); got.State != store.StateReported {
			t.Errorf("the run is %s", got.State)
		}
	})
}

// After its total deadline a run is not sent. One that nobody has sent fails, and one
// whose outcome is unknown keeps it.
func TestTotalDeadline(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		to := &target{knowsKeys: true}
		terms := Terms{Timeout: time.Second, TotalDeadline: time.Minute}
		held := terms
		held.RequireApproval = true
		now, late := process(be, id, "one", 0), process(be, id, "two", time.Minute+time.Second)

		for name, end := range map[string]func(store.RunRecord) store.RunRecord{
			"sweep": func(run store.RunRecord) store.RunRecord {
				if err := late.Expire(ctx, &run); err != nil {
					t.Fatal(err)
				}
				return run
			},
			"approve": func(run store.RunRecord) store.RunRecord {
				return late.Approve(ctx, run, &testCall{target: to, terms: held}, Approval{By: "operator"}).Run
			},
			"submit": func(run store.RunRecord) store.RunRecord {
				return late.Submit(ctx, propose(late, run.IdempotencyKey, &testCall{target: to, terms: held})).Run
			},
		} {
			out := now.Submit(ctx, propose(now, name, &testCall{target: to, terms: held}))
			if out.Kind != Held {
				t.Fatalf("%s: %+v", name, out)
			}
			same := out.Run
			if err := now.Expire(ctx, &same); err != nil || same.State != store.StateAwaitingApproval {
				t.Fatalf("%s before the deadline: %s, %v", name, same.State, err)
			}
			if run := end(out.Run); run.State != store.StateFailed {
				t.Errorf("%s gives a run that is %s", name, run.State)
			}
			run := runOf(t, be, name)
			if run.State != store.StateFailed || feedback.RefusedBefore(run) != feedback.CodeDeadlinePassed {
				t.Errorf("%s: the run is %s: %s", name, run.State, run.ErrorSummary)
			}
			if kinds := evidenceOf(t, be, id, run); kinds[len(kinds)-1] != proof.EventFailed {
				t.Errorf("%s: %v", name, kinds)
			}
		}
		if to.calls() != 0 {
			t.Fatalf("%d calls after the deadline", to.calls())
		}

		// Approved in time, it is sent.
		out := now.Submit(ctx, propose(now, "in time", &testCall{target: to, terms: held}))
		if out = now.Approve(ctx, out.Run, &testCall{target: to, terms: held}, Approval{By: "operator"}); out.Kind != Sent || to.calls() != 1 {
			t.Fatalf("%+v, %d calls", out, to.calls())
		}

		// An unknown outcome stays unknown, also for a target that could take it again.
		again := terms
		again.Effect, again.Retention = config.EffectIdempotent, 24*time.Hour
		now.Submit(ctx, propose(now, "unknown", &testCall{target: to, terms: again, state: store.StateUncertain}))
		if out := late.Submit(ctx, propose(late, "unknown", &testCall{target: to, terms: again})); out.Kind != Blocked || !strings.Contains(out.Detail, "total deadline") {
			t.Errorf("%+v", out)
		}
		if run := runOf(t, be, "unknown"); run.State != store.StateUncertain || to.calls() != 2 {
			t.Errorf("the run is %s after %d calls", run.State, to.calls())
		}
	})
}

// leaver is a store whose caller leaves around the claim.
type leaver struct {
	store.Backend
	during func()
}

func (l leaver) ClaimWithEvents(ctx context.Context, id *proof.Identity, c store.ClaimRequest) (int64, bool, error) {
	l.during()
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	return l.Backend.ClaimWithEvents(ctx, id, c)
}

// The boundary for a caller that disconnects: before the claim nothing is claimed and
// the key is free again at once; from the claim on the call is sent and recorded. No
// disconnect leaves a run whose outcome is unknown though nothing was sent.
func TestCallerThatLeavesAroundTheClaim(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be, id := open(), testIdentity(t)
		to := &target{}

		ctx, leave := context.WithCancel(context.Background())
		k := process(be, id, "one", 0)
		k.Detached = true
		k.BeforeBudget = func(store.RunRecord) { leave() }
		out := k.Submit(ctx, propose(k, "before", &testCall{target: to}))
		if run := runOf(t, be, "before"); out.Kind != Faulted || run.State != store.StateRetryableConflict || run.DispatchGeneration != 0 || to.calls() != 0 {
			t.Errorf("left before the claim: %+v, the run is %s, generation %d, %d calls", out, run.State, run.DispatchGeneration, to.calls())
		}
		k.BeforeBudget = nil
		if out := k.Submit(context.Background(), propose(k, "before", &testCall{target: to})); out.Run.State != store.StateReported || to.calls() != 1 {
			t.Errorf("the same key again: %+v, %d calls", out, to.calls())
		}

		ctx, leave = context.WithCancel(context.Background())
		k = process(leaver{be, leave}, id, "one", 0)
		k.Detached = true
		out = k.Submit(ctx, propose(k, "during", &testCall{target: to}))
		if run := runOf(t, be, "during"); out.Kind != Sent || run.State != store.StateReported || to.calls() != 2 {
			t.Errorf("left during the claim: %+v, the run is %s, %d calls", out, run.State, to.calls())
		}
	})
}

// The limits of a claim come from the terms, and no heartbeat means that none is
// expected.
func TestLeaseHasTheLimitsOfTheTerms(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	k := &Kernel{Owner: "one", Now: func() time.Time { return at }, Wall: func() time.Time { return at }}
	for _, c := range []struct {
		t               Terms
		lease, deadline time.Duration
	}{
		{Terms{Timeout: 10 * time.Second}, 40 * time.Second, 40 * time.Second},
		{Terms{Timeout: 10 * time.Second, Checks: 20 * time.Second}, 40 * time.Second, 60 * time.Second},
		{Terms{Timeout: 10 * time.Second, Heartbeat: 3 * time.Second}, 3 * time.Second, 40 * time.Second},
	} {
		l := k.lease(c.t, nil)
		want := permit.Lease{Owner: "one", ExpiresAt: at.Add(c.lease).Format(time.RFC3339Nano), Now: k.stamp(),
			Attempt: store.Attempt{DeadlineAt: at.Add(c.deadline).Format(time.RFC3339Nano), Heartbeat: c.t.Heartbeat}}
		if l.Owner != want.Owner || l.ExpiresAt != want.ExpiresAt || l.Now != want.Now || l.Attempt != want.Attempt {
			t.Errorf("%+v, want %+v", l, want)
		}
	}
}
