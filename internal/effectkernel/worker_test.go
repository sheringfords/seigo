package effectkernel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// The end of the process that gave a worker its claim says nothing about the worker.
func TestWorkerClaimOutlivesTheProcess(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	gone := func(owner, host string, expires time.Time) bool {
		t.Helper()
		k := &Kernel{Store: st, Wall: func() time.Time { return now }}
		over, err := k.abandoned(t.Context(), store.RunRecord{State: store.StateDispatched, DispatchPID: 999998, DispatchHost: host, DispatchOwner: owner, LeaseExpiresAt: expires.Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		return over
	}
	here, later := store.ProcessSpace(), now.Add(time.Minute)
	if gone(NewWorkerOwner(), here, later) {
		t.Error("the worker lost its claim with the process that granted it")
	}
	if !gone(NewWorkerOwner(), here, now) {
		t.Error("the claim of the worker never ends")
	}
	if here != "" && !gone("somebody", here, later) {
		t.Error("a dead process keeps its own claim")
	}
	// The PID of another container, or of a version that did not say where it is from,
	// is unknown here although its process may live.
	for _, host := range []string{"another-boot:pid:[1]", ""} {
		if gone("somebody", host, later) {
			t.Errorf("a process of %q counts as dead", host)
		}
		if !gone("somebody", host, now) {
			t.Errorf("the claim of a process of %q never ends", host)
		}
	}
	if NewWorkerOwner() == NewWorkerOwner() {
		t.Error("two claims have the same owner")
	}
}

// The lock is not renewed for a worker, so it has to last as long as the claim.
func TestWorkerLockOutlastsItsClaim(t *testing.T) {
	if (Terms{Timeout: config.MaxWorkerTimeout}).leaseTime() > concurrency.MaxLockTTL {
		t.Error("a claim can last longer than its lock")
	}
}

// What was found about one attempt says nothing about the next one.
func TestFindingIsForOneAttempt(t *testing.T) {
	events := []proof.Event{{EventType: proof.EventOutcomeClaimed, Details: map[string]any{claimGeneration: 1, retryPermitted: true}}}
	if !permitted(events, 1) || permitted(events, 2) {
		t.Error("the finding is not bound to its attempt")
	}
	events[0].EventType = proof.EventDispatched
	if permitted(events, 1) {
		t.Error("another event permits a retry")
	}
}

func TestAfterFinding(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	quiet := at.Add(30*time.Second + config.DefaultQuiescenceGrace)
	for name, c := range map[string]struct {
		found    Verdict
		class    config.EffectClass
		timed    bool
		operator bool
		after    time.Time
		retries  int
		want     findingStep
		until    time.Time
	}{
		"there, at once":           {found: FoundSucceeded, want: settleSucceeded},
		"nothing":                  {found: FoundNothing, after: quiet},
		"absent, early":            {found: FoundAbsent, after: quiet.Add(-1), want: keepUncertain, until: quiet},
		"failed, early":            {found: FoundFailed, after: quiet.Add(-1), want: keepUncertain, until: quiet},
		"absent":                   {found: FoundAbsent, after: quiet, want: settleFailed},
		"failed":                   {found: FoundFailed, timed: true, after: quiet, want: settleFailed},
		"absent, may retry":        {found: FoundAbsent, timed: true, after: quiet, want: permitRetry},
		"absent, early, may retry": {found: FoundAbsent, timed: true, after: at, want: keepUncertain, until: quiet},
		"absent, no retry left":    {found: FoundAbsent, timed: true, after: quiet, retries: 1, want: settleFailed},
		"the key is known":         {found: FoundAbsent, class: config.EffectIdempotent, after: quiet, want: permitRetry},
		"the key is forgotten":     {found: FoundAbsent, class: config.EffectIdempotent, after: at.Add(48 * time.Hour), want: settleFailed},
		"a pivot":                  {found: FoundAbsent, class: config.EffectPivot, timed: true, after: quiet, want: keepUncertain},
		"a pivot, by an operator":  {found: FoundAbsent, class: config.EffectPivot, timed: true, operator: true, after: quiet, want: settleFailed},
	} {
		run := store.RunRecord{RetryCount: c.retries, CreatedAt: at.Format(EventTime), UpdatedAt: at.Format(EventTime)}
		terms := Terms{Effect: c.class, TimedAbsentRetry: c.timed, Retention: 24 * time.Hour}
		got, until, why := afterFinding(run, terms, Finding{Verdict: c.found, Operator: c.operator, SeenAfter: c.after}, 30*time.Second)
		if got != c.want || !until.Equal(c.until) {
			t.Errorf("%s: %d until %v (%s), want %d until %v", name, got, until, why, c.want, c.until)
		}
	}
}

// moving lets the run go on in another process right when a worker settles, before the
// store looks at the claim. The worker read the run before that.
type moving struct {
	store.Backend
	move func()
}

func (m *moving) CompleteWithEvents(ctx context.Context, id *proof.Identity, owner string, generation int64, run store.RunRecord, evs ...proof.Event) error {
	if move := m.move; move != nil {
		m.move = nil
		move()
	}
	return m.Backend.CompleteWithEvents(ctx, id, owner, generation, run, evs...)
}

// A worker knows what became of its own generation. If the call was sent again while it
// settled, its answer says nothing about the newer generation, whatever state that is in.
func TestWorkerSettlesItsOwnGenerationOnly(t *testing.T) {
	const theirs, answer = `{"from":2}`, `{"from":1}`
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), testIdentity(t)
		terms := Terms{Worker: true, Timeout: 30 * time.Second}
		expire := func(key string) {
			t.Helper()
			store.AgeClaim(t, be, runOf(t, be, key).ID, time.Hour)
			run := runOf(t, be, key)
			if err := process(be, id, "two", 0).Recover(ctx, &run); err != nil || run.State != store.StateUncertain {
				t.Fatalf("%s: the run is %s, %v", key, run.State, err)
			}
		}
		again := func(key string) {
			t.Helper()
			expire(key)
			k, run := process(be, id, "two", 0), runOf(t, be, key)
			if claim, err := permit.Retry(ctx, be, id, &run, k.lease(Terms{Timeout: time.Minute}, nil), 1, k.event(run, proof.EventProbeConfirmedAbsent, "test", Note{Summary: "absent"})); err != nil || claim == nil {
				t.Fatal(claim, err)
			}
		}
		for name, c := range map[string]struct {
			move       func(key string)
			want       string
			generation int64
			kind       Kind
			output     string
		}{
			"the claim ended":              {expire, store.StateReconciled, 1, Sent, answer},
			"sent again":                   {again, store.StateDispatched, 2, Lost, ""},
			"sent again, and nobody knows": {func(key string) { again(key); expire(key) }, store.StateUncertain, 2, Lost, ""},
			"sent again, and it was settled": {func(key string) {
				again(key)
				expire(key)
				run := runOf(t, be, key)
				if _, ok := process(be, id, "two", 0).settleLate(ctx, run, Report{State: store.StateReported, Output: theirs}); !ok {
					t.Fatal("not settled")
				}
			}, store.StateReconciled, 2, Lost, theirs},
		} {
			slow := &moving{Backend: be}
			k := process(slow, id, "one", 0)
			if out := k.Submit(ctx, propose(k, name, &testCall{target: &target{}, terms: terms})); out.Err != nil {
				t.Fatalf("%s: %+v", name, out)
			}
			run := runOf(t, be, name)
			if run.State != store.StateDispatched || run.DispatchGeneration != 1 {
				t.Fatalf("%s: %+v", name, run)
			}
			slow.move = func() { c.move(name) }
			out := k.Settle(ctx, run, terms, run.DispatchOwner, 1, Report{State: store.StateReported, Output: answer})
			if out.Kind != c.kind || out.Kind == Lost && (!errors.Is(out.Err, store.ErrLeaseLost) || out.Run.DispatchGeneration != c.generation) {
				t.Errorf("%s: the worker hears %+v", name, out)
			}
			if run = runOf(t, be, name); run.State != c.want || run.DispatchGeneration != c.generation || run.TargetOutput != c.output {
				t.Errorf("%s: the run is %s, generation %d, with %q", name, run.State, run.DispatchGeneration, run.TargetOutput)
			}
			events, err := be.ListEvents(ctx, run.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range events {
				if ev.EventType == proof.EventTargetReported && !sameGeneration(ev, c.generation) {
					t.Errorf("%s: %s %v", name, ev.Summary, ev.Details)
				}
			}
		}
	})
}
