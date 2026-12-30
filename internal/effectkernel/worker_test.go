package effectkernel

import (
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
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
