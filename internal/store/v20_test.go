package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// limited creates a run that owner "one" holds since now, with an attempt of a minute.
func limited(t *testing.T, be store.Backend, id string, now time.Time, heartbeat, leaseFor time.Duration) store.RunRecord {
	t.Helper()
	ctx, at := context.Background(), now.UTC().Format(time.RFC3339Nano)
	run := store.RunRecord{ID: id, ActionName: "pay", IdempotencyKey: "key-" + id, InputHash: "h", Inputs: map[string]string{}, State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if err := be.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	gen, ok, err := be.ClaimWithEvents(ctx, nil, store.ClaimRequest{RunID: id, From: store.StatePending, Owner: "one", ExpiresAt: now.Add(leaseFor).UTC().Format(time.RFC3339Nano), Now: at,
		Attempt: store.Attempt{DeadlineAt: now.Add(time.Minute).UTC().Format(time.RFC3339Nano), Heartbeat: heartbeat}})
	if err != nil || !ok || gen != 1 {
		t.Fatalf("claim: %d %v %v", gen, ok, err)
	}
	return stored(t, be, id)
}

func stored(t *testing.T, be store.Backend, id string) store.RunRecord {
	t.Helper()
	run, err := be.GetRunByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return *run
}

func expiry(t *testing.T, run store.RunRecord) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, run.LeaseExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// Only the worker that has the claim extends it, only while it lasts, and never beyond
// the deadline of the attempt.
func TestHeartbeatIsBoundToItsClaim(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, now := context.Background(), open(), time.Now().UTC().Truncate(time.Millisecond)
		limited(t, be, "r", now, 10*time.Second, 10*time.Second)
		beat := func(after time.Duration, owner string, gen int64) error {
			b, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "r", Owner: owner, Generation: gen, Now: now.Add(after)})
			if err == nil && (b.LeaseExpiresAt != stored(t, be, "r").LeaseExpiresAt || b.AttemptDeadlineAt == "") {
				t.Errorf("the answer %+v is not what is stored", b)
			}
			return err
		}
		for name, c := range map[string]struct {
			owner string
			gen   int64
		}{"another owner": {"two", 1}, "a generation before": {"one", 0}, "a generation after": {"one", 2}, "no owner": {"", 1}} {
			before := stored(t, be, "r")
			if err := beat(time.Second, c.owner, c.gen); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("%s: %v", name, err)
			}
			if got := stored(t, be, "r"); got.LeaseExpiresAt != before.LeaseExpiresAt || got.LastHeartbeatAt != before.LastHeartbeatAt {
				t.Errorf("%s changed the run", name)
			}
		}
		for after := 5 * time.Second; after < time.Minute; after += 5 * time.Second {
			if err := beat(after, "one", 1); err != nil {
				t.Fatalf("after %s: %v", after, err)
			}
			want := min(after+10*time.Second, time.Minute)
			if got := expiry(t, stored(t, be, "r")).Sub(now); got != want {
				t.Fatalf("the heartbeat after %s extends the lease to %s, want %s", after, got, want)
			}
		}
		if stored(t, be, "r").LastHeartbeatAt == "" {
			t.Error("the last heartbeat is not stored")
		}
		if err := beat(time.Minute, "one", 1); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("at the deadline of the attempt: %v", err)
		}
		if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "nobody", Owner: "one", Generation: 1, Now: now}); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("a run that is not there: %v", err)
		}

		// A silence as long as the timeout ends the claim, and no late sign revives it.
		limited(t, be, "silent", now, 10*time.Second, 10*time.Second)
		if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "silent", Owner: "one", Generation: 1, Now: now.Add(10 * time.Second)}); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("after the silence: %v", err)
		}
		// A run that has ended takes none.
		if ok, err := be.TransitionRunState(ctx, "silent", store.StateDispatched, store.StateUncertain, "gone", now.Format(time.RFC3339Nano)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "silent", Owner: "one", Generation: 1, Now: now}); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("an uncertain run: %v", err)
		}
	})
}

// A heartbeat does not shorten a lease, and it does not extend one without a deadline:
// a run of an older version, and a run without a heartbeat_timeout.
func TestHeartbeatOfARunWithoutLimits(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, now := context.Background(), open(), time.Now().UTC().Truncate(time.Millisecond)
		long := limited(t, be, "long", now, 10*time.Second, 50*time.Second)
		plain := limited(t, be, "plain", now, 0, 50*time.Second)
		at := now.Format(time.RFC3339Nano)
		if err := be.CreateRun(ctx, store.RunRecord{ID: "old", IdempotencyKey: "old", ActionName: "pay", InputHash: "h", Inputs: map[string]string{}, State: store.StatePending, CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := be.ClaimDispatchLease(ctx, "old", store.StatePending, "one", now.Add(20*time.Second).Format(time.RFC3339Nano), at); err != nil || !ok {
			t.Fatal(ok, err)
		}
		for _, run := range []store.RunRecord{long, plain, stored(t, be, "old")} {
			if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: run.ID, Owner: "one", Generation: 1, Now: now.Add(time.Second)}); err != nil {
				t.Errorf("%s: %v", run.ID, err)
			}
			if got := stored(t, be, run.ID); !expiry(t, got).Equal(expiry(t, run)) {
				t.Errorf("%s: the lease moved from %s to %s", run.ID, run.LeaseExpiresAt, got.LeaseExpiresAt)
			}
		}
	})
}

// The process renews its own lease up to the deadline of the attempt. A lease that
// lives by heartbeats is not renewed by the process, only looked at.
func TestRenewalEndsWithTheAttempt(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, now := context.Background(), open(), time.Now().UTC().Truncate(time.Millisecond)
		renew := func(id string, after time.Duration) bool {
			t.Helper()
			at := now.Add(after)
			ok, err := be.RenewDispatchLease(ctx, id, "one", 1, at.Add(30*time.Second).Format(time.RFC3339Nano), at.Format(time.RFC3339Nano))
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		limited(t, be, "r", now, 0, 30*time.Second)
		for after, want := range map[time.Duration]time.Duration{10 * time.Second: 40 * time.Second, 50 * time.Second: time.Minute} {
			if !renew("r", after) {
				t.Fatalf("no renewal after %s", after)
			}
			if got := expiry(t, stored(t, be, "r")).Sub(now); got != want {
				t.Errorf("renewed after %s, the lease ends after %s, want %s", after, got, want)
			}
		}
		if renew("r", time.Minute) {
			t.Error("the lease was renewed after the attempt")
		}

		beats := limited(t, be, "beats", now, 10*time.Second, 10*time.Second)
		if !renew("beats", 9*time.Second) || renew("beats", 10*time.Second) {
			t.Error("the process does not see that the heartbeats stopped")
		}
		if got := stored(t, be, "beats"); got.LeaseExpiresAt != beats.LeaseExpiresAt {
			t.Error("the process extended a lease that lives by heartbeats")
		}
	})
}

// Only runs that wait for an approval are overdue, by their own deadline, in pages.
func TestOverdueApprovalsAreListed(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, now := context.Background(), open(), time.Now().UTC()
		at := now.Format(time.RFC3339Nano)
		for i, c := range []struct {
			state    string
			deadline time.Duration
		}{{store.StateAwaitingApproval, -time.Second}, {store.StateAwaitingApproval, time.Second}, {store.StateAwaitingApproval, 0},
			{store.StatePending, -time.Second}, {store.StateAwaitingApproval, -time.Hour}} {
			run := store.RunRecord{ID: fmt.Sprintf("r%d", i), IdempotencyKey: fmt.Sprintf("k%d", i), ActionName: "pay", InputHash: "h", Inputs: map[string]string{},
				State: store.StatePending, CreatedAt: at, UpdatedAt: at}
			if c.deadline != 0 {
				run.TotalDeadlineAt = now.Add(c.deadline).Format(store.DeadlineTime)
			}
			if err := be.CreateRun(ctx, run); err != nil {
				t.Fatal(err)
			}
			if c.state != store.StatePending {
				if ok, err := be.TransitionRunState(ctx, run.ID, store.StatePending, c.state, "", at); err != nil || !ok {
					t.Fatal(ok, err)
				}
			}
			if got := stored(t, be, run.ID); got.TotalDeadlineAt != run.TotalDeadlineAt || got.PastTotalDeadline(now) != (c.deadline < 0) {
				t.Errorf("%s: %+v", run.ID, got.Limits)
			}
		}
		list := func(after string, limit int) (ids []string) {
			runs, err := be.ListOverdueApprovals(ctx, now, after, limit)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range runs {
				ids = append(ids, r.ID)
			}
			return ids
		}
		if all, first, rest := list("", 10), list("", 1), list("r0", 10); !slices.Equal(all, []string{"r0", "r4"}) || !slices.Equal(first, []string{"r0"}) || !slices.Equal(rest, []string{"r4"}) {
			t.Errorf("%v, %v, %v", all, first, rest)
		}
	})
}
