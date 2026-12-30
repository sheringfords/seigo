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
	got, ok, err := be.ClaimWithEvents(ctx, nil, store.ClaimRequest{RunID: id, From: store.StatePending, Owner: "one", Lasts: leaseFor, Clock: now, UpdatedAt: at,
		Attempt: store.Attempt{Lasts: time.Minute, Heartbeat: heartbeat}})
	if err != nil || !ok || got.Generation != 1 {
		t.Fatalf("claim: %+v %v %v", got, ok, err)
	}
	return stored(t, be, id)
}

// near reports whether two times are the same but for what a statement takes. On
// PostgreSQL its clock counts, and not the one that a test names.
func near(got, want time.Duration) bool { return (got - want).Abs() < 5*time.Second }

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
		limited(t, be, "r", now, 20*time.Second, 20*time.Second)
		beat := func(owner string, gen int64) error {
			b, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "r", Owner: owner, Generation: gen, Now: time.Now()})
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
			if err := beat(c.owner, c.gen); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("%s: %v", name, err)
			}
			if got := stored(t, be, "r"); got.LeaseExpiresAt != before.LeaseExpiresAt || got.LastHeartbeatAt != before.LastHeartbeatAt {
				t.Errorf("%s changed the run", name)
			}
		}
		for age := 10 * time.Second; age < time.Minute; age += 10 * time.Second {
			store.AgeClaim(t, be, "r", 10*time.Second)
			if err := beat("one", 1); err != nil {
				t.Fatalf("after %s: %v", age, err)
			}
			want := min(20*time.Second, time.Minute-age)
			if got := time.Until(expiry(t, stored(t, be, "r"))); !near(got, want) {
				t.Fatalf("the heartbeat after %s extends the lease by %s, want %s", age, got, want)
			}
		}
		if stored(t, be, "r").LastHeartbeatAt == "" {
			t.Error("the last heartbeat is not stored")
		}
		store.AgeClaim(t, be, "r", 10*time.Second)
		if err := beat("one", 1); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("at the deadline of the attempt: %v", err)
		}
		if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "nobody", Owner: "one", Generation: 1, Now: now}); !errors.Is(err, store.ErrLeaseLost) {
			t.Errorf("a run that is not there: %v", err)
		}

		// A silence as long as the timeout ends the claim, and no late sign revives it.
		limited(t, be, "silent", now, 10*time.Second, 10*time.Second)
		store.AgeClaim(t, be, "silent", 10*time.Second)
		if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: "silent", Owner: "one", Generation: 1, Now: time.Now()}); !errors.Is(err, store.ErrLeaseLost) {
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
		renew := func(id string) (time.Duration, bool) {
			t.Helper()
			left, ok, err := be.RenewDispatchLease(ctx, store.Renew{RunID: id, Owner: "one", Generation: 1, For: 30 * time.Second, Now: time.Now()})
			if err != nil {
				t.Fatal(err)
			}
			return left, ok
		}
		limited(t, be, "r", now, 0, 30*time.Second)
		for i, want := range []time.Duration{30 * time.Second, 20 * time.Second} { // the attempt has a minute
			store.AgeClaim(t, be, "r", 20*time.Second)
			left, ok := renew("r")
			if stored := time.Until(expiry(t, stored(t, be, "r"))); !ok || !near(left, want) || !near(stored, want) {
				t.Errorf("renewal %d: %v, %s are left and %s stored, want %s", i, ok, left, stored, want)
			}
		}
		store.AgeClaim(t, be, "r", 20*time.Second)
		if left, ok := renew("r"); ok || left != 0 {
			t.Error("the lease was renewed after the attempt")
		}

		// Nobody has ended this claim yet, but its time is over.
		limited(t, be, "late", now, 0, 30*time.Second)
		store.AgeClaim(t, be, "late", 30*time.Second)
		if _, ok := renew("late"); ok {
			t.Error("a lease that was over is renewed")
		}

		limited(t, be, "beats", now, 10*time.Second, 10*time.Second)
		beats := stored(t, be, "beats")
		if left, ok := renew("beats"); !ok || !near(left, 10*time.Second) {
			t.Errorf("a lease that lives by heartbeats: %s %v", left, ok)
		}
		if got := stored(t, be, "beats"); got.LeaseExpiresAt != beats.LeaseExpiresAt {
			t.Error("the process extended a lease that lives by heartbeats")
		}
		store.AgeClaim(t, be, "beats", 10*time.Second)
		if _, ok := renew("beats"); ok {
			t.Error("the process does not see that the heartbeats stopped")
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
