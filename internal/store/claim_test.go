package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func claimRun(t *testing.T, be Backend, id, state string) RunRecord {
	t.Helper()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	run := RunRecord{ID: id, ActionName: "http:pay", IdempotencyKey: "key-" + id, InputHash: "h", State: state, CreatedAt: at, UpdatedAt: at}
	if err := be.CreateRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	return run
}

func eventTypes(t *testing.T, be Backend, id string) []string {
	t.Helper()
	evs, err := be.ListEvents(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, ev := range evs {
		out = append(out, ev.EventType)
	}
	return out
}

// The claim and the use of it store their evidence or change nothing.
func TestClaimAndUseCarryTheirEvidence(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		ctx := context.Background()
		be := open()
		run := claimRun(t, be, "evidence", StatePending)
		ev := func(kind string, details map[string]any) proof.Event {
			return proof.Event{RunID: run.ID, EventType: kind, TimestampUTC: run.CreatedAt, Details: details}
		}
		req := ClaimRequest{RunID: run.ID, From: StatePending, Owner: "o", Lasts: time.Minute, Clock: time.Now(), UpdatedAt: run.CreatedAt}
		unsignable := map[string]any{"x": make(chan int)}

		req.Events = []proof.Event{ev(proof.EventAuthorized, unsignable)}
		if _, ok, err := be.ClaimWithEvents(ctx, id, req); ok || err == nil {
			t.Fatalf("a claim without its evidence: %v %v", ok, err)
		}
		if got, _ := be.GetRunByID(ctx, run.ID); got.State != StatePending || got.DispatchGeneration != 0 {
			t.Fatalf("the refused claim changed the run: %+v", got)
		}
		other := ev(proof.EventAuthorized, nil)
		other.RunID = "another"
		req.Events = []proof.Event{other}
		if _, ok, err := be.ClaimWithEvents(ctx, id, req); ok || err == nil {
			t.Fatalf("a claim with the evidence of another run: %v %v", ok, err)
		}
		req.Events = []proof.Event{ev(proof.EventAuthorized, nil)}
		got, ok, err := be.ClaimWithEvents(ctx, id, req)
		gen := got.Generation
		if err != nil || !ok || gen != 1 {
			t.Fatalf("%d %v %v", gen, ok, err)
		}
		if _, ok, err := be.ClaimWithEvents(ctx, id, req); ok || err != nil { // it is claimed
			t.Fatalf("%v %v", ok, err)
		}

		use := DispatchUse{RunID: run.ID, Owner: "o", Generation: gen, Operation: run.ActionName, Resource: run.InputHash, Now: time.Now()}
		if err := be.UseDispatch(ctx, id, use, ev(proof.EventDispatched, unsignable)); err == nil {
			t.Fatal("the claim was used without its evidence")
		}
		if err := be.UseDispatch(ctx, id, use, ev(proof.EventDispatched, nil)); err != nil {
			t.Fatalf("a use that failed used the claim up: %v", err)
		}
		if err := be.UseDispatch(ctx, id, use, ev(proof.EventDispatched, nil)); !errors.Is(err, ErrClaimSpent) {
			t.Fatal(err)
		}
		if got := eventTypes(t, be, run.ID); len(got) != 2 || got[0] != proof.EventAuthorized || got[1] != proof.EventDispatched {
			t.Fatalf("events %q", got)
		}
	})
}

// Whoever reads the runs of a key waits for the claim that is under way, and
// then sees it.
func TestRunViewWaitsForAClaim(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		pg, ok := open().(*PostgresStore)
		if !ok {
			t.Skip("SQLite has one writer at a time")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for name, read := range map[string]func(RunView, RunRecord) (*RunRecord, error){
			"by key": func(v RunView, r RunRecord) (*RunRecord, error) { return v.RunByKey(ctx, r.IdempotencyKey) },
			"by id":  func(v RunView, r RunRecord) (*RunRecord, error) { return v.RunByID(ctx, r.ID) },
		} {
			run := claimRun(t, pg, "waits "+name, StateRetryableConflict)
			// The claim stops at the lock of the circuit breaker, which this holds.
			hold, err := pg.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hold.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, circuitLocks([]CircuitLimit{{Max: 1}})[0]); err != nil {
				t.Fatal(err)
			}
			claimed := make(chan error, 1)
			go func() {
				_, ok, err := pg.ClaimDispatchLease(ctx, run.ID, run.State, "o", "2099-01-01T00:00:00Z", run.CreatedAt, CircuitLimit{Max: 100})
				if err == nil && !ok {
					err = errors.New("not claimed")
				}
				claimed <- err
			}()
			for waiting := 0; waiting == 0; { // until the claim waits
				if err := pg.pool.QueryRow(ctx, `SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			seen := make(chan string, 1)
			go func() {
				_ = pg.UpdateKVWithRuns(ctx, "test", name, func(v RunView, _ []byte, _ bool) ([]byte, error) {
					r, err := read(v, run)
					if err != nil {
						seen <- err.Error()
					} else {
						seen <- r.State
					}
					return nil, nil
				})
			}()
			select {
			case s := <-seen:
				t.Errorf("%s: read %s while the claim was under way", name, s)
				seen <- s
			case <-time.After(300 * time.Millisecond):
			}
			_ = hold.Rollback(ctx)
			if err := <-claimed; err != nil {
				t.Fatal(err)
			}
			if s := <-seen; s != StateDispatched {
				t.Errorf("%s: read %s after the claim", name, s)
			}
		}
	})
}
