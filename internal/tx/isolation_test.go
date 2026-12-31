package tx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// skewStore runs between when a transaction of a saga has read its runs and has
// decided, and before it commits.
type skewStore struct {
	store.Backend
	between func()
	when    func(ns, key string, next []byte) bool // nil: at the first one
}

func (s *skewStore) UpdateKVWithRuns(ctx context.Context, ns, key string, fn func(store.RunView, []byte, bool) ([]byte, error)) error {
	return s.Backend.UpdateKVWithRuns(ctx, ns, key, func(runs store.RunView, cur []byte, exists bool) ([]byte, error) {
		next, err := fn(runs, cur, exists)
		if s.between != nil && err == nil && (s.when == nil || s.when(ns, key, next)) {
			do := s.between
			s.between = nil
			do()
		}
		return next, err
	})
}

var undo = func(context.Context, Step) error { return nil }

// undoings are the two ways to give a step up.
var undoings = map[string]func(c *Coordinator, txID string) error{
	"compensate": func(c *Coordinator, txID string) error {
		_, err := c.FailStepAndCompensate(context.Background(), txID, "b", "x", undo)
		return err
	},
	"repair": func(c *Coordinator, txID string) error {
		_, err := c.RepairStep(context.Background(), txID, "b", "x", RepairOptions{Compensate: undo})
		return err
	},
}

func isolationSaga(t *testing.T, be store.Backend, txID string) *Coordinator {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := NewCoordinatorWithBackend(id, be)
	if _, err := c.Begin(t.Context(), txID); err != nil {
		t.Fatal(err)
	}
	if err := c.AddStep(t.Context(), txID, Step{ID: "b", Action: "pay", CompensateAction: "refund", OperationKey: "key-" + txID}); err != nil {
		t.Fatal(err)
	}
	return c
}

func stepRun(t *testing.T, be store.Backend, txID, state string) store.RunRecord {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	run := store.RunRecord{ID: "run-" + txID, ActionName: "pay", IdempotencyKey: "key-" + txID, InputHash: "h", State: state, CreatedAt: now, UpdatedAt: now}
	if err := be.CreateRun(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	return run
}

func claimStep(be store.Backend, run store.RunRecord, limits ...store.CircuitLimit) (*permit.DispatchClaim, error) {
	return permit.Dispatch(context.Background(), be, &run, run.State, permit.Lease{Owner: "o", Lasts: time.Hour, UpdatedAt: run.UpdatedAt}, limits...)
}

// Compensation reads that the step of a saga has no run that may act, and
// a claim reads that the saga is not being undone. Each must see the other,
// however the two interleave (no write skew, G2).
func TestClaimAndCompensationExclude(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		for name, giveUp := range undoings {
			t.Run(name+" is about to commit", func(t *testing.T) {
				txID := name + "-first"
				skew := &skewStore{Backend: be}
				c := isolationSaga(t, skew, txID)
				run := stepRun(t, be, txID, store.StateRetryableConflict) // had no effect, but may try again
				type result struct {
					claim *permit.DispatchClaim
					err   error
				}
				done := make(chan result, 1)
				skew.between = func() {
					go func() {
						claim, err := claimStep(be, run)
						done <- result{claim, err}
					}()
					select {
					case r := <-done:
						t.Errorf("the claim did not wait for the saga: %v %v", r.claim, r.err)
						done <- r
					case <-time.After(300 * time.Millisecond):
					}
				}
				if err := giveUp(c, txID); err != nil {
					t.Fatal(err)
				}
				if r := <-done; r.claim != nil || !errors.Is(r.err, store.ErrKeyClosed) {
					t.Fatalf("the call of a step that was given up may be sent: %v %v", r.claim, r.err)
				}
			})
			t.Run(name+" comes before the run", func(t *testing.T) {
				txID := name + "-no-run"
				c := isolationSaga(t, be, txID)
				if err := giveUp(c, txID); err != nil {
					t.Fatal(err)
				}
				run := stepRun(t, be, txID, store.StatePending)
				if claim, err := claimStep(be, run); claim != nil || !errors.Is(err, store.ErrKeyClosed) {
					t.Fatalf("a run that starts later may be sent: %v %v", claim, err)
				}
				if got, err := be.GetRunByID(context.Background(), run.ID); err != nil || got.State != store.StatePending || got.DispatchGeneration != 0 {
					t.Fatalf("a refused claim changed the run: %+v %v", got, err)
				}
			})
		}
		t.Run("race", func(t *testing.T) {
			for i := range 25 {
				txID := fmt.Sprintf("race-%d", i)
				c := isolationSaga(t, be, txID)
				run := stepRun(t, be, txID, store.StateRetryableConflict)
				var claim *permit.DispatchClaim
				var claimErr, sagaErr error
				var wg sync.WaitGroup
				start := make(chan struct{})
				wg.Go(func() { <-start; claim, claimErr = claimStep(be, run) })
				wg.Go(func() { <-start; sagaErr = undoings["compensate"](c, txID) })
				close(start)
				wg.Wait()
				if (claim != nil) == (sagaErr == nil) {
					t.Fatalf("trial %d: claim %v %v, compensation %v: exactly one must win", i, claim, claimErr, sagaErr)
				}
				if claim == nil && !errors.Is(claimErr, store.ErrKeyClosed) || sagaErr != nil && !errors.Is(sagaErr, ErrStepInFlight) {
					t.Fatalf("trial %d: %v, %v", i, claimErr, sagaErr)
				}
			}
		})
		// A step that keeps its run is not given up: its key stays open.
		t.Run("a refused compensation closes nothing", func(t *testing.T) {
			c := isolationSaga(t, be, "refused")
			run := stepRun(t, be, "refused", store.StateUncertain)
			if err := undoings["compensate"](c, "refused"); !errors.Is(err, ErrStepInFlight) {
				t.Fatal(err)
			}
			if claim, err := permit.Retry(context.Background(), be, c.identity, &run, permit.Lease{Owner: "o", Lasts: time.Hour, UpdatedAt: run.UpdatedAt}, 1,
				proof.Event{RunID: run.ID, EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: run.UpdatedAt}); claim == nil || err != nil {
				t.Fatalf("%v %v", claim, err)
			}
		})
	})
}

// The run is claimed after the caller looked at the saga and before the saga's
// transaction. That transaction has to see it.
func TestSagaReadsItsRunsInItsTransaction(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		for name, giveUp := range undoings {
			late := &lateStore{Backend: be}
			c := isolationSaga(t, late, "late-"+name)
			run := stepRun(t, be, "late-"+name, store.StateRetryableConflict)
			late.before = func() {
				if claim, err := claimStep(be, run); claim == nil || err != nil {
					t.Errorf("%v %v", claim, err)
				}
			}
			if err := giveUp(c, "late-"+name); !errors.Is(err, ErrStepInFlight) {
				t.Errorf("%s undid a step whose call is on its way: %v", name, err)
			}
		}
	})
}

// lateStore runs before once, just before a transaction of a saga begins.
type lateStore struct {
	store.Backend
	before func()
}

func (s *lateStore) UpdateKVWithRuns(ctx context.Context, ns, key string, fn func(store.RunView, []byte, bool) ([]byte, error)) error {
	if do := s.before; do != nil {
		s.before = nil
		do()
	}
	return s.Backend.UpdateKVWithRuns(ctx, ns, key, fn)
}
