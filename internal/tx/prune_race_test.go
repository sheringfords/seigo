package tx

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func testIdentity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// oldRun is a run of 100 days ago whose events are in an epoch, and the request that
// prunes it.
func oldRun(t *testing.T, be store.Backend, id *proof.Identity, name string) (store.RunRecord, store.PruneRequest) {
	t.Helper()
	at := time.Now().Add(-100 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
	r := store.RunRecord{ID: name, ActionName: "pay", IdempotencyKey: "k-" + name, InputHash: "h", State: store.StateVerified, TenantID: "default", CreatedAt: at, UpdatedAt: at}
	if _, created, err := be.CreateRunWithEventIfNotExists(t.Context(), id, r, store.AdmittedEvent(r, "test")); err != nil || !created {
		t.Fatal(created, err)
	}
	scope, _, err := store.CutEpochs(t.Context(), be, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	evs, err := be.ListEvents(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	last := evs[len(evs)-1].EventHash
	return r, store.PruneRequest{Scope: scope, Ends: map[string]bool{last: true}, Bundle: string(slices.Repeat([]byte("b"), 64)), MinAge: 30 * 24 * time.Hour, Now: time.Now(),
		Holds: []store.PruneHold{PruneHold()}, Runs: []store.PruneRun{{ID: name, Events: len(evs), Root: last}}}
}

// references are the ways in which a saga comes to need a run. begin is what comes before.
var references = map[string]struct {
	begin, refer func(t *testing.T, c *Coordinator, txID string, run store.RunRecord) error
}{
	"commits a step": {
		func(t *testing.T, c *Coordinator, txID string, _ store.RunRecord) error {
			openSaga(t, c, txID, "a")
			return nil
		},
		func(t *testing.T, c *Coordinator, txID string, run store.RunRecord) error {
			return c.CommitStep(t.Context(), txID, "a", run.ID)
		},
	},
	"attaches a run": {
		func(t *testing.T, c *Coordinator, txID string, _ store.RunRecord) error {
			openSaga(t, c, txID, "a")
			return nil
		},
		func(t *testing.T, c *Coordinator, txID string, run store.RunRecord) error {
			return c.AttachRun(t.Context(), txID, "a", run.ID)
		},
	},
	"adds a step with its key": {
		func(t *testing.T, c *Coordinator, txID string, _ store.RunRecord) error {
			openSaga(t, c, txID)
			return nil
		},
		func(t *testing.T, c *Coordinator, txID string, run store.RunRecord) error {
			return c.AddStep(t.Context(), txID, Step{ID: "a", Action: "pay", CompensateAction: "refund", OperationKey: run.IdempotencyKey})
		},
	},
	"is new and commits a step": {
		func(*testing.T, *Coordinator, string, store.RunRecord) error { return nil },
		func(t *testing.T, c *Coordinator, txID string, run store.RunRecord) error {
			if _, err := c.Begin(t.Context(), txID); err != nil {
				return err
			}
			if err := c.AddStep(t.Context(), txID, Step{ID: "a", Action: "pay", CompensateAction: "refund"}); err != nil {
				return err
			}
			return c.CommitStep(t.Context(), txID, "a", run.ID)
		},
	},
}

// The prune has read the sagas when one of them comes to need its run: the saga waits,
// and then hears that the run was pruned.
func TestSagaAfterThePruneHasLooked(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be, id := open(), testIdentity(t)
		for name, ref := range references {
			t.Run(name, func(t *testing.T) {
				c := NewCoordinatorWithBackend(id, be)
				run, req := oldRun(t, be, id, "first-"+name)
				openSaga(t, c, "other "+name) // so that there is a saga to look at
				if err := ref.begin(t, c, name, run); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				looked := false
				needs := req.Holds[0].Needs
				req.Holds[0].Needs = func(key string, raw []byte) ([]string, error) {
					refs, err := needs(key, raw)
					if !looked {
						looked = true
						go func() { done <- ref.refer(t, c, name, run) }()
						select {
						case err := <-done:
							t.Errorf("the saga did not wait for the prune: %v", err)
							done <- err
						case <-time.After(300 * time.Millisecond):
						}
					}
					return refs, err
				}
				res, err := be.(store.Pruner).PruneRuns(t.Context(), req)
				if err != nil || res.Pruned != 1 || !looked {
					t.Fatalf("%+v %v", res, err)
				}
				if err := <-done; !errors.Is(err, store.ErrRunPruned) {
					t.Errorf("the saga took a run that is gone: %v", err)
				}
				if s, err := c.Get(t.Context(), name); err != nil || s.Steps["a"] != nil && (s.Steps["a"].State != StepPending || s.Steps["a"].link() != "") {
					t.Errorf("%+v %v", s, err)
				}
			})
		}
	})
}

// The saga is about to commit its reference when the prune comes: the run stays, then and
// as long as the saga is open.
func TestPruneAfterTheSagaHasLooked(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be, id := open(), testIdentity(t)
		for name, ref := range references {
			t.Run(name, func(t *testing.T) {
				skew := &skewStore{Backend: be}
				c := NewCoordinatorWithBackend(id, skew)
				run, req := oldRun(t, be, id, "second-"+name)
				if err := ref.begin(t, c, name, run); err != nil {
					t.Fatal(err)
				}
				type result struct {
					store.PruneResult
					err error
				}
				done := make(chan result, 1)
				// In the transaction that writes the reference, and not in one before it.
				skew.when = func(ns, key string, next []byte) bool {
					refs, err := PruneHold().Needs(key, next)
					return ns == kvNamespace && key == name && err == nil && (slices.Contains(refs, run.ID) || slices.Contains(refs, run.IdempotencyKey))
				}
				reached := false
				skew.between = func() {
					reached = true
					go func() {
						res, err := be.(store.Pruner).PruneRuns(t.Context(), req)
						done <- result{res, err}
					}()
					time.Sleep(300 * time.Millisecond) // it says "in use" by now, or waits for this commit
				}
				if err := ref.refer(t, c, name, run); err != nil || !reached {
					t.Fatal(reached, err)
				}
				if got := <-done; got.err != nil || got.Pruned != 0 || got.Kept[run.ID] == "" {
					t.Errorf("while the saga commits: %+v", got)
				}
				res, err := be.(store.Pruner).PruneRuns(t.Context(), req)
				if err != nil || res.Pruned != 0 || res.Kept[run.ID] != "saga "+name+" needs it" {
					t.Errorf("after the saga has committed: %+v %v", res, err)
				}
				if _, err := be.GetRunByID(t.Context(), run.ID); err != nil {
					t.Error(err)
				}
			})
		}
	})
}
