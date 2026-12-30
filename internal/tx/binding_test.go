package tx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func bindingEnv(t *testing.T) (*Coordinator, *store.Store, *proof.Identity) {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewCoordinatorWithBackend(id, st), st, id
}

func verifiedRun(t *testing.T, st *store.Store, id string) {
	t.Helper()
	if _, _, err := st.CreateRunIfNotExists(context.Background(), store.RunRecord{ID: id, ActionName: "pay", IdempotencyKey: "k-" + id, State: "VERIFIED"}); err != nil {
		t.Fatal(err)
	}
}

func openSaga(t *testing.T, c *Coordinator, txID string, steps ...string) {
	t.Helper()
	if _, err := c.Begin(t.Context(), txID); err != nil {
		t.Fatal(err)
	}
	for _, id := range steps {
		if err := c.AddStep(t.Context(), txID, Step{ID: id, Action: "pay", CompensateAction: "refund"}); err != nil {
			t.Fatal(err)
		}
	}
}

// B3-1: one VERIFIED run cannot commit two steps, in one saga or in two, so
// compensating everything refunds the one payment once.
func TestOneRunBacksOneStep(t *testing.T) {
	c, st, id := bindingEnv(t)
	verifiedRun(t, st, "run-1")
	verifiedRun(t, st, "run-2")
	openSaga(t, c, "tx-a", "s1", "s2")
	openSaga(t, c, "tx-b", "s1")

	if err := c.CommitStep(t.Context(), "tx-a", "s1", "run-1"); err != nil {
		t.Fatal(err)
	}
	fresh := NewCoordinatorWithBackend(id, st) // another process
	for _, again := range []struct{ tx, step, run string }{{"tx-a", "s2", "run-1"}, {"tx-b", "s1", "run-1"}, {"tx-b", "s1", " run-1 "}} {
		if err := fresh.CommitStep(t.Context(), again.tx, again.step, again.run); !errors.Is(err, ErrRunAlreadyBound) {
			t.Fatalf("%+v: %v, want ErrRunAlreadyBound", again, err)
		}
	}
	refunds := 0
	for _, txID := range []string{"tx-a", "tx-b"} {
		if _, err := c.FailStepAndCompensate(context.Background(), txID, "", "undo", func(context.Context, Step) error { refunds++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if refunds != 1 {
		t.Fatalf("one payment was refunded %d times", refunds)
	}
	// Compensation does not free the run for another step.
	openSaga(t, c, "tx-c", "s1")
	if err := c.CommitStep(t.Context(), "tx-c", "s1", "run-1"); !errors.Is(err, ErrRunAlreadyBound) {
		t.Fatalf("a compensated run was used again: %v", err)
	}
	if err := c.CommitStep(t.Context(), "tx-c", "s1", "run-2"); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// Many sagas race for one run: exactly one step commits.
func TestRunBindingRace(t *testing.T) {
	c, st, id := bindingEnv(t)
	verifiedRun(t, st, "run-1")
	const n = 12
	for i := range n {
		openSaga(t, c, fmt.Sprintf("tx-%d", i), "s")
	}
	var won atomic.Int64
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			err := NewCoordinatorWithBackend(id, st).CommitStep(t.Context(), fmt.Sprintf("tx-%d", i), "s", "run-1")
			if err == nil {
				won.Add(1)
			} else if !errors.Is(err, ErrRunAlreadyBound) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d steps committed with one run", won.Load())
	}
}

// A call that could not commit does not use up the run, and a crash between
// the binding and the commit leaves the step able to commit.
func TestRunBindingFailuresAreSafe(t *testing.T) {
	c, st, _ := bindingEnv(t)
	verifiedRun(t, st, "run-1")
	openSaga(t, c, "tx-a", "s1", "s2")
	if err := c.CommitStep(t.Context(), "tx-a", "nope", "run-1"); !errors.Is(err, ErrStepNotFound) {
		t.Fatal(err)
	}
	if err := c.bindRun(t.Context(), "run-1", "tx-a", "s1"); err != nil { // crash after this write
		t.Fatal(err)
	}
	if err := c.CommitStep(t.Context(), "tx-a", "s2", "run-1"); !errors.Is(err, ErrRunAlreadyBound) {
		t.Fatalf("the orphaned binding was ignored: %v", err)
	}
	if err := c.CommitStep(t.Context(), "tx-a", "s1", "run-1"); err != nil {
		t.Fatalf("the interrupted commit cannot be repeated: %v", err)
	}
}

// Steps committed by a version without bindings are bound on first use.
func TestRunBindingBackfill(t *testing.T) {
	c, st, _ := bindingEnv(t)
	verifiedRun(t, st, "run-1")
	old, err := json.Marshal(&Saga{TxID: "tx-old", State: StateCommitted, StepOrder: []string{"s"},
		Steps: map[string]*Step{"s": {ID: "s", RunID: "run-1", Action: "pay", State: StepCommitted}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateKV(context.Background(), kvNamespace, "tx-old", func([]byte, bool) ([]byte, error) { return old, nil }); err != nil {
		t.Fatal(err)
	}
	openSaga(t, c, "tx-new", "s")
	if err := c.CommitStep(t.Context(), "tx-new", "s", "run-1"); !errors.Is(err, ErrRunAlreadyBound) {
		t.Fatalf("a run of an older saga was used again: %v", err)
	}
}

// The coordinator without a database keeps the same rule in its own file.
func TestRunBindingWithoutBackend(t *testing.T) {
	c := newTestCoordinators(t)["file"]
	openSaga(t, c, "tx-a", "s1", "s2")
	openSaga(t, c, "tx-b", "s1")
	if err := c.CommitStep(t.Context(), "tx-a", "s1", "r"); err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]string{{"tx-a", "s2"}, {"tx-b", "s1"}} {
		if err := c.CommitStep(t.Context(), x[0], x[1], "r"); !errors.Is(err, ErrRunAlreadyBound) {
			t.Fatalf("%v: %v", x, err)
		}
	}
}
