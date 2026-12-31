package tx

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/store"
)

// A step becomes COMMITTED when somebody reports its run. Until then the saga
// says PENDING, also when the run is on its way, has no known outcome, or
// succeeded. So whoever undoes a saga asks the runs, not only the steps.
//
// The runs are read in the transaction that changes the saga (mutateSagaByRuns).
// It also closes the operation keys of the steps that it gives up: a run that
// starts under such a key later, or that waited for its turn, is never sent. So
// one of the two is always seen by the other: the run by whoever undoes the saga,
// or the closed key by whoever claims the run.

var (
	// ErrStepInFlight: the run of a step that never committed may still act.
	ErrStepInFlight = errors.New("the run of a saga step is not settled")
	// ErrStepUnreported: the run of a step succeeded and the step was not
	// committed, so its effect would stay behind.
	ErrStepUnreported = errors.New("the run of a saga step succeeded, but the step is not committed")
	// ErrStepRunUnknown: Seigo cannot tell whether the step ran.
	ErrStepRunUnknown = errors.New("no run is known for the saga step")
)

type runFact struct {
	link string // what the step named when the run was read
	run  *store.RunRecord
}

// RunFacts is what is known about the runs of steps that did not commit.
type RunFacts map[string]runFact

func (st *Step) link() string {
	if st.RunID != "" {
		return "run " + st.RunID
	}
	if st.OperationKey != "" {
		return "key " + st.OperationKey
	}
	return ""
}

func (st *Step) open() bool { return st.State == StepPending || st.State == StepFailed }

// runFacts reads the runs of s outside a transaction, for a plan that somebody
// looks at. It is nil without a store: then there are no runs to ask.
func (c *Coordinator) runFacts(ctx context.Context, s *Saga) (RunFacts, error) {
	if c.be == nil {
		return nil, nil
	}
	return factsOf(ctx, s, c.be.GetRunByID, c.be.GetRunByIdempotencyKey)
}

type readRun func(ctx context.Context, idOrKey string) (*store.RunRecord, error)

func factsOf(ctx context.Context, s *Saga, byID, byKey readRun) (RunFacts, error) {
	facts := RunFacts{}
	// In one order, because each read can take a lock.
	for _, id := range slices.Sorted(maps.Keys(s.Steps)) {
		st := s.Steps[id]
		if !st.open() || st.link() == "" {
			continue
		}
		var run *store.RunRecord
		var err error
		if st.RunID != "" {
			run, err = byID(ctx, st.RunID)
		} else if run, err = byKey(ctx, st.OperationKey); errors.Is(err, store.ErrNotFound) {
			run, err = nil, nil // never admitted
		}
		if err != nil {
			return nil, fmt.Errorf("read the run of step %q: %w", id, err)
		}
		facts[id] = runFact{st.link(), run}
	}
	return facts, nil
}

// closeKeys ends the dispatch under the keys of the steps that s gives up: all
// that did not commit when the whole saga is undone, and those that a repair
// closes.
func (f RunFacts) closeKeys(ctx context.Context, s *Saga, runs store.RunView) error {
	for _, id := range slices.Sorted(maps.Keys(s.Steps)) {
		st := s.Steps[id]
		if !st.open() || st.Effect == effectReadOnly || s.State == StateOpen && (s.Repair == nil || !slices.Contains(s.Repair.Close, id)) {
			continue
		}
		key := st.OperationKey
		if run := f[id].run; run != nil {
			key = run.IdempotencyKey
		}
		if key == "" {
			continue
		}
		if err := runs.CloseKey(ctx, key, "saga "+s.TxID+", step "+id); err != nil {
			return fmt.Errorf("close the operation key of step %q: %w", id, err)
		}
	}
	return nil
}

// mayHaveActed reports whether the run of a step that did not commit has, or
// may still get, an effect.
func (f RunFacts) mayHaveActed(st *Step) (*store.RunRecord, error) {
	if f == nil || !st.open() || st.link() == "" {
		return nil, nil
	}
	fact, ok := f[st.ID]
	if !ok || fact.link != st.link() {
		return nil, fmt.Errorf("%w: step %q changed meanwhile; try again", ErrStepRunUnknown, st.ID)
	}
	if fact.run == nil || neverApplied(fact.run) {
		return nil, nil
	}
	return fact.run, nil
}

func neverApplied(run *store.RunRecord) bool {
	switch run.State {
	case engine.StateFailed, engine.StateRetryableConflict:
		return true
	case engine.StateReconciled:
		return run.ReconciliationDisposition == engine.DispositionFailed || run.ReconciliationDisposition == engine.DispositionRolledBack
	}
	return false
}

func applied(run *store.RunRecord) bool {
	return engine.RunResult{Run: *run}.Succeeded()
}

// blocked refuses to undo or close step id. It is the one rule for both ways to
// recover. A pivot that committed, or may have, blocks itself and all that was
// registered before it, because it was built on that. A step whose own run is
// not settled blocks until it is.
func blocked(s *Saga, id string, facts RunFacts) error {
	seen := false
	for _, pid := range s.StepOrder {
		seen = seen || pid == id
		p := s.Steps[pid]
		if !seen || p == nil || p.Effect != effectPivot || s.Steps[id].Effect == effectReadOnly {
			continue
		}
		if !p.open() {
			return fmt.Errorf("%w: pivot step %q committed in saga %s", ErrPivotCommitted, pid, s.TxID)
		}
		run, err := facts.mayHaveActed(p)
		if err != nil {
			return err
		}
		if run != nil {
			return fmt.Errorf("%w: pivot step %q in saga %s may have taken effect (run %s is %s)", ErrPivotCommitted, pid, s.TxID, run.ID, run.State)
		}
	}
	st := s.Steps[id]
	run, err := facts.mayHaveActed(st)
	switch {
	case err != nil:
		return err
	case run == nil || st.Effect == effectReadOnly:
		return nil
	case applied(run):
		return fmt.Errorf("%w: step %q, run %s; commit the step first", ErrStepUnreported, id, run.ID)
	}
	return fmt.Errorf("%w: step %q, run %s is %s; reconcile it first", ErrStepInFlight, id, run.ID, run.State)
}

// pivotKnown refuses to take the caller's word that a pivot failed.
func (f RunFacts) pivotKnown(s *Saga, failed string) error {
	st := s.Steps[failed]
	if f == nil || st == nil || st.Effect != effectPivot || !st.open() || st.link() != "" {
		return nil
	}
	return fmt.Errorf("%w: pivot step %q was reported as failed; attach its run", ErrStepRunUnknown, failed)
}

// unlinked lists the open steps for which no run was found. A step that never
// started is among them, and one that acted under a key nobody named.
func (f RunFacts) unlinked(s *Saga, ids []string) []string {
	var out []string
	for _, id := range ids {
		if st := s.Steps[id]; f != nil && st.open() && f[id].run == nil && st.Effect != effectReadOnly {
			out = append(out, id)
		}
	}
	return out
}

// admits checks the run that commits a step against the one it named before.
// Another run is accepted only when the operation key says so, or nothing did.
func (st *Step) admits(runID string, run *store.RunRecord) error {
	if run != nil && st.OperationKey != "" && run.IdempotencyKey != st.OperationKey {
		return fmt.Errorf("%w: run %q does not have the operation key of step %q", ErrStepRunUnknown, runID, st.ID)
	}
	if st.RunID != "" && st.RunID != runID {
		return fmt.Errorf("%w: step %q has run %q attached", ErrRunAlreadyBound, st.ID, st.RunID)
	}
	return nil
}

// AttachRun names the run of a PENDING step whatever became of it, so that
// compensation takes its outcome into account. Another run can replace it only
// when the first one certainly had no effect.
func (c *Coordinator) AttachRun(ctx context.Context, txID, stepID, runID string) error {
	runID = strings.TrimSpace(runID)
	if c.be == nil {
		return errors.New("attaching a run needs a store")
	}
	run, err := c.be.GetRunByID(ctx, runID)
	if err != nil {
		return fmt.Errorf("validate run_id %q: %w", runID, err)
	}
	check := func(s *Saga, facts RunFacts) (*Step, error) {
		st, ok := s.Steps[stepID]
		switch {
		case !ok:
			return nil, fmt.Errorf("%w: %s", ErrStepNotFound, stepID)
		case s.State != StateOpen:
			return nil, fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		case st.State != StepPending:
			return nil, fmt.Errorf("%w: step %q is %s", ErrIllegalSagaTransition, stepID, st.State)
		case st.Action != "" && run.ActionName != st.Action:
			return nil, fmt.Errorf("run_id %q action %q does not match step %q action %q", runID, run.ActionName, stepID, st.Action)
		case st.RunID == runID:
			return st, nil
		}
		if before, err := facts.mayHaveActed(st); err != nil {
			return nil, err
		} else if before != nil && before.ID != runID {
			return nil, fmt.Errorf("%w: step %q has run %q, which is %s", ErrRunAlreadyBound, stepID, before.ID, before.State)
		}
		return st, nil
	}
	s, err := c.Get(ctx, txID)
	if err != nil {
		return err
	}
	facts, err := c.runFacts(ctx, s)
	if err != nil {
		return err
	}
	if _, err := check(s, facts); err != nil {
		return err
	}
	if err := c.bindRun(ctx, runID, txID, stepID); err != nil {
		return err
	}
	_, err = c.mutateSagaWithRuns(ctx, txID, func(s *Saga, runs store.RunView) error {
		facts, err := factsOf(ctx, s, runs.RunByID, runs.RunByKey)
		if err != nil {
			return err
		}
		st, err := check(s, facts)
		if err != nil {
			return err
		}
		if st.RunID == runID {
			return facts.closeKeys(ctx, s, runs)
		}
		// It can have been pruned since it was looked at. From here on it cannot.
		if run, err = runs.RunByID(ctx, runID); err != nil {
			return fmt.Errorf("validate run_id %q: %w", runID, err)
		}
		// The key was for the first run; this one is known by its ID.
		st.RunID, st.OperationKey = runID, run.IdempotencyKey
		s.UpdatedAt = nowUTC()
		if err := c.appendSigned(s, "saga_step_run_attached", "seigo-tx", fmt.Sprintf("Attached run %s to step %s", runID, stepID),
			map[string]any{"step_id": stepID, "run_id": runID, "run_state": run.State}); err != nil {
			return err
		}
		return facts.closeKeys(ctx, s, runs)
	})
	return err
}
