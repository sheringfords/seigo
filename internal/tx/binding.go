package tx

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sheringfords/seigo/internal/store"
)

// The run binding makes "step cites run" injective over all sagas
// (StepRunInjective in spec/SeigoKernel.tla). A run is evidence of one effect.
// If two steps could cite it, compensating both would undo one effect twice,
// for example refund one payment two times.

// RunBindingNamespace is the kv_state namespace of the bindings: one record
// per run, written once and never removed.
const RunBindingNamespace = "saga_run_binding"

const (
	runBindingPrefix = "run/"
	// runBindingReady marks that sagas written by versions without bindings
	// have been read in.
	runBindingReady = "meta/backfilled"
)

type runBinding struct {
	TxID   string `json:"tx_id"`
	StepID string `json:"step_id"`
}

// bindRun binds runID to the step, or fails with ErrRunAlreadyBound when it is
// bound to another one. Binding it to the same step again is not an error.
func (c *Coordinator) bindRun(runID, txID, stepID string) error {
	ctx := context.Background()
	if err := c.backfillBindings(ctx); err != nil {
		return fmt.Errorf("read run bindings of existing sagas: %w", err)
	}
	held, err := insertBinding(ctx, c.be, runID, runBinding{txID, stepID})
	if err != nil {
		return err
	}
	if held != (runBinding{txID, stepID}) {
		return fmt.Errorf("%w: run %q", ErrRunAlreadyBound, runID)
	}
	return nil
}

// insertBinding inserts b if the run has no binding, and returns the binding
// that counts.
func insertBinding(ctx context.Context, be store.Backend, runID string, b runBinding) (held runBinding, err error) {
	err = be.UpdateKV(ctx, RunBindingNamespace, runBindingPrefix+runID, func(cur []byte, exists bool) ([]byte, error) {
		held = b
		if exists {
			if err := json.Unmarshal(cur, &held); err != nil {
				return nil, fmt.Errorf("corrupt run binding: %w", err)
			}
			return cur, nil
		}
		return json.Marshal(b)
	})
	return held, err
}

// backfillBindings binds, once per database, the runs of steps that were
// committed before bindings existed. Where such sagas already share a run, one
// of the steps gets the binding; the past commits are left as they are.
func (c *Coordinator) backfillBindings(ctx context.Context) error {
	if c.bindingsReady.Load() {
		return nil
	}
	_, done, err := c.be.GetKV(ctx, RunBindingNamespace, runBindingReady)
	if err != nil {
		return err
	}
	if !done {
		sagas, err := c.be.ListKV(ctx, kvNamespace)
		if err != nil {
			return err
		}
		for _, raw := range sagas {
			var s Saga
			if err := json.Unmarshal(raw, &s); err != nil {
				return err
			}
			for _, st := range s.Steps {
				if st == nil || st.RunID == "" {
					continue
				}
				if _, err := insertBinding(ctx, c.be, st.RunID, runBinding{s.TxID, st.ID}); err != nil {
					return err
				}
			}
		}
		if err := c.be.UpdateKV(ctx, RunBindingNamespace, runBindingReady, func([]byte, bool) ([]byte, error) { return []byte(`true`), nil }); err != nil {
			return err
		}
	}
	c.bindingsReady.Store(true)
	return nil
}
