package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// Quiescent reports whether the request of run can no longer arrive at its
// target (HumanReconcile in spec/SeigoKernel.tla). Until then neither an
// operator nor a probe can say that it had no effect, and the same effect must
// not be sent under another key. The time counts from the last thing known
// about the run before somebody reconciled it. It is an assumption about the
// network: a request that is delivered later than this is not covered.
func (e *Engine) Quiescent(ctx context.Context, run *store.RunRecord) error {
	events, err := e.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return err
	}
	last, timeout := run.UpdatedAt, e.dispatchTimeout(run)
	settled := run.State == StateReconciled
	for _, ev := range slices.Backward(events) {
		switch ev.EventType {
		case proof.EventReconciled, proof.EventProbeConfirmedAbsent, proof.EventProbeConfirmedCommitted, proof.EventProbeInconclusive, proof.EventOutcomeClaimed:
			continue
		case proof.EventDispatched:
			// What the dispatcher used, whatever the configuration says now.
			timeout = max(timeout, effectkernel.DispatchedTimeout(ev))
		}
		if settled {
			last, settled = ev.TimestampUTC, false
		}
	}
	at, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return fmt.Errorf("%w: run %s has no valid time: %w", ErrNotQuiescent, run.ID, err)
	}
	window := timeout + config.DefaultQuiescenceGrace
	if wait := window - max(e.now().Sub(at), 0); wait > 0 {
		return &NotQuiescentError{RunID: run.ID, Wait: wait, Window: window}
	}
	return nil
}

// NotQuiescentError is ErrNotQuiescent with the time that is left to wait.
type NotQuiescentError struct {
	RunID        string
	Wait, Window time.Duration
}

func (e *NotQuiescentError) Error() string {
	return fmt.Sprintf("%v: run %s can be settled as not applied in %s (%s after its last activity)", ErrNotQuiescent, e.RunID, e.Wait.Round(time.Millisecond), e.Window)
}

func (e *NotQuiescentError) Unwrap() error { return ErrNotQuiescent }

// dispatchTimeout is the longest time that a request of run may take.
func (e *Engine) dispatchTimeout(run *store.RunRecord) time.Duration {
	if e.Config == nil {
		return config.DefaultTimeout
	}
	if act, ok := e.Config.Actions[run.ActionName]; ok {
		if d, err := act.TimeoutDuration(); err == nil {
			return d
		}
	}
	if t, ok := e.Config.Targets[run.Inputs["_seigo_target"]]; ok {
		return t.TimeoutDuration()
	}
	return config.DefaultTimeout
}

// Reconcile records an explicit human disposition for an UNCERTAIN Run
// (including stale DISPATCHED runs recovered into UNCERTAIN).
func (e *Engine) Reconcile(ctx context.Context, req ReconcileRequest) (*store.RunRecord, error) {
	disp := strings.TrimSpace(strings.ToLower(req.Disposition))
	switch disp {
	case DispositionSucceeded, DispositionFailed, DispositionRolledBack:
	default:
		return nil, fmt.Errorf("invalid disposition %q (must be succeeded, failed, or rolled_back)", req.Disposition)
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return nil, errors.New("reconciliation --reason is required")
	}
	actor := resolveActor(req.Actor)

	run, err := e.GetRun(ctx, req.RunID)
	if err != nil {
		return nil, err
	}
	if run.State != StateUncertain {
		return nil, fmt.Errorf("%w: run %s is in state %s", ErrNotReconcilable, run.ID, run.State)
	}

	if req.Generation != 0 && req.Generation != run.DispatchGeneration || req.UpdatedAt != "" && req.UpdatedAt != run.UpdatedAt {
		return nil, fmt.Errorf("%w (run %s is at generation %d, updated at %s)", store.ErrRunChanged, run.ID, run.DispatchGeneration, run.UpdatedAt)
	}

	if disp != DispositionSucceeded {
		if err := e.Quiescent(ctx, run); err != nil {
			return nil, err
		}
	}

	now, seenAt := e.nowUTC(), run.UpdatedAt
	run.State = StateReconciled
	run.ReconciliationDisposition = disp
	run.ReconciliationReason = reason
	run.ReconciliationActor = actor
	run.ReconciledAt = now
	run.UpdatedAt = now

	if err := e.Store.Reconcile(ctx, e.Identity, *run, seenAt, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventReconciled,
		TimestampUTC:   now,
		Actor:          actor,
		Summary:        fmt.Sprintf("Reconciled as %s by %s: %s", disp, actor, reason),
		Details: map[string]any{
			"disposition": disp,
			"reason":      reason,
			"actor":       actor,
		},
	}); err != nil {
		return nil, fmt.Errorf("record reconciled event: %w", err)
	}
	e.Metrics.Reached("reconciled")
	return run, nil
}

// AutoReconcile probes the authoritative reconciliation driver configured for
// an UNCERTAIN Run and transitions it only on an authoritative verdict.
func (e *Engine) AutoReconcile(ctx context.Context, runID string) (*AutoReconcileResult, error) {
	return e.AutoReconcileWithDriver(ctx, runID, nil)
}

// AutoReconcileWithDriver probes overrideDriver (if non-nil) or the action's
// configured reconciliation driver without mutating Engine.Drivers (race-free).
func (e *Engine) AutoReconcileWithDriver(ctx context.Context, runID string, overrideDriver reconcile.Driver) (*AutoReconcileResult, error) {
	run, err := e.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	if run.State != StateUncertain {
		return nil, fmt.Errorf("%w: run %s is in state %s", ErrNotReconcilable, run.ID, run.State)
	}

	drv := overrideDriver
	if drv == nil {
		var act config.Action
		if e.Config != nil {
			act = e.Config.Actions[run.ActionName]
		}
		drv, err = e.driverForAction(run.ActionName, act)
		if err != nil {
			return nil, fmt.Errorf("initialize reconcile driver: %w", err)
		}
	}
	if drv == nil {
		return nil, fmt.Errorf("%w: action %q", ErrNoReconcileDriver, run.ActionName)
	}

	// Before the probe: what it reads while the request can still arrive does
	// not show that the write will stay absent.
	notQuiet := e.Quiescent(ctx, run)
	k := e.kernel()
	res := k.Ask(ctx, *run, drv)
	verdict := res.Verdict
	if verdict == reconcile.VerdictConfirmedAbsent && notQuiet != nil {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, k.ProbeEvent(*run, res, notQuiet.Error())); err != nil {
			return nil, fmt.Errorf("record probe_confirmed_absent event: %w", err)
		}
		return &AutoReconcileResult{Run: *run, Probe: res}, notQuiet
	}
	if verdict != reconcile.VerdictConfirmedCommitted && verdict != reconcile.VerdictConfirmedAbsent {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, k.ProbeEvent(*run, res, "")); err != nil {
			return nil, fmt.Errorf("record probe_inconclusive event: %w", err)
		}
		return &AutoReconcileResult{Run: *run, Probe: res}, fmt.Errorf("%w: %s", ErrProbeInconclusive, res.Reason)
	}
	done, ok, err := k.ReconcileByProbe(ctx, *run, res)
	if err != nil {
		return nil, fmt.Errorf("auto-reconcile the run: %w", err)
	}
	if !ok { // somebody else settled it
		if run, err = e.Store.GetRunByID(ctx, run.ID); err != nil {
			return nil, err
		}
		done = *run
	}
	return &AutoReconcileResult{Run: done, Probe: res}, nil
}
