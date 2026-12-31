package dst

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// FaultyBackend wraps a store.Backend with deterministic storage faults and a
// faithful SIGKILL model.
//
// SIGKILL is not context cancellation: a cancelled context still lets the
// process run its WithoutCancel finalization (mark UNCERTAIN, release
// leases, append events), so it only exercises graceful shutdown. A kill
// point instead freezes the instance: the operation at the kill point is
// either not applied (PhaseBefore) or applied durably without the caller
// ever learning of it (PhaseAfter), and every later operation on this
// instance — including finalization and Close — fails with
// ErrProcessKilled and never reaches storage. Recovery is modelled by
// opening a fresh backend on the same storage (a "restarted process").
type FaultyBackend struct {
	inner  store.Backend
	faults *FaultInjector

	mu        sync.Mutex
	killed    bool
	killedCh  chan struct{}
	ops       uint64
	killAt    uint64
	killPhase string
	log       []string
}

var _ store.Backend = (*FaultyBackend)(nil)

// NewFaultyBackend wraps inner. faults may be nil (only explicit KillAt/Kill).
func NewFaultyBackend(inner store.Backend, faults *FaultInjector) *FaultyBackend {
	return &FaultyBackend{inner: inner, faults: faults, killedCh: make(chan struct{})}
}

// Inner returns the wrapped backend (for the test harness to close or reuse
// the underlying storage after a kill).
func (f *FaultyBackend) Inner() store.Backend { return f.inner }

// KillAt schedules a SIGKILL at the n-th operation (1-based) in phase.
func (f *FaultyBackend) KillAt(n uint64, phase string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killAt, f.killPhase = n, phase
}

// Kill freezes the instance immediately.
func (f *FaultyBackend) Kill() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.freezeLocked("kill")
}

func (f *FaultyBackend) freezeLocked(why string) {
	if !f.killed {
		f.killed = true
		close(f.killedCh)
		f.log = append(f.log, "KILLED:"+why)
	}
}

// Killed is closed when the instance is frozen; simulated components select
// on it to stop, as a killed process's goroutines would.
func (f *FaultyBackend) Killed() <-chan struct{} { return f.killedCh }

// IsKilled reports whether the instance is frozen.
func (f *FaultyBackend) IsKilled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.killed
}

// Log returns the operation log ("<op>:<key>" for applied operations,
// "KILLED:<why>" at the kill point, "FAULT:<kind>:<op>" for injected errors).
func (f *FaultyBackend) Log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

func (f *FaultyBackend) begin(op, key string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.killed {
		return "", ErrProcessKilled
	}
	f.ops++
	phase := ""
	if f.killAt != 0 && f.ops == f.killAt {
		phase = f.killPhase
	} else if f.faults != nil {
		d := f.faults.StorageDecision(op, key)
		switch d.Kind {
		case FaultStorageBusy, FaultStorageCrash:
			f.log = append(f.log, fmt.Sprintf("FAULT:%s:%s", d.Kind, op))
			return "", d.Err()
		case FaultProcessKill:
			phase = d.Phase
		}
	}
	if phase == PhaseBefore {
		f.freezeLocked(fmt.Sprintf("before:%s:%s", op, key))
		return "", ErrProcessKilled
	}
	return phase, nil
}

func (f *FaultyBackend) end(op, key, phase string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.killed {
		// Killed while the call was in flight: whatever the storage did, this
		// process never observes the result.
		return ErrProcessKilled
	}
	f.log = append(f.log, op+":"+key)
	if phase == PhaseAfter {
		f.freezeLocked(fmt.Sprintf("after:%s:%s", op, key))
		return ErrProcessKilled
	}
	return nil
}

func call0(f *FaultyBackend, op, key string, fn func() error) error {
	phase, err := f.begin(op, key)
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		if kErr := f.end(op+"!err", key, ""); kErr != nil {
			return kErr
		}
		return err
	}
	return f.end(op, key, phase)
}

func call1[T any](f *FaultyBackend, op, key string, fn func() (T, error)) (T, error) {
	var out T
	err := call0(f, op, key, func() error {
		var e error
		out, e = fn()
		return e
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return out, nil
}

func call2[A, B any](f *FaultyBackend, op, key string, fn func() (A, B, error)) (A, B, error) {
	var a A
	var b B
	err := call0(f, op, key, func() error {
		var e error
		a, b, e = fn()
		return e
	})
	if err != nil {
		var za A
		var zb B
		return za, zb, err
	}
	return a, b, nil
}

// Close closes the inner backend unless the instance was killed (a killed
// process never runs its shutdown path).
func (f *FaultyBackend) Close() error {
	f.mu.Lock()
	killed := f.killed
	f.mu.Unlock()
	if killed {
		return ErrProcessKilled
	}
	return f.inner.Close()
}

func (f *FaultyBackend) CreateRun(ctx context.Context, r store.RunRecord) error {
	return call0(f, "CreateRun", r.ID, func() error { return f.inner.CreateRun(ctx, r) })
}

func (f *FaultyBackend) CreateRunIfNotExists(ctx context.Context, r store.RunRecord) (store.RunRecord, bool, error) {
	return call2(f, "CreateRunIfNotExists", r.ID, func() (store.RunRecord, bool, error) { return f.inner.CreateRunIfNotExists(ctx, r) })
}

func (f *FaultyBackend) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (store.RunRecord, bool, error) {
	return call2(f, "CreateRunWithEventIfNotExists", r.ID, func() (store.RunRecord, bool, error) {
		return f.inner.CreateRunWithEventIfNotExists(ctx, id, r, ev)
	})
}

func (f *FaultyBackend) ClaimResourceFrontier(ctx context.Context, tenant, resource string, epoch uint64, runID, now string) (store.ResourceFrontier, error) {
	return call1(f, "ClaimResourceFrontier", tenant+"/"+resource, func() (store.ResourceFrontier, error) {
		return f.inner.ClaimResourceFrontier(ctx, tenant, resource, epoch, runID, now)
	})
}

func (f *FaultyBackend) GetResourceFrontier(ctx context.Context, tenant, resource string) (store.ResourceFrontier, bool, error) {
	return call2(f, "GetResourceFrontier", tenant+"/"+resource, func() (store.ResourceFrontier, bool, error) {
		return f.inner.GetResourceFrontier(ctx, tenant, resource)
	})
}

func (f *FaultyBackend) ClaimTransition(ctx context.Context, runID, fromState, toState string, dispatchPID int, errorSummary, updatedAt string) (bool, error) {
	return call1(f, "ClaimTransition", runID, func() (bool, error) {
		return f.inner.ClaimTransition(ctx, runID, fromState, toState, dispatchPID, errorSummary, updatedAt)
	})
}

func (f *FaultyBackend) TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error) {
	return call1(f, "TransitionRunState", runID, func() (bool, error) {
		return f.inner.TransitionRunState(ctx, runID, fromState, toState, errorSummary, updatedAt)
	})
}

func (f *FaultyBackend) TransitionWithEvent(ctx context.Context, id *proof.Identity, runID, fromState, toState, errorSummary, updatedAt string, evs ...proof.Event) (bool, error) {
	return call1(f, "TransitionWithEvent", runID, func() (bool, error) {
		return f.inner.TransitionWithEvent(ctx, id, runID, fromState, toState, errorSummary, updatedAt, evs...)
	})
}

func (f *FaultyBackend) CompleteWithEvents(ctx context.Context, id *proof.Identity, ownerID string, generation int64, r store.RunRecord, evs ...proof.Event) error {
	return call0(f, "CompleteWithEvents", r.ID, func() error { return f.inner.CompleteWithEvents(ctx, id, ownerID, generation, r, evs...) })
}

func (f *FaultyBackend) ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits ...store.CircuitLimit) (int64, bool, error) {
	return call2(f, "ClaimDispatchLease", runID, func() (int64, bool, error) {
		return f.inner.ClaimDispatchLease(ctx, runID, fromState, ownerID, leaseExpiresAt, updatedAt, limits...)
	})
}

func (f *FaultyBackend) ClaimWithEvents(ctx context.Context, id *proof.Identity, c store.ClaimRequest) (store.Grant, bool, error) {
	return call2(f, "ClaimWithEvents", c.RunID, func() (store.Grant, bool, error) { return f.inner.ClaimWithEvents(ctx, id, c) })
}

func (f *FaultyBackend) UseDispatch(ctx context.Context, id *proof.Identity, u store.DispatchUse, evs ...proof.Event) error {
	return call0(f, "UseDispatch", u.RunID, func() error { return f.inner.UseDispatch(ctx, id, u, evs...) })
}

func (f *FaultyBackend) Life(ctx context.Context) (store.Life, error) {
	return call1(f, "Life", "", func() (store.Life, error) { return f.inner.Life(ctx) })
}

func (f *FaultyBackend) Clock(ctx context.Context, own time.Time) (time.Time, error) {
	return f.inner.Clock(ctx, own)
}

func (f *FaultyBackend) RenewDispatchLease(ctx context.Context, r store.Renew) (time.Duration, bool, error) {
	return call2(f, "RenewDispatchLease", r.RunID, func() (time.Duration, bool, error) { return f.inner.RenewDispatchLease(ctx, r) })
}

func (f *FaultyBackend) RecoverDispatch(ctx context.Context, id *proof.Identity, r store.Recovery) (store.Verdict, bool, error) {
	return call2(f, "RecoverDispatch", r.RunID, func() (store.Verdict, bool, error) { return f.inner.RecoverDispatch(ctx, id, r) })
}

func (f *FaultyBackend) RecordHeartbeat(ctx context.Context, h store.Heartbeat) (store.Beat, error) {
	return call1(f, "RecordHeartbeat", h.RunID, func() (store.Beat, error) { return f.inner.RecordHeartbeat(ctx, h) })
}

func (f *FaultyBackend) ListOverdueApprovals(ctx context.Context, now time.Time, afterID string, limit int) ([]store.RunRecord, error) {
	return call1(f, "ListOverdueApprovals", afterID, func() ([]store.RunRecord, error) {
		return f.inner.ListOverdueApprovals(ctx, now, afterID, limit)
	})
}

func (f *FaultyBackend) CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r store.RunRecord) error {
	return call0(f, "CompleteDispatchedRun", r.ID, func() error { return f.inner.CompleteDispatchedRun(ctx, ownerID, generation, r) })
}

func (f *FaultyBackend) UpdateRun(ctx context.Context, r store.RunRecord) error {
	return call0(f, "UpdateRun", r.ID, func() error { return f.inner.UpdateRun(ctx, r) })
}

func (f *FaultyBackend) GetRunByID(ctx context.Context, id string) (*store.RunRecord, error) {
	return call1(f, "GetRunByID", id, func() (*store.RunRecord, error) { return f.inner.GetRunByID(ctx, id) })
}

func (f *FaultyBackend) GetRunByIdempotencyKey(ctx context.Context, key string) (*store.RunRecord, error) {
	return call1(f, "GetRunByIdempotencyKey", key, func() (*store.RunRecord, error) { return f.inner.GetRunByIdempotencyKey(ctx, key) })
}

func (f *FaultyBackend) ListRuns(ctx context.Context, limit int) ([]store.RunRecord, error) {
	return call1(f, "ListRuns", "", func() ([]store.RunRecord, error) { return f.inner.ListRuns(ctx, limit) })
}

func (f *FaultyBackend) ListOpenRuns(ctx context.Context, afterID string, limit int) ([]store.RunRecord, error) {
	return call1(f, "ListOpenRuns", afterID, func() ([]store.RunRecord, error) { return f.inner.ListOpenRuns(ctx, afterID, limit) })
}

func (f *FaultyBackend) QueryRuns(ctx context.Context, q store.RunQuery) (store.RunPage, error) {
	return call1(f, "QueryRuns", q.Tenant, func() (store.RunPage, error) { return f.inner.QueryRuns(ctx, q) })
}

func (f *FaultyBackend) RunAttributes(ctx context.Context, runID string) (model.Attributes, error) {
	return call1(f, "RunAttributes", runID, func() (model.Attributes, error) { return f.inner.RunAttributes(ctx, runID) })
}

func (f *FaultyBackend) RegisterAwakeable(ctx context.Context, a store.Awakeable) (string, error) {
	return call1(f, "RegisterAwakeable", a.RunID, func() (string, error) { return f.inner.RegisterAwakeable(ctx, a) })
}

func (f *FaultyBackend) RegisterEffect(ctx context.Context, e store.EffectIdentity) (string, error) {
	return call1(f, "RegisterEffect", e.RunID, func() (string, error) { return f.inner.RegisterEffect(ctx, e) })
}

func (f *FaultyBackend) RunStates(ctx context.Context, ids []string) (map[string]string, error) {
	return call1(f, "RunStates", fmt.Sprint(len(ids)), func() (map[string]string, error) { return f.inner.RunStates(ctx, ids) })
}

func (f *FaultyBackend) ListTenantRuns(ctx context.Context, tenant string, limit int) ([]store.RunRecord, error) {
	return call1(f, "ListTenantRuns", tenant, func() ([]store.RunRecord, error) { return f.inner.ListTenantRuns(ctx, tenant, limit) })
}

func (f *FaultyBackend) ListRunsInState(ctx context.Context, tenant, state string, limit int) ([]store.RunRecord, error) {
	return call1(f, "ListRunsInState", tenant+"/"+state, func() ([]store.RunRecord, error) {
		return f.inner.ListRunsInState(ctx, tenant, state, limit)
	})
}

func (f *FaultyBackend) CountRunsSince(ctx context.Context, actionName, sinceUTC string) (int, error) {
	return call1(f, "CountRunsSince", actionName, func() (int, error) { return f.inner.CountRunsSince(ctx, actionName, sinceUTC) })
}

func (f *FaultyBackend) ReserveRate(ctx context.Context, l model.RateLimit, now time.Time) (used int, ok bool, err error) {
	return call2(f, "ReserveRate", l.Action, func() (int, bool, error) { return f.inner.ReserveRate(ctx, l, now) })
}

func (f *FaultyBackend) OldestUncertain(ctx context.Context) (time.Time, error) {
	return call1(f, "OldestUncertain", "", func() (time.Time, error) { return f.inner.OldestUncertain(ctx) })
}

func (f *FaultyBackend) CountOpenUncertain(ctx context.Context, actionName string) (int, error) {
	return call1(f, "CountOpenUncertain", actionName, func() (int, error) { return f.inner.CountOpenUncertain(ctx, actionName) })
}

func (f *FaultyBackend) AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	return call1(f, "AppendEvent", ev.RunID, func() (proof.Event, error) { return f.inner.AppendEvent(ctx, id, ev) })
}

func (f *FaultyBackend) Reconcile(ctx context.Context, id *proof.Identity, r store.RunRecord, seenAt string, ev proof.Event) error {
	return call0(f, "Reconcile", r.ID, func() error { return f.inner.Reconcile(ctx, id, r, seenAt, ev) })
}

func (f *FaultyBackend) AutoReconcile(ctx context.Context, id *proof.Identity, r store.RunRecord, probeEv, reconcileEv proof.Event) (bool, error) {
	return call1(f, "AutoReconcile", r.ID, func() (bool, error) { return f.inner.AutoReconcile(ctx, id, r, probeEv, reconcileEv) })
}

func (f *FaultyBackend) ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error) {
	return call1(f, "ClaimAbsentRetry", runID, func() (bool, error) {
		return f.inner.ClaimAbsentRetry(ctx, id, runID, dispatchPID, updatedAt, maxRetries, probeEv)
	})
}

func (f *FaultyBackend) ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, c store.ClaimRequest, maxRetries int, probeEv proof.Event) (store.Grant, bool, error) {
	return call2(f, "ClaimAbsentRetryLease", c.RunID, func() (store.Grant, bool, error) {
		return f.inner.ClaimAbsentRetryLease(ctx, id, c, maxRetries, probeEv)
	})
}

func (f *FaultyBackend) ListEvents(ctx context.Context, runID string) ([]proof.Event, error) {
	return call1(f, "ListEvents", runID, func() ([]proof.Event, error) { return f.inner.ListEvents(ctx, runID) })
}

func (f *FaultyBackend) LatestEvent(ctx context.Context) (store.EventCursor, error) {
	return call1(f, "LatestEvent", "", func() (store.EventCursor, error) { return f.inner.LatestEvent(ctx) })
}

func (f *FaultyBackend) ListEventsSince(ctx context.Context, after store.EventCursor, limit int) ([]store.StoredEvent, error) {
	return call1(f, "ListEventsSince", "", func() ([]store.StoredEvent, error) { return f.inner.ListEventsSince(ctx, after, limit) })
}

func (f *FaultyBackend) Ping(ctx context.Context) error {
	return call0(f, "Ping", "", func() error { return f.inner.Ping(ctx) })
}

func (f *FaultyBackend) CheckHealth(ctx context.Context) (*store.HealthReport, error) {
	return call1(f, "CheckHealth", "", func() (*store.HealthReport, error) { return f.inner.CheckHealth(ctx) })
}

func (f *FaultyBackend) GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error) {
	return call2(f, "GetKV", namespace+"/"+key, func() ([]byte, bool, error) { return f.inner.GetKV(ctx, namespace, key) })
}

func (f *FaultyBackend) ListKV(ctx context.Context, namespace string) (map[string][]byte, error) {
	return call1(f, "ListKV", namespace, func() (map[string][]byte, error) { return f.inner.ListKV(ctx, namespace) })
}

func (f *FaultyBackend) UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error {
	return call0(f, "UpdateKV", namespace+"/"+key, func() error { return f.inner.UpdateKV(ctx, namespace, key, fn) })
}

func (f *FaultyBackend) UpdateKVWithRuns(ctx context.Context, namespace, key string, fn func(runs store.RunView, current []byte, exists bool) ([]byte, error)) error {
	return call0(f, "UpdateKVWithRuns", namespace+"/"+key, func() error { return f.inner.UpdateKVWithRuns(ctx, namespace, key, fn) })
}
