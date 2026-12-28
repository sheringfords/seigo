package sim

// Runtime trace export (v0.8 C3).
//
// TransitionRecorder wraps the real store beneath dst.FaultyBackend and, after
// every operation that can change a run's state, re-reads the run and records
// the committed state if it changed. The result is the exact sequence of
// durable run states the real kernel produced, in commit order, which
// internal/conformance validates against LegalTransitions and the terminal
// rules of spec/SeigoKernel.tla. Run IDs are renamed r1, r2, ... in order of
// first appearance so a seed always exports the same trace.

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// RunTransition is one committed state change of one run ("" -> initial).
type RunTransition struct {
	Run  string `json:"run"`
	From string `json:"from"`
	To   string `json:"to"`
	Op   string `json:"op"`
}

// KernelTrace is an exported kernel run-state trace.
type KernelTrace struct {
	Source      string          `json:"source"`
	Seed        uint64          `json:"seed"`
	Steps       int             `json:"steps"`
	Transitions []RunTransition `json:"transitions"`
}

// TransitionRecorder collects committed run-state transitions.
type TransitionRecorder struct {
	mu    sync.Mutex
	last  map[string]string
	names map[string]string
	trace []RunTransition
	err   error
}

// NewTransitionRecorder returns an empty recorder.
func NewTransitionRecorder() *TransitionRecorder {
	return &TransitionRecorder{last: map[string]string{}, names: map[string]string{}}
}

// Transitions returns a copy of the recorded transitions.
func (t *TransitionRecorder) Transitions() []RunTransition {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]RunTransition(nil), t.trace...)
}

// Err returns the first failure to read a run's state back after a write.
// Such a trace may lack transitions: it is evidence of nothing, and a caller
// must fail rather than validate or export it.
func (t *TransitionRecorder) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

func (t *TransitionRecorder) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.err == nil {
		t.err = err
	}
}

func (t *TransitionRecorder) note(runID, state, op string) {
	if runID == "" || state == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	prev, seen := t.last[runID]
	if seen && prev == state {
		return
	}
	name, ok := t.names[runID]
	if !ok {
		name = fmt.Sprintf("r%d", len(t.names)+1)
		t.names[runID] = name
	}
	t.last[runID] = state
	t.trace = append(t.trace, RunTransition{Run: name, From: prev, To: state, Op: op})
}

// Wrap returns inner with recording. Reads are not intercepted.
func (t *TransitionRecorder) Wrap(inner store.Backend) store.Backend {
	return &recordingBackend{Backend: inner, rec: t}
}

type recordingBackend struct {
	store.Backend
	rec *TransitionRecorder
}

// observe reads the run back after op, which returned opErr. A run that does
// not exist after a failed op was not written; every other failed read is
// recorded (TransitionRecorder.Err).
func (b *recordingBackend) observe(ctx context.Context, runID, op string, opErr error) {
	if runID == "" && opErr != nil {
		return
	}
	r, err := b.Backend.GetRunByID(context.WithoutCancel(ctx), runID)
	switch {
	case err == nil && r != nil:
		b.rec.note(runID, r.State, op)
	case opErr != nil && errors.Is(err, store.ErrNotFound):
	default:
		b.rec.fail(fmt.Errorf("trace: read run %q after %s: %w", runID, op, err))
	}
}

func (b *recordingBackend) CreateRun(ctx context.Context, r store.RunRecord) error {
	err := b.Backend.CreateRun(ctx, r)
	b.observe(ctx, r.ID, "CreateRun", err)
	return err
}

func (b *recordingBackend) CreateRunIfNotExists(ctx context.Context, r store.RunRecord) (store.RunRecord, bool, error) {
	out, created, err := b.Backend.CreateRunIfNotExists(ctx, r)
	b.observe(ctx, out.ID, "CreateRunIfNotExists", err)
	return out, created, err
}

func (b *recordingBackend) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (store.RunRecord, bool, error) {
	out, created, err := b.Backend.CreateRunWithEventIfNotExists(ctx, id, r, ev)
	b.observe(ctx, out.ID, "CreateRunWithEvent", err)
	return out, created, err
}

func (b *recordingBackend) ClaimTransition(ctx context.Context, runID, from, to string, pid int, summary, at string) (bool, error) {
	ok, err := b.Backend.ClaimTransition(ctx, runID, from, to, pid, summary, at)
	b.observe(ctx, runID, "ClaimTransition", err)
	return ok, err
}

func (b *recordingBackend) TransitionRunState(ctx context.Context, runID, from, to, summary, at string) (bool, error) {
	ok, err := b.Backend.TransitionRunState(ctx, runID, from, to, summary, at)
	b.observe(ctx, runID, "TransitionRunState", err)
	return ok, err
}

func (b *recordingBackend) TransitionWithEvent(ctx context.Context, id *proof.Identity, runID, from, to, summary, at string, evs ...proof.Event) (bool, error) {
	ok, err := b.Backend.TransitionWithEvent(ctx, id, runID, from, to, summary, at, evs...)
	b.observe(ctx, runID, "TransitionWithEvent", err)
	return ok, err
}

func (b *recordingBackend) CompleteWithEvents(ctx context.Context, id *proof.Identity, owner string, gen int64, r store.RunRecord, evs ...proof.Event) error {
	err := b.Backend.CompleteWithEvents(ctx, id, owner, gen, r, evs...)
	b.observe(ctx, r.ID, "CompleteWithEvents", err)
	return err
}

func (b *recordingBackend) ClaimDispatchLease(ctx context.Context, runID, from, owner, exp, at string, limits ...store.CircuitLimit) (int64, bool, error) {
	g, ok, err := b.Backend.ClaimDispatchLease(ctx, runID, from, owner, exp, at, limits...)
	b.observe(ctx, runID, "ClaimDispatchLease", err)
	return g, ok, err
}

func (b *recordingBackend) ClaimWithEvents(ctx context.Context, id *proof.Identity, c store.ClaimRequest) (int64, bool, error) {
	g, ok, err := b.Backend.ClaimWithEvents(ctx, id, c)
	b.observe(ctx, c.RunID, "ClaimWithEvents", err)
	return g, ok, err
}

func (b *recordingBackend) CompleteDispatchedRun(ctx context.Context, owner string, gen int64, r store.RunRecord) error {
	err := b.Backend.CompleteDispatchedRun(ctx, owner, gen, r)
	b.observe(ctx, r.ID, "CompleteDispatchedRun", err)
	return err
}

func (b *recordingBackend) UpdateRun(ctx context.Context, r store.RunRecord) error {
	err := b.Backend.UpdateRun(ctx, r)
	b.observe(ctx, r.ID, "UpdateRun", err)
	return err
}

func (b *recordingBackend) Reconcile(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) error {
	err := b.Backend.Reconcile(ctx, id, r, ev)
	b.observe(ctx, r.ID, "Reconcile", err)
	return err
}

func (b *recordingBackend) AutoReconcile(ctx context.Context, id *proof.Identity, r store.RunRecord, probeEv, recEv proof.Event) (bool, error) {
	ok, err := b.Backend.AutoReconcile(ctx, id, r, probeEv, recEv)
	b.observe(ctx, r.ID, "AutoReconcile", err)
	return ok, err
}

func (b *recordingBackend) ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, pid int, at string, max int, probeEv proof.Event) (bool, error) {
	ok, err := b.Backend.ClaimAbsentRetry(ctx, id, runID, pid, at, max, probeEv)
	b.observe(ctx, runID, "ClaimAbsentRetry", err)
	return ok, err
}

func (b *recordingBackend) ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, runID, owner, exp, at string, max int, probeEv proof.Event) (int64, bool, error) {
	g, ok, err := b.Backend.ClaimAbsentRetryLease(ctx, id, runID, owner, exp, at, max, probeEv)
	b.observe(ctx, runID, "ClaimAbsentRetryLease", err)
	return g, ok, err
}

// MAAction is one SeigoMultiAgent.tla action observed in a multi-agent DST
// run. Run actions carry the run's resource so a trace can be projected per
// resource (the spec models one resource).
type MAAction struct {
	Act      string `json:"a"`
	Run      string `json:"r,omitempty"`
	Resource string `json:"res,omitempty"`
	Tool     bool   `json:"tool,omitempty"`
	Epoch    uint64 `json:"epoch,omitempty"`
	From     uint64 `json:"from,omitempty"`
	Contract int    `json:"c,omitempty"`
	// Policy is the target policy revision, numbered in order of first
	// appearance (0 = no policy).
	Policy int `json:"p,omitempty"`
}

// MultiAgentTrace is an exported multi-agent action trace.
type MultiAgentTrace struct {
	Source string `json:"source"`
	// StrictEpochGuard is TRUE for traces of the deployed server, whose
	// guard kernel dispatches only the session's current epoch.
	StrictEpochGuard bool       `json:"strict_epoch_guard"`
	Seed             int64      `json:"seed"`
	Steps            int        `json:"steps"`
	Actions          []MAAction `json:"actions"`
}
