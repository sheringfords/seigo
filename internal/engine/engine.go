package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// Honest Run states (RFC-001). The single source of truth for the state set
// and the legal transition relation is internal/store/statemachine.go, which is
// checked against spec/SeigoKernel.tla.
const (
	StatePending           = store.StatePending
	StateRetryableConflict = store.StateRetryableConflict
	StateAwaitingApproval  = store.StateAwaitingApproval
	StateDispatched        = store.StateDispatched
	StateReported          = store.StateReported
	StateVerified          = store.StateVerified
	StateFailed            = store.StateFailed
	StateUncertain         = store.StateUncertain
	StateReconciled        = store.StateReconciled
)

// Valid Reconciliation dispositions.
const (
	DispositionSucceeded  = store.DispositionSucceeded
	DispositionFailed     = store.DispositionFailed
	DispositionRolledBack = store.DispositionRolledBack
)

var (
	ErrUnknownAction = errors.New("unknown action")
	// ErrIntentKeyRequired refuses an action that names no intent.
	ErrIntentKeyRequired   = admission.ErrIntentKeyRequired
	ErrMissingKey          = errors.New("idempotency key (--key) is required")
	ErrIdempotencyConflict = errors.New("idempotency key already used for a different action or input")
	ErrBlindReplayBlocked  = errors.New("blind replay blocked: run is in UNCERTAIN state and requires explicit human reconciliation")
	ErrNotReconcilable     = errors.New("run is not in UNCERTAIN state and cannot be reconciled")
	// ErrNotQuiescent: the request of the run may still arrive at the target,
	// so nobody can say yet that it had no effect.
	ErrNotQuiescent      = errors.New("the effect may still be in flight")
	ErrNoReconcileDriver = errors.New("no authoritative reconciliation driver configured for this action")
	ErrProbeInconclusive = errors.New("authoritative probe was inconclusive; run remains UNCERTAIN and requires human reconciliation")
)

const maxCapturedOutput = 8192

// Engine coordinates Action validation, Run durability, command execution,
// verification, Reconciliation, and signed Proof generation.
type Engine struct {
	Config   *config.Config
	Store    store.Backend
	Identity *proof.Identity
	WorkDir  string
	Drivers  map[string]reconcile.Driver
	Notifier *alert.Notifier
	Guards   *guard.Kernel
	Metrics  *metrics.Registry // of the server that this belongs to, or nil
	// PendingStaleAfter overrides store.DefaultPendingStaleAfter (tests).
	PendingStaleAfter time.Duration
	// Now optionally overrides wall-clock time for deterministic simulation (RFC-005).
	Now     func() time.Time
	ownerID string

	active *effectkernel.Active
}

// RunRequest requests execution (or approval) of a configured Action.
type RunRequest struct {
	ActionName     string
	IdempotencyKey string
	Inputs         map[string]string
	Approve        bool
	Actor          string
	Guard          guard.Request
}

// RunResult is returned by Engine.Run.
type RunResult struct {
	Run          store.RunRecord
	Deduplicated bool
	// Duplicate says that the caller gave no key and that an equal call was over
	// already: Run is that one, and the caller may have meant a second effect.
	Duplicate          bool
	BlockedBlindReplay bool
	AwaitingApproval   bool
	AutoReconciled     bool
	RetriedAfterAbsent bool
	ProbeResult        *reconcile.ProbeResult
	// LockWarning is why the lock of the resource could not be committed after a
	// success.
	LockWarning error
	// RecordWarning is why the store does not say that the action succeeded.
	RecordWarning error
}

// AutoReconcileResult is returned by Engine.AutoReconcile.
type AutoReconcileResult struct {
	Run   store.RunRecord
	Probe reconcile.ProbeResult
}

// Succeeded excludes in-flight work and unsuccessful operator dispositions.
func (r RunResult) Succeeded() bool {
	return r.Run.State == StateVerified || r.Run.State == StateReported ||
		(r.Run.State == StateReconciled && r.Run.ReconciliationDisposition == DispositionSucceeded)
}

// ReconcileRequest records an explicit human disposition for an UNCERTAIN Run.
type ReconcileRequest struct {
	RunID       string
	Disposition string
	Reason      string
	Actor       string
	// Generation and UpdatedAt are dispatch_generation and updated_at of the run that
	// the operator looked at. A run that was sent again or changed since then is not
	// settled (store.ErrRunChanged). Zero values stand for the run as it is now.
	Generation int64
	UpdatedAt  string
}

// New constructs an Engine.
func New(cfg *config.Config, st store.Backend, id *proof.Identity, workDir string) *Engine {
	cfg.RegisterBrokerEnv()
	guards := guard.New(st, id)
	effectkernel.QueueLocks(guards, cfg)
	return &Engine{
		Config:   cfg,
		Store:    st,
		Identity: id,
		WorkDir:  workDir,
		Guards:   guards,
		ownerID:  fmt.Sprintf("eng-%d-%s", os.Getpid(), newRunID()),
		active:   &effectkernel.Active{},
	}
}

func (e *Engine) guardKernel() *guard.Kernel {
	if e.Guards != nil {
		return e.Guards
	}
	e.Guards = guard.New(e.Store, e.Identity)
	return e.Guards
}

// GetRunReadOnly fetches a Run by ID without mutating or recovering its state.
// Use this for observational status/inspect endpoints so active runs are never disturbed.
func (e *Engine) GetRunReadOnly(ctx context.Context, runID string) (*store.RunRecord, error) {
	return e.Store.GetRunByID(ctx, strings.TrimSpace(runID))
}

// GetRun returns a Run by ID, automatically recovering any crashed DISPATCHED
// run (whose dispatch lease has expired or whose legacy PID is dead) into UNCERTAIN.
// A run whose total deadline passed while it waited for an approval becomes FAILED.
func (e *Engine) GetRun(ctx context.Context, runID string) (*store.RunRecord, error) {
	run, err := e.Store.GetRunByID(ctx, strings.TrimSpace(runID))
	if err != nil {
		return nil, err
	}
	k := e.kernel()
	if err := k.Recover(ctx, run); err != nil {
		return nil, err
	}
	if err := k.Expire(ctx, run); err != nil {
		return nil, err
	}
	return run, nil
}

func (e *Engine) driverForAction(actionName string, act config.Action) (reconcile.Driver, error) {
	if e.Drivers != nil {
		if drv, ok := e.Drivers[actionName]; ok && drv != nil {
			return drv, nil
		}
	}
	if act.Reconcile == nil {
		return nil, nil
	}
	return reconcile.FromConfig(act.Reconcile)
}

func (e *Engine) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) nowUTC() string { return e.now().Format("2006-01-02T15:04:05.000000Z") }

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "run_" + hex.EncodeToString(b)
}

func resolveActor(actor string) string {
	if s := strings.TrimSpace(actor); s != "" {
		return s
	}

	return "local-operator"
}
