package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/capped"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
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
	ErrUnknownAction       = errors.New("unknown action")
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

const (
	maxCapturedOutput = 8192
	maxAutoRetries    = store.MaxAbsentRetries
)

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
	// PendingStaleAfter overrides store.DefaultPendingStaleAfter (tests).
	PendingStaleAfter time.Duration
	// Now optionally overrides wall-clock time for deterministic simulation (RFC-005).
	Now     func() time.Time
	ownerID string

	activeMu sync.Mutex
	active   map[string]struct{}
}

func (e *Engine) pendingStaleAfter() time.Duration {
	if e.PendingStaleAfter > 0 {
		return e.PendingStaleAfter
	}
	return store.DefaultPendingStaleAfter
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
	Run                store.RunRecord
	Deduplicated       bool
	BlockedBlindReplay bool
	AwaitingApproval   bool
	AutoReconciled     bool
	RetriedAfterAbsent bool
	ProbeResult        *reconcile.ProbeResult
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
}

// New constructs an Engine.
func New(cfg *config.Config, st store.Backend, id *proof.Identity, workDir string) *Engine {
	cfg.RegisterBrokerEnv()
	return &Engine{
		Config:   cfg,
		Store:    st,
		Identity: id,
		WorkDir:  workDir,
		Guards:   guard.New(st, id),
		ownerID:  fmt.Sprintf("eng-%d-%s", os.Getpid(), newRunID()),
		active:   make(map[string]struct{}),
	}
}

func (e *Engine) guardKernel() *guard.Kernel {
	if e.Guards != nil {
		return e.Guards
	}
	e.Guards = guard.New(e.Store, e.Identity)
	return e.Guards
}

func (e *Engine) guardPolicy(act config.Action) config.GuardPolicy {
	var global *config.GuardPolicy
	if e.Config != nil {
		global = e.Config.Guards
	}
	return guard.ApplyEffect(guard.MergePolicy(global, act.Guards), act.EffectClass())
}

func (e *Engine) markActive(runID string) {
	e.activeMu.Lock()
	e.active[runID] = struct{}{}
	e.activeMu.Unlock()
}

func (e *Engine) unmarkActive(runID string) {
	e.activeMu.Lock()
	delete(e.active, runID)
	e.activeMu.Unlock()
}

func (e *Engine) isActiveInProcess(runID string) bool {
	e.activeMu.Lock()
	_, ok := e.active[runID]
	e.activeMu.Unlock()
	return ok
}

// GetRunReadOnly fetches a Run by ID without mutating or recovering its state.
// Use this for observational status/inspect endpoints so active runs are never disturbed.
func (e *Engine) GetRunReadOnly(ctx context.Context, runID string) (*store.RunRecord, error) {
	return e.Store.GetRunByID(ctx, strings.TrimSpace(runID))
}

// GetRun returns a Run by ID, automatically recovering any crashed DISPATCHED
// run (whose dispatch lease has expired or whose legacy PID is dead) into UNCERTAIN.
func (e *Engine) GetRun(ctx context.Context, runID string) (*store.RunRecord, error) {
	run, err := e.Store.GetRunByID(ctx, strings.TrimSpace(runID))
	if err != nil {
		return nil, err
	}
	if err := e.recoverIfStaleDispatched(ctx, run); err != nil {
		return nil, err
	}
	return run, nil
}

// Abandoned reports whether nobody holds the DISPATCHED run any more. On local
// SQLite an owner whose process is provably dead (SIGKILL) has given it up at
// once. Otherwise the lease decides: the owner can be on another host, or be
// another part of this process.
func Abandoned(be store.Backend, run store.RunRecord, now time.Time) bool {
	otherPID := run.DispatchPID > 0 && run.DispatchPID != os.Getpid()
	if _, local := be.(*store.Store); local && otherPID && !isProcessAlive(run.DispatchPID) {
		return true
	}
	if run.LeaseExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339Nano, run.LeaseExpiresAt)
		return err != nil || !now.Before(exp)
	}
	// A row of an older version has only the PID.
	return !otherPID || !isProcessAlive(run.DispatchPID)
}

// recoverIfStaleDispatched detects if the dispatching worker crashed while this Run
// was in DISPATCHED state and atomically transitions it to UNCERTAIN.
func (e *Engine) recoverIfStaleDispatched(ctx context.Context, run *store.RunRecord) error {
	if run.State != StateDispatched {
		return nil
	}
	if e.isActiveInProcess(run.ID) {
		return nil
	}
	if !Abandoned(e.Store, *run, time.Now()) {
		return nil
	}

	reason := fmt.Sprintf("Dispatching seigo process (pid=%d) terminated before recording outcome; external effect is unknown", run.DispatchPID)
	now := e.nowUTC()
	claimed, err := e.Store.TransitionWithEvent(ctx, e.Identity, run.ID, StateDispatched, StateUncertain, reason, now, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventUncertain,
		TimestampUTC:   now,
		Actor:          "seigo",
		Summary:        reason + "; blind replay is blocked until human reconciliation",
		Details: map[string]any{
			"stale_dispatch_pid": run.DispatchPID,
			"recovery_reason":    "process_crashed_while_dispatched",
		},
	})
	if err != nil {
		return fmt.Errorf("recover stale dispatched run: %w", err)
	}
	if claimed {
		run.State = StateUncertain
		run.DispatchPID = 0
		run.ErrorSummary = reason
		run.UpdatedAt = now
		return nil
	}

	// Another caller already transitioned it; refresh from SQLite.
	refreshed, err := e.Store.GetRunByID(ctx, run.ID)
	if err != nil {
		return err
	}
	*run = *refreshed
	return nil
}

// Run executes or deduplicates an Action Run according to the honest state machine.
func (e *Engine) Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	actionName := strings.TrimSpace(req.ActionName)
	act, ok := e.Config.Actions[actionName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAction, actionName)
	}
	inputs := req.Inputs
	if inputs == nil {
		inputs = map[string]string{}
	}
	// Round 5 B1-C1: server-owned metadata namespaces are never caller-supplied.
	if err := store.ValidateCallerInputs(inputs); err != nil {
		return nil, err
	}
	for _, reqInput := range act.RequiredInputs {
		if strings.TrimSpace(inputs[reqInput]) == "" {
			return nil, fmt.Errorf("action %q requires input %q (--input %s=...)", actionName, reqInput, reqInput)
		}
	}
	key := strings.TrimSpace(req.IdempotencyKey)
	keySource := "explicit"
	if key == "" {
		derived, err := identity.ForAction(actionName, inputs)
		if err != nil {
			return nil, fmt.Errorf("derive canonical operation key: %w", err)
		}
		key = derived
		keySource = "auto"
	}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		return nil, fmt.Errorf("hash inputs: %w", err)
	}
	actor := resolveActor(req.Actor)

	// C2/D1: Enforce Airlock quarantine & Checkpoint Epoch via shared guard kernel BEFORE creating/replaying any run.
	gReq := req.Guard
	if gReq.AgentID == "" {
		gReq.AgentID = actor
	}
	gReq.ActionName = actionName
	gReq.DefaultResource = actionName
	gReq.OwnerID = e.ownerID
	gp := e.guardPolicy(act)
	if err := e.guardKernel().CheckIdentityAndEpoch(gReq, gp); err != nil {
		return nil, err
	}

	// Render commands upfront so template errors fail closed before persisting.
	renderedCmd, err := config.RenderCommand(act.Command, inputs)
	if err != nil {
		return nil, fmt.Errorf("render action command: %w", err)
	}
	var renderedVerify config.RenderedCommand
	if strings.TrimSpace(act.VerifyCmd) != "" {
		renderedVerify, err = config.RenderCommand(act.VerifyCmd, inputs)
		if err != nil {
			return nil, fmt.Errorf("render verify_cmd: %w", err)
		}
	}

	// Atomically create a new PENDING Run or fetch the existing Run for this key.
	now := e.nowUTC()
	storedInputs := make(map[string]string, len(inputs)+8)
	for k, v := range inputs {
		storedInputs[k] = v
	}
	guard.PersistToInputs(storedInputs, gReq)
	candidate := store.RunRecord{
		ID:              newRunID(),
		ActionName:      actionName,
		IdempotencyKey:  key,
		Inputs:          storedInputs,
		InputHash:       inputHash,
		State:           StatePending,
		CommandRendered: renderedCmd.Command,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	run, created, err := e.Store.CreateRunWithEventIfNotExists(ctx, e.Identity, candidate, store.AdmittedEvent(candidate, "engine"))
	if err != nil {
		return nil, fmt.Errorf("create or lookup run: %w", err)
	}

	if !created {
		return e.handleExistingRun(ctx, run, actionName, inputHash, act, renderedCmd, renderedVerify, req.Approve, actor)
	}

	// Evaluate global circuit breaker and action-level parameter-aware policy (fail-closed).
	params := policy.ParamsFromStrings(inputs)
	if e.Config != nil && e.Config.CircuitBreaker != nil {
		if err := policy.EvaluateLimits(ctx, time.Now(), e.Store, actionName, e.Config.CircuitBreaker, params); err != nil {
			if uErr := e.refuseRun(ctx, run, err); uErr != nil {
				return nil, fmt.Errorf("%w (persist failed state: %v)", err, uErr)
			}
			return nil, err
		}
	}
	polRes, err := e.evaluate(ctx, run, actionName, act, params)
	if err != nil {
		if uErr := e.refuseRun(ctx, run, err); uErr != nil {
			return nil, fmt.Errorf("%w (persist failed state: %v)", err, uErr)
		}
		return nil, err
	}
	effectiveRequireApproval := polRes.Decision == policy.DecisionRequireApproval
	if act.EffectRules().ForceApproval {
		// RFC-002: auto_approve_if can never waive approval of an irreversible (pivot) effect.
		effectiveRequireApproval = true
	}

	// New Run created by this caller.
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventAuthorized,
		TimestampUTC:   e.nowUTC(),
		Actor:          actor,
		Summary:        fmt.Sprintf("Authorized action %s (key=%s)", run.ActionName, run.IdempotencyKey),
		Details: map[string]any{
			"input_hash":       run.InputHash,
			"redacted_inputs":  proof.RedactInputs(inputs),
			"require_approval": effectiveRequireApproval,
			"key_source":       keySource,
		},
	}); err != nil {
		return nil, fmt.Errorf("record authorized event: %w", err)
	}

	// Approval gate (CAS PENDING -> AWAITING_APPROVAL so concurrent callers can never race).
	if effectiveRequireApproval && !req.Approve {
		nowApp := e.nowUTC()
		ok, err := e.Store.TransitionWithEvent(ctx, e.Identity, run.ID, StatePending, StateAwaitingApproval, "", nowApp, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApprovalRequested,
			TimestampUTC:   nowApp,
			Actor:          actor,
			Summary:        fmt.Sprintf("Action %s requires explicit approval before dispatch", run.ActionName),
		})
		if err != nil {
			return nil, fmt.Errorf("update awaiting approval: %w", err)
		}
		if !ok {
			refreshed, gErr := e.Store.GetRunByID(ctx, run.ID)
			if gErr != nil {
				return nil, gErr
			}
			return &RunResult{Run: *refreshed, Deduplicated: true, AwaitingApproval: refreshed.State == StateAwaitingApproval}, nil
		}
		run.State = StateAwaitingApproval
		run.UpdatedAt = nowApp
		return &RunResult{
			Run:              run,
			AwaitingApproval: true,
		}, nil
	}

	// Round 5 B1-M4: record the inline approval whenever approval was required —
	// by require_approval, a require_approval_if policy rule, or the effect
	// class — so the signed log never shows an approval-gated dispatch without
	// its approval.
	if effectiveRequireApproval && req.Approve {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApproved,
			TimestampUTC:   e.nowUTC(),
			Actor:          actor,
			Summary:        fmt.Sprintf("Run approved inline by %s (%s)", actor, polRes.Reason),
			Details:        map[string]any{"matched_rule": polRes.MatchedRule},
		}); err != nil {
			return nil, fmt.Errorf("record approved event: %w", err)
		}
	}

	return e.claimAndDispatch(ctx, run, StatePending, act, renderedCmd, renderedVerify, actor)
}

func (e *Engine) handleExistingRun(
	ctx context.Context,
	existing store.RunRecord,
	actionName, inputHash string,
	act config.Action,
	renderedCmd, renderedVerify config.RenderedCommand,
	approve bool,
	actor string,
) (*RunResult, error) {
	if existing.ActionName != actionName || existing.InputHash != inputHash {
		return nil, fmt.Errorf("%w (existing run %s for action %q)", ErrIdempotencyConflict, existing.ID, existing.ActionName)
	}

	// Detect crashed DISPATCHED runs and transition them to UNCERTAIN.
	if err := e.recoverIfStaleDispatched(ctx, &existing); err != nil {
		return nil, err
	}
	// Round 5 B1-M1: a PENDING run whose creator crashed must not brick its key.
	if _, err := store.RecoverStalePending(ctx, e.Store, &existing, e.pendingStaleAfter(), e.now()); err != nil {
		return nil, err
	}

	if existing.State == StateUncertain {
		if config.ProbeFreeRetryAllowed(act.EffectClass(), act.EffectRules(), act.DedupeRetentionDuration(), existing.CreatedAt, e.now()) {
			class := act.EffectClass()
			ev := proof.Event{
				RunID:          existing.ID,
				ActionName:     existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey,
				EventType:      proof.EventEffectRetryAuthorized,
				TimestampUTC:   e.nowUTC(),
				Actor:          "seigo",
				Summary:        fmt.Sprintf("Effect class %s permits a bounded same-key re-dispatch of an UNCERTAIN run without a probe (RFC-002)", class),
				Details:        map[string]any{"effect": string(class), "idempotency_key": existing.IdempotencyKey},
			}
			return e.controlledRetry(ctx, existing, act, renderedCmd, renderedVerify, actor, ev, nil)
		}
		drv, drvErr := e.driverForAction(actionName, act)
		if drvErr == nil && drv != nil {
			return e.handleUncertainWithDriver(ctx, existing, drv, act, renderedCmd, renderedVerify, actor)
		}
		if e.Notifier != nil {
			e.Notifier.Emit(alert.Payload{
				Event:          "blocked_blind_replay",
				RunID:          existing.ID,
				ActionName:     existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey,
				State:          existing.State,
				Detail:         existing.ErrorSummary,
			})
		}
		return &RunResult{
			Run:                existing,
			Deduplicated:       true,
			BlockedBlindReplay: true,
		}, fmt.Errorf("%w: run %s (key=%s) — inspect target state and run `seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"`", ErrBlindReplayBlocked, existing.ID, existing.IdempotencyKey, existing.ID)
	}

	if existing.State == StateRetryableConflict {
		// Re-run full policy + circuit breaker + guards before reclaiming a RETRYABLE_CONFLICT run (N-1).
		params := policy.ParamsFromStrings(existing.Inputs)
		if e.Config != nil && e.Config.CircuitBreaker != nil {
			if err := policy.EvaluateLimits(ctx, time.Now(), e.Store, actionName, e.Config.CircuitBreaker, params); err != nil {
				return nil, err
			}
		}
		polRes, err := e.evaluate(ctx, existing, actionName, act, params)
		if err != nil {
			return nil, err
		}
		needApproval := polRes.Decision == policy.DecisionRequireApproval || act.EffectRules().ForceApproval
		if needApproval && !approve {
			_, _ = e.Store.TransitionRunState(ctx, existing.ID, StateRetryableConflict, StateAwaitingApproval, "", e.nowUTC())
			existing.State = StateAwaitingApproval
			return &RunResult{Run: existing, Deduplicated: true, AwaitingApproval: true}, nil
		}
		return e.claimAndDispatch(ctx, existing, StateRetryableConflict, act, renderedCmd, renderedVerify, actor)
	}

	if existing.State == StateAwaitingApproval && approve {
		if existing.CommandRendered != renderedCmd.Command {
			return nil, errors.New("command changed since approval request; inspect the action before submitting a new request")
		}
		// The approval answers a question of the policy. It does not override a
		// refusal that holds now.
		callerInputs := make(map[string]string, len(existing.Inputs))
		for k, v := range existing.Inputs {
			if !store.IsReservedInputKey(k) {
				callerInputs[k] = v
			}
		}
		if _, err := policy.Decide(act.Policy, policy.ParamsFromStrings(callerInputs), act.RequireApproval); err != nil {
			return nil, fmt.Errorf("run %s is not dispatched by its approval: %w", existing.ID, err)
		}
		return e.claimAndDispatch(ctx, existing, StateAwaitingApproval, act, renderedCmd, renderedVerify, actor)
	}

	return &RunResult{
		Run:              existing,
		Deduplicated:     true,
		AwaitingApproval: existing.State == StateAwaitingApproval,
	}, nil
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

func (e *Engine) probeEventDetails(res reconcile.ProbeResult) map[string]any {
	durMS := res.DurationMS
	if e != nil && e.Now != nil {
		durMS = 0
	}
	details := map[string]any{
		"driver":      res.Driver,
		"verdict":     string(res.Verdict),
		"reason":      res.Reason,
		"duration_ms": durMS,
	}
	if len(res.Evidence) > 0 {
		details["evidence"] = res.Evidence
	}
	return details
}

func sanitizeProbe(p reconcile.ProbeResult) reconcile.ProbeResult {
	p.Reason = proof.RedactTextSecrets(p.Reason)
	if len(p.Evidence) > 0 {
		if m, ok := proof.RedactAny(p.Evidence).(map[string]any); ok {
			p.Evidence = m
		}
	}
	return p
}

func (e *Engine) handleUncertainWithDriver(
	ctx context.Context,
	existing store.RunRecord,
	drv reconcile.Driver,
	act config.Action,
	renderedCmd, renderedVerify config.RenderedCommand,
	actor string,
) (*RunResult, error) {
	actTimeout, _ := act.TimeoutDuration()
	absentCounts := QuietBeforeProbe(ctx, e.Store, existing, act.EffectClass(), actTimeout, act.DedupeRetentionDuration(), e.now)
	probeRes := sanitizeProbe(drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          existing.ID,
		ActionName:     existing.ActionName,
		IdempotencyKey: existing.IdempotencyKey,
		Inputs:         existing.Inputs,
		CreatedAt:      existing.CreatedAt,
		WorkDir:        e.WorkDir,
	}))
	autoActor := "seigo-auto:" + probeRes.Driver

	switch probeRes.Verdict {
	case reconcile.VerdictConfirmedCommitted:
		now := e.nowUTC()
		reconciled := existing
		reconciled.State = StateReconciled
		reconciled.ReconciliationDisposition = DispositionSucceeded
		reconciled.ReconciliationReason = probeRes.Reason
		reconciled.ReconciliationActor = autoActor
		reconciled.ReconciledAt = now
		reconciled.UpdatedAt = now

		probeEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedCommitted,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write committed: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}
		reconcileEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventReconciled,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Auto-reconciled as succeeded by %s: %s", autoActor, probeRes.Reason),
			Details: map[string]any{
				"disposition": DispositionSucceeded,
				"reason":      probeRes.Reason,
				"actor":       autoActor,
				"driver":      probeRes.Driver,
				"evidence":    probeRes.Evidence,
			},
		}
		claimed, err := e.Store.AutoReconcile(ctx, e.Identity, reconciled, probeEv, reconcileEv)
		if err != nil {
			return nil, fmt.Errorf("auto-reconcile committed run: %w", err)
		}
		if !claimed {
			refreshed, err := e.Store.GetRunByID(ctx, existing.ID)
			if err != nil {
				return nil, err
			}
			return &RunResult{
				Run:            *refreshed,
				Deduplicated:   true,
				AutoReconciled: refreshed.State == StateReconciled,
				ProbeResult:    &probeRes,
			}, nil
		}
		return &RunResult{
			Run:            reconciled,
			Deduplicated:   true,
			AutoReconciled: true,
			ProbeResult:    &probeRes,
		}, nil

	case reconcile.VerdictConfirmedAbsent:
		probeEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedAbsent,
			TimestampUTC:   e.nowUTC(),
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write absent; permitting single controlled retry: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}
		if ok, why := config.AbsentRetryAllowed(act.EffectClass(), act.AllowTimedAbsentRetry); !ok {
			probeEv.Summary = fmt.Sprintf("Authoritative %s probe confirmed write absent; escalating to human reconciliation (%s): %s", probeRes.Driver, why, probeRes.Reason)
			if _, err := e.Store.AppendEvent(ctx, e.Identity, probeEv); err != nil {
				return nil, fmt.Errorf("record probe_confirmed_absent event: %w", err)
			}
			return &RunResult{
				Run:                existing,
				Deduplicated:       true,
				BlockedBlindReplay: true,
				ProbeResult:        &probeRes,
			}, fmt.Errorf("%w: run %s (%s)", ErrBlindReplayBlocked, existing.ID, why)
		}
		// RFC-001/SeigoKernel.tla quiescence gate: refuse absence-based retry while
		// the original effect could still be queued in flight unless idempotent within retention.
		if ok, qReason := absentCounts(); !ok {
			probeEv.Summary = fmt.Sprintf("Authoritative %s probe confirmed write absent, but automatic retry refused (%s): %s", probeRes.Driver, qReason, probeRes.Reason)
			if _, err := e.Store.AppendEvent(ctx, e.Identity, probeEv); err != nil {
				return nil, fmt.Errorf("record probe_confirmed_absent event: %w", err)
			}
			return &RunResult{
				Run:                existing,
				Deduplicated:       true,
				BlockedBlindReplay: true,
				ProbeResult:        &probeRes,
			}, fmt.Errorf("%w: run %s (%s)", ErrBlindReplayBlocked, existing.ID, qReason)
		}
		return e.controlledRetry(ctx, existing, act, renderedCmd, renderedVerify, actor, probeEv, &probeRes)

	default:
		// VerdictInconclusive: record signed evidence and fail closed.
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeInconclusive,
			TimestampUTC:   e.nowUTC(),
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe inconclusive: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}); err != nil {
			return nil, fmt.Errorf("record probe_inconclusive event: %w", err)
		}
		return &RunResult{
			Run:                existing,
			Deduplicated:       true,
			BlockedBlindReplay: true,
			ProbeResult:        &probeRes,
		}, fmt.Errorf("%w: run %s (key=%s; %s probe inconclusive: %s) — inspect target state and run `seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"`", ErrBlindReplayBlocked, existing.ID, existing.IdempotencyKey, probeRes.Driver, probeRes.Reason, existing.ID)
	}
}

// controlledRetry re-enforces every persisted guard and then atomically claims a
// single bounded retry (UNCERTAIN -> DISPATCHED, fresh generation, retry_count+1)
// recording authEv in the same store transaction (RFC-001 ProbeAbsentRetry).
func (e *Engine) controlledRetry(
	ctx context.Context,
	existing store.RunRecord,
	act config.Action,
	renderedCmd, renderedVerify config.RenderedCommand,
	actor string,
	authEv proof.Event,
	probeRes *reconcile.ProbeResult,
) (*RunResult, error) {
	gReq := guard.RestoreFromRun(existing, existing.ActionName, e.ownerID)
	if gReq.AgentID == "" {
		gReq.AgentID = actor
	}
	gp := e.guardPolicy(act)
	if err := e.guardKernel().CheckIdentityAndEpoch(gReq, gp); err != nil {
		return nil, err
	}
	// Round 5 B1-H3: a retry is a new dispatch; the inputs must satisfy the
	// policy in force now (the run stays UNCERTAIN if it no longer does).
	callerInputs := make(map[string]string, len(existing.Inputs))
	for k, v := range existing.Inputs {
		if !store.IsReservedInputKey(k) {
			callerInputs[k] = v
		}
	}
	if _, err := policy.Decide(act.Policy, policy.ParamsFromStrings(callerInputs), act.RequireApproval); err != nil {
		return &RunResult{Run: existing, Deduplicated: true, BlockedBlindReplay: true, ProbeResult: probeRes},
			fmt.Errorf("%w: run %s retry refused by current policy: %v", ErrBlindReplayBlocked, existing.ID, err)
	}
	timeout, err := act.TimeoutDuration()
	if err != nil {
		return nil, err
	}
	gReq.MinLockTTL = timeout + 30*time.Second
	fenceTok, gErr := e.guardKernel().CheckExecutionAndAcquire(gReq, gp, policy.ParamsFromStrings(existing.Inputs))
	if gErr != nil {
		return nil, gErr
	}
	pid := os.Getpid()
	now := e.nowUTC()
	leaseExp := time.Now().UTC().Add(timeout + 30*time.Second).Format(time.RFC3339Nano)
	authEv.TimestampUTC = now

	e.markActive(existing.ID)
	claim, err := permit.Retry(ctx, e.Store, e.Identity, &existing, permit.Lease{Owner: e.ownerID, ExpiresAt: leaseExp, Now: now}, maxAutoRetries, authEv)
	if err != nil {
		e.unmarkActive(existing.ID)
		e.guardKernel().AbortFence(fenceTok)
		return nil, fmt.Errorf("claim controlled retry: %w", err)
	}
	if claim == nil {
		e.unmarkActive(existing.ID)
		e.guardKernel().AbortFence(fenceTok)
		refreshed, err := e.Store.GetRunByID(ctx, existing.ID)
		if err != nil {
			return nil, err
		}
		if refreshed.State == StateUncertain {
			return &RunResult{
				Run:                *refreshed,
				Deduplicated:       true,
				BlockedBlindReplay: true,
				ProbeResult:        probeRes,
			}, fmt.Errorf("%w: run %s (controlled retry budget exhausted; escalate to human reconciliation)", ErrBlindReplayBlocked, refreshed.ID)
		}
		return &RunResult{
			Run:          *refreshed,
			Deduplicated: true,
			ProbeResult:  probeRes,
		}, nil
	}
	defer e.unmarkActive(existing.ID)

	existing.DispatchPID = pid
	existing.RetryCount++
	existing.ErrorSummary = ""
	existing.UpdatedAt = now
	res, err := e.dispatchClaimed(ctx, existing, claim, act, renderedCmd, renderedVerify, actor, fenceTok)
	if res != nil {
		res.RetriedAfterAbsent = true
		res.ProbeResult = probeRes
	}
	return res, err
}

// claimAndDispatch atomically claims the transition from expectedFromState -> DISPATCHED
// so concurrent callers can never double-dispatch the same Run.
func (e *Engine) claimAndDispatch(
	ctx context.Context,
	run store.RunRecord,
	expectedFromState string,
	act config.Action,
	renderedCmd, renderedVerify config.RenderedCommand,
	actor string,
) (*RunResult, error) {
	pid := os.Getpid()
	now := e.nowUTC()

	// C2/D1: Re-enforce persisted Airlock, Epoch, Lease, and Fencing guards before dispatch
	// (covers direct dispatch, approval dispatch, and absent-retry dispatch uniformly).
	gReq := guard.RestoreFromRun(run, run.ActionName, e.ownerID)
	if gReq.AgentID == "" {
		gReq.AgentID = actor
	}
	gp := e.guardPolicy(act)
	if err := e.guardKernel().CheckIdentityAndEpoch(gReq, gp); err != nil {
		return nil, err
	}
	timeout, err := act.TimeoutDuration()
	if err != nil {
		return nil, err
	}
	leaseTTL := timeout + 30*time.Second
	gReq.MinLockTTL = leaseTTL
	fenceTok, refund, gErr := e.guardKernel().CheckExecutionWithRefund(gReq, gp, policy.ParamsFromStrings(run.Inputs))
	if gErr != nil {
		if expectedFromState == StatePending {
			if errors.Is(gErr, guard.ErrResourceConflict) {
				_, _ = e.Store.TransitionRunState(ctx, run.ID, StatePending, StateRetryableConflict, gErr.Error(), e.nowUTC())
			} else {
				_ = e.refuseRun(ctx, run, gErr)
			}
		}
		return nil, gErr
	}
	leaseExp := time.Now().UTC().Add(leaseTTL).Format(time.RFC3339Nano)

	// Mark active BEFORE claiming DISPATCHED so a concurrent in-process caller
	// seeing DISPATCHED immediately knows this run is live, not crashed.
	e.markActive(run.ID)
	claim, err := permit.Dispatch(ctx, e.Store, &run, expectedFromState, permit.Lease{Owner: e.ownerID, ExpiresAt: leaseExp, Now: now}, e.circuitLimits(run.ActionName, expectedFromState, act)...)
	if err != nil {
		e.unmarkActive(run.ID)
		e.guardKernel().AbortFence(fenceTok)
		if errors.Is(err, store.ErrCircuitFull) {
			if rErr := refund(); rErr != nil {
				err = fmt.Errorf("%w; the lease stays charged for this call: %v", err, rErr)
			}
			// Nothing was run and the runs in flight may settle, so the same
			// key may try again.
			if expectedFromState == StatePending {
				if _, tErr := e.Store.TransitionRunState(context.WithoutCancel(ctx), run.ID, StatePending, StateRetryableConflict, err.Error(), e.nowUTC()); tErr != nil {
					return nil, fmt.Errorf("persist circuit refusal: %w", tErr)
				}
			}
			return nil, fmt.Errorf("%w: %v", policy.ErrCircuitBreakerOpen, err)
		}
		return nil, fmt.Errorf("claim dispatch lease: %w", err)
	}
	if claim == nil {
		e.unmarkActive(run.ID)
		e.guardKernel().AbortFence(fenceTok)
		refreshed, err := e.Store.GetRunByID(ctx, run.ID)
		if err != nil {
			return nil, err
		}
		if refreshed.State == StateUncertain {
			return &RunResult{
				Run:                *refreshed,
				Deduplicated:       true,
				BlockedBlindReplay: true,
			}, fmt.Errorf("%w: run %s (key=%s)", ErrBlindReplayBlocked, refreshed.ID, refreshed.IdempotencyKey)
		}
		return &RunResult{
			Run:              *refreshed,
			Deduplicated:     true,
			AwaitingApproval: refreshed.State == StateAwaitingApproval,
		}, nil
	}
	defer e.unmarkActive(run.ID)

	_ = e.guardKernel().RecordProvenance(run.ID, gReq)
	run.DispatchPID = pid
	run.UpdatedAt = now

	if expectedFromState == StateAwaitingApproval {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApproved,
			TimestampUTC:   e.nowUTC(),
			Actor:          actor,
			Summary:        fmt.Sprintf("Run approved by %s", actor),
		}); err != nil {
			e.guardKernel().AbortFence(fenceTok)
			return nil, fmt.Errorf("record approved event: %w", err)
		}
	}

	return e.dispatchClaimed(ctx, run, claim, act, renderedCmd, renderedVerify, actor, fenceTok)
}

// refuseRun ends a PENDING run that was refused before anything was sent.
func (e *Engine) refuseRun(ctx context.Context, run store.RunRecord, why error) error {
	now := e.nowUTC()
	_, err := e.Store.TransitionWithEvent(ctx, e.Identity, run.ID, StatePending, StateFailed, why.Error(), now, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventFailed,
		TimestampUTC: now, Actor: "seigo", Summary: "Refused before dispatch: " + why.Error(),
	})
	return err
}

// completeDispatched stores the outcome of a claimed run and its evidence.
func (e *Engine) completeDispatched(ctx context.Context, run store.RunRecord, evs ...proof.Event) error {
	if run.DispatchOwner != "" && run.DispatchGeneration > 0 {
		return e.Store.CompleteWithEvents(ctx, e.Identity, run.DispatchOwner, run.DispatchGeneration, run, evs...)
	}
	// Round 5 B1-C4: an outcome write is ALWAYS fenced by (owner, generation).
	// A run without a dispatch lease never had the right to dispatch, so there
	// is no unfenced UpdateRun fallback.
	return fmt.Errorf("%w: run %s has no dispatch lease (owner=%q generation=%d); refusing unfenced outcome write", store.ErrLeaseLost, run.ID, run.DispatchOwner, run.DispatchGeneration)
}

// refuseClaim settles a run whose call was not made because its claim is not good
// (any more), unless somebody else can be making it.
func (e *Engine) refuseClaim(ctx context.Context, run store.RunRecord, why error) error {
	if permit.Unsent(why) {
		finCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		run.State, run.ErrorSummary = StateFailed, "dispatch_claim_refused (not dispatched): "+why.Error()
		kind := proof.EventFailed
		if run.DispatchGeneration > 1 { // an earlier attempt was made
			run.State, kind = StateUncertain, proof.EventUncertain
			run.ErrorSummary = "dispatch_claim_refused (retry not dispatched): " + why.Error()
		}
		run.DispatchPID, run.UpdatedAt = 0, e.nowUTC()
		if err := e.completeDispatched(finCtx, run, proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: kind, TimestampUTC: run.UpdatedAt, Actor: "seigo", Summary: run.ErrorSummary}); err != nil {
			why = errors.Join(why, err)
		}
	}
	return fmt.Errorf("use the dispatch claim: %w", why)
}

func (e *Engine) dispatchClaimed(
	ctx context.Context,
	run store.RunRecord,
	claim *permit.DispatchClaim,
	act config.Action,
	renderedCmd, renderedVerify config.RenderedCommand,
	actor string,
	fenceTok *concurrency.FenceToken,
) (*RunResult, error) {
	pid := run.DispatchPID
	timeout, err := act.TimeoutDuration()
	if err != nil {
		e.guardKernel().AbortFence(fenceTok)
		return nil, err
	}
	if err := claim.Use(ctx, run); err != nil {
		e.guardKernel().AbortFence(fenceTok)
		return nil, e.refuseClaim(ctx, run, err)
	}
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventDispatched,
		TimestampUTC:   e.nowUTC(),
		Actor:          actor,
		Summary:        fmt.Sprintf("Dispatched command with timeout %s", timeout),
		Details: map[string]any{
			"timeout": timeout.String(),
			"pid":     pid,
		},
	}); err != nil {
		e.guardKernel().AbortFence(fenceTok)
		return nil, fmt.Errorf("record dispatched event: %w", err)
	}

	// Start background lease + fence renewal during command execution (C5/H-2).
	cmdCtx, cmdCancel := context.WithCancel(ctx)
	defer cmdCancel()
	stopRenew := guard.StartLeaseRenewerWithFence(cmdCtx, e.Store, run.ID, run.DispatchOwner, run.DispatchGeneration, timeout+30*time.Second, e.guardKernel(), fenceTok, cmdCancel)
	defer stopRenew()

	metaEnv := []string{
		"SEIGO_ACTION=" + run.ActionName,
		"SEIGO_RUN_ID=" + run.ID,
		"SEIGO_IDEMPOTENCY_KEY=" + run.IdempotencyKey,
	}
	if fenceTok != nil {
		metaEnv = append(metaEnv, fmt.Sprintf("SEIGO_FENCE_TOKEN=%s:%d:%d", fenceTok.ResourceKey, fenceTok.FenceEpoch, fenceTok.Version))
	}
	execRes := runShellCommand(cmdCtx, e.WorkDir, renderedCmd.Command, append(renderedCmd.Env, metaEnv...), timeout)

	// Detached bounded finalization context so caller cancellation cannot drop UNCERTAIN/terminal state (H4).
	finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finCancel()

	run.TargetOutput = execRes.Output
	run.DispatchPID = 0
	if execRes.HasExitCode {
		code := execRes.ExitCode
		run.ExitCode = &code
	}

	targetSummary := fmt.Sprintf("Command exited with code %d in %dms", execRes.ExitCode, execRes.DurationMS)
	if execRes.TimedOut {
		targetSummary = fmt.Sprintf("Command timed out after %s (external effect unknown)", timeout)
	} else if execRes.Signaled {
		targetSummary = fmt.Sprintf("Command terminated by signal (%s)", execRes.ErrText)
	}
	reported := proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventTargetReported,
		TimestampUTC:   e.nowUTC(),
		Actor:          "target",
		Summary:        targetSummary,
		Details: map[string]any{
			"exit_code":   execRes.ExitCode,
			"timed_out":   execRes.TimedOut,
			"signaled":    execRes.Signaled,
			"duration_ms": execRes.DurationMS,
			"output":      truncate(execRes.Output, 1024),
		},
	}

	// A command may fail after committing a write. An exit code alone cannot rule that out.
	if !execRes.successful() {
		run.State = StateUncertain
		run.ErrorSummary = targetSummary
		run.UpdatedAt = e.nowUTC()
		if err := e.completeDispatched(finCtx, run, reported, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventUncertain,
			TimestampUTC:   e.nowUTC(),
			Actor:          "seigo",
			Summary:        "External effect is uncertain; blind replay is blocked until human reconciliation",
			Details: map[string]any{
				"reason":    targetSummary,
				"exit_code": execRes.ExitCode,
				"timed_out": execRes.TimedOut,
			},
		}); err != nil {
			return nil, fmt.Errorf("update uncertain state: %w", err)
		}
		if e.Notifier != nil {
			e.Notifier.Emit(alert.Payload{
				Event:          "uncertain",
				RunID:          run.ID,
				ActionName:     run.ActionName,
				IdempotencyKey: run.IdempotencyKey,
				State:          run.State,
				Detail:         targetSummary,
			})
		}
		return &RunResult{Run: run}, nil
	}

	// Target reported exit 0. Run independent verify_cmd if configured.
	if strings.TrimSpace(act.VerifyCmd) != "" {
		// The check takes time, so what the target said is on record before it.
		if _, err := e.Store.AppendEvent(finCtx, e.Identity, reported); err != nil {
			return nil, fmt.Errorf("record target_reported event: %w", err)
		}
		vTimeout, err := act.VerifyTimeoutDuration()
		if err != nil {
			return nil, err
		}
		vRes := runShellCommand(ctx, e.WorkDir, renderedVerify.Command, append(renderedVerify.Env, metaEnv...), vTimeout)
		run.VerifyOutput = vRes.Output

		if vRes.successful() {
			run.State = StateVerified
			run.UpdatedAt = e.nowUTC()
			if err := e.completeDispatched(finCtx, run, proof.Event{
				RunID:          run.ID,
				ActionName:     run.ActionName,
				IdempotencyKey: run.IdempotencyKey,
				EventType:      proof.EventIndependentlyVerified,
				TimestampUTC:   e.nowUTC(),
				Actor:          "seigo",
				Summary:        fmt.Sprintf("Independent verify_cmd succeeded in %dms", vRes.DurationMS),
				Details: map[string]any{
					"exit_code":   vRes.ExitCode,
					"duration_ms": vRes.DurationMS,
					"output":      truncate(vRes.Output, 1024),
				},
			}); err != nil {
				return nil, fmt.Errorf("update verified state: %w", err)
			}
			if err := e.guardKernel().CommitFence(fenceTok); err != nil {
				return nil, fmt.Errorf("commit fencing token: %w", err)
			}
			return &RunResult{Run: run}, nil
		}

		vReason := fmt.Sprintf("target exited 0 but verify_cmd failed (exit=%d, timed_out=%v)", vRes.ExitCode, vRes.TimedOut)
		run.State = StateUncertain
		run.ErrorSummary = vReason
		run.UpdatedAt = e.nowUTC()
		if err := e.completeDispatched(finCtx, run, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventVerificationFailed,
			TimestampUTC:   e.nowUTC(),
			Actor:          "seigo",
			Summary:        vReason,
			Details: map[string]any{
				"exit_code": vRes.ExitCode,
				"timed_out": vRes.TimedOut,
				"output":    truncate(vRes.Output, 1024),
			},
		}, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventUncertain,
			TimestampUTC:   e.nowUTC(),
			Actor:          "seigo",
			Summary:        "Target reported success, but independent verification failed; human reconciliation required",
		}); err != nil {
			return nil, fmt.Errorf("update uncertain after verify failure: %w", err)
		}
		return &RunResult{Run: run}, nil
	}

	run.State = StateReported
	run.UpdatedAt = e.nowUTC()
	if err := e.completeDispatched(finCtx, run, reported); err != nil {
		return nil, fmt.Errorf("update reported state: %w", err)
	}
	if err := e.guardKernel().CommitFence(fenceTok); err != nil {
		return nil, fmt.Errorf("commit fencing token: %w", err)
	}
	return &RunResult{Run: run}, nil
}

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
		case proof.EventReconciled, proof.EventProbeConfirmedAbsent, proof.EventProbeConfirmedCommitted, proof.EventProbeInconclusive:
			continue
		case proof.EventDispatched:
			// What the dispatcher used, whatever the configuration says now.
			timeout = max(timeout, dispatchedTimeout(ev))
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

	if disp != DispositionSucceeded {
		if err := e.Quiescent(ctx, run); err != nil {
			return nil, err
		}
	}

	now := e.nowUTC()
	run.State = StateReconciled
	run.ReconciliationDisposition = disp
	run.ReconciliationReason = reason
	run.ReconciliationActor = actor
	run.ReconciledAt = now
	run.UpdatedAt = now

	if err := e.Store.Reconcile(ctx, e.Identity, *run, proof.Event{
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
	probeRes := sanitizeProbe(drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		Inputs:         run.Inputs,
		CreatedAt:      run.CreatedAt,
		WorkDir:        e.WorkDir,
	}))
	autoActor := "seigo-auto:" + probeRes.Driver

	switch probeRes.Verdict {
	case reconcile.VerdictConfirmedCommitted:
		now := e.nowUTC()
		run.State = StateReconciled
		run.ReconciliationDisposition = DispositionSucceeded
		run.ReconciliationReason = probeRes.Reason
		run.ReconciliationActor = autoActor
		run.ReconciledAt = now
		run.UpdatedAt = now

		probeEv := proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedCommitted,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write committed: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}
		reconcileEv := proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventReconciled,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Auto-reconciled as succeeded by %s: %s", autoActor, probeRes.Reason),
			Details: map[string]any{
				"disposition": DispositionSucceeded,
				"reason":      probeRes.Reason,
				"actor":       autoActor,
				"driver":      probeRes.Driver,
				"evidence":    probeRes.Evidence,
			},
		}
		claimed, err := e.Store.AutoReconcile(ctx, e.Identity, *run, probeEv, reconcileEv)
		if err != nil {
			return nil, fmt.Errorf("auto-reconcile committed run: %w", err)
		}
		if !claimed {
			refreshed, err := e.Store.GetRunByID(ctx, run.ID)
			if err != nil {
				return nil, err
			}
			return &AutoReconcileResult{Run: *refreshed, Probe: probeRes}, nil
		}
		return &AutoReconcileResult{Run: *run, Probe: probeRes}, nil

	case reconcile.VerdictConfirmedAbsent:
		now := e.nowUTC()
		if err := notQuiet; err != nil {
			if _, aErr := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
				RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
				EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: now, Actor: autoActor,
				Summary: fmt.Sprintf("Authoritative %s probe found no write yet, but %v: %s", probeRes.Driver, err, probeRes.Reason),
				Details: e.probeEventDetails(probeRes),
			}); aErr != nil {
				return nil, fmt.Errorf("record probe_confirmed_absent event: %w", aErr)
			}
			return &AutoReconcileResult{Run: *run, Probe: probeRes}, err
		}
		run.State = StateReconciled
		run.ReconciliationDisposition = DispositionFailed
		run.ReconciliationReason = probeRes.Reason
		run.ReconciliationActor = autoActor
		run.ReconciledAt = now
		run.UpdatedAt = now

		probeEv := proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedAbsent,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write absent: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}
		reconcileEv := proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventReconciled,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Auto-reconciled as failed (confirmed absent) by %s: %s", autoActor, probeRes.Reason),
			Details: map[string]any{
				"disposition": DispositionFailed,
				"reason":      probeRes.Reason,
				"actor":       autoActor,
				"driver":      probeRes.Driver,
				"evidence":    probeRes.Evidence,
			},
		}
		claimed, err := e.Store.AutoReconcile(ctx, e.Identity, *run, probeEv, reconcileEv)
		if err != nil {
			return nil, fmt.Errorf("auto-reconcile absent run: %w", err)
		}
		if !claimed {
			refreshed, err := e.Store.GetRunByID(ctx, run.ID)
			if err != nil {
				return nil, err
			}
			return &AutoReconcileResult{Run: *refreshed, Probe: probeRes}, nil
		}
		return &AutoReconcileResult{Run: *run, Probe: probeRes}, nil

	default:
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventProbeInconclusive,
			TimestampUTC:   e.nowUTC(),
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe inconclusive: %s", probeRes.Driver, probeRes.Reason),
			Details:        e.probeEventDetails(probeRes),
		}); err != nil {
			return nil, fmt.Errorf("record probe_inconclusive event: %w", err)
		}
		return &AutoReconcileResult{Run: *run, Probe: probeRes}, fmt.Errorf("%w: %s", ErrProbeInconclusive, probeRes.Reason)
	}
}

// BuildProof constructs the self-contained, offline-verifiable Proof Bundle for a Run.
func (e *Engine) BuildProof(ctx context.Context, runID string) (*proof.Bundle, error) {
	run, err := e.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	events, err := e.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("run %s has no signed events", run.ID)
	}

	claims := buildClaims(*run, events)
	rootHash := events[len(events)-1].EventHash

	bundle := &proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		GeneratedAt:   e.nowUTC(),
		Run: proof.RunSummary{
			RunID:                     run.ID,
			ActionName:                proof.RedactTextSecrets(run.ActionName),
			IdempotencyKey:            run.IdempotencyKey,
			State:                     run.State,
			InputHash:                 run.InputHash,
			RedactedInputs:            proof.RedactInputs(run.Inputs),
			ExitCode:                  run.ExitCode,
			ReconciliationDisposition: run.ReconciliationDisposition,
			ReconciliationReason:      proof.RedactTextSecrets(run.ReconciliationReason),
			ReconciliationActor:       run.ReconciliationActor,
			ReconciledAt:              run.ReconciledAt,
			CreatedAt:                 run.CreatedAt,
			UpdatedAt:                 run.UpdatedAt,
		},
		KeyID:        e.Identity.KeyID,
		PublicKeyPEM: e.Identity.PublicPEM,
		RootHash:     rootHash,
		Claims:       claims,
		Events:       events,
	}
	return bundle, nil
}

func buildClaims(run store.RunRecord, events []proof.Event) proof.ClaimBoundary {
	c := proof.ClaimBoundary{
		Authorized:            "Not recorded",
		Dispatched:            "Not dispatched",
		TargetReported:        "No target report recorded",
		IndependentlyVerified: "No independent verification check ran",
		Uncertain:             "None",
		Reconciled:            "Not required",
		ExternalWorldNotice:   "Ed25519 signatures and hash links establish integrity and provenance of Seigo-observed events; they do not cryptographically prove external-world correctness or exactly-once side effects.",
	}
	for _, ev := range events {
		switch ev.EventType {
		case proof.EventAuthorized:
			c.Authorized = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventApproved:
			c.Authorized = fmt.Sprintf("%s; %s (%s)", c.Authorized, ev.Summary, ev.TimestampUTC)
		case proof.EventDispatched:
			c.Dispatched = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventTargetReported:
			c.TargetReported = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventIndependentlyVerified:
			c.IndependentlyVerified = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventVerificationFailed:
			c.IndependentlyVerified = fmt.Sprintf("FAILED: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventUncertain:
			c.Uncertain = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeConfirmedCommitted:
			c.IndependentlyVerified = fmt.Sprintf("PROBE COMMITTED: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeConfirmedAbsent:
			c.IndependentlyVerified = fmt.Sprintf("PROBE ABSENT: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeInconclusive:
			c.IndependentlyVerified = fmt.Sprintf("PROBE INCONCLUSIVE: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventReconciled:
			if strings.HasPrefix(run.ReconciliationActor, "seigo-auto:") {
				c.Reconciled = fmt.Sprintf("Auto-reconciled disposition=%q by %s at %s — %s",
					run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
			} else {
				c.Reconciled = fmt.Sprintf("Human disposition=%q by %s at %s — %s (operator assertion, not cryptographic proof of external state)",
					run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
			}
		}
	}
	if run.State == StateUncertain {
		c.Reconciled = "REQUIRED — run is UNCERTAIN and blind replay is blocked until human reconciliation"
	}
	return c
}

type shellResult struct {
	ExitCode    int
	HasExitCode bool
	TimedOut    bool
	Signaled    bool
	Output      string
	ErrText     string
	DurationMS  int64
}

func (r shellResult) successful() bool {
	return r.HasExitCode && r.ExitCode == 0 && !r.TimedOut && !r.Signaled && r.ErrText == ""
}

// killTime is how long a command that was killed may keep its output open.
const killTime = 2 * time.Second

func runShellCommand(parentCtx context.Context, workDir, command string, extraEnv []string, timeout time.Duration) shellResult {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cmd := exec.Command("sh", "-c", command)
	if workDir != "" {
		cmd.Dir = workDir
	}
	// T11: never hand broker-held or control-plane secrets to a shell.
	cmd.Env = config.ChildEnviron(extraEnv...)
	// Put child in its own process group so timeouts terminate subshells cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// The pipe is ours, so that it can be closed: a process that left the group
	// keeps its end open, and then waiting for the output would never end.
	out := capped.New(maxCapturedOutput)
	start := time.Now()
	notStarted := func(err error) shellResult {
		return shellResult{ExitCode: -1, ErrText: err.Error(), DurationMS: time.Since(start).Milliseconds()}
	}
	read, write, err := os.Pipe()
	if err != nil {
		return notStarted(err)
	}
	defer read.Close()
	cmd.Stdout, cmd.Stderr = write, write
	err = cmd.Start()
	_ = write.Close()
	if err != nil {
		return notStarted(err)
	}

	done := make(chan error, 1)
	go func() {
		_, _ = io.Copy(out, read)
		done <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		stuck := time.AfterFunc(killTime, func() { _ = read.Close() })
		waitErr = <-done
		stuck.Stop()
	}

	durMS := time.Since(start).Milliseconds()
	output := out.Text("...[truncated]")

	if waitErr == nil {
		return shellResult{
			ExitCode:    0,
			HasExitCode: true,
			Output:      output,
			DurationMS:  durMS,
		}
	}

	res := shellResult{
		ExitCode:   -1,
		TimedOut:   timedOut,
		Output:     output,
		ErrText:    waitErr.Error(),
		DurationMS: durMS,
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				res.Signaled = true
				res.ExitCode = 128 + int(status.Signal())
				res.HasExitCode = true
			} else {
				res.ExitCode = status.ExitStatus()
				res.HasExitCode = true
			}
		} else {
			res.ExitCode = exitErr.ExitCode()
			res.HasExitCode = true
		}
	}
	return res
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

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

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}

// circuitLimits are the limits for claiming a run. An approved run has none:
// its operator decided about this one run.
func (e *Engine) circuitLimits(actionName, fromState string, act config.Action) []store.CircuitLimit {
	if fromState == StateAwaitingApproval {
		return nil
	}
	if e.Config == nil {
		return policy.CircuitLimits(actionName, act.Policy)
	}
	return policy.CircuitLimits(actionName, e.Config.CircuitBreaker, act.Policy)
}

// evaluate applies the action's policy, and then the optional risk classifier,
// which can only make the decision stricter. It uses the wall clock, like the
// timestamps of the runs that the rate limit counts; Engine.Now is only for
// simulated probes.
func (e *Engine) evaluate(ctx context.Context, run store.RunRecord, name string, act config.Action, params map[string]any) (policy.Result, error) {
	res, err := policy.EvaluateAt(ctx, time.Now(), e.Store, name, act.Policy, params, act.RequireApproval)
	if err != nil {
		return res, err
	}
	return guard.DecideRisk(ctx, e.Config, e.Store, e.Identity, run, e.now(), guard.RiskRequest{Transport: "cli", Target: name, Operation: name, Effect: act.Effect, Arguments: params}, res)
}
