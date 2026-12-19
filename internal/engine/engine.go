package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Honest Run states.
const (
	StatePending          = "PENDING"
	StateAwaitingApproval = "AWAITING_APPROVAL"
	StateDispatched       = "DISPATCHED"
	StateVerified         = "VERIFIED"
	StateFailed           = "FAILED"
	StateUncertain        = "UNCERTAIN"
	StateReconciled       = "RECONCILED"
)

// Valid Reconciliation dispositions.
const (
	DispositionSucceeded  = "succeeded"
	DispositionFailed     = "failed"
	DispositionRolledBack = "rolled_back"
)

var (
	ErrUnknownAction       = errors.New("unknown action")
	ErrMissingKey          = errors.New("idempotency key (--key) is required")
	ErrIdempotencyConflict = errors.New("idempotency key already used for a different action or input")
	ErrBlindReplayBlocked  = errors.New("blind replay blocked: run is in UNCERTAIN state and requires explicit human reconciliation")
	ErrNotReconcilable     = errors.New("run is not in UNCERTAIN state and cannot be reconciled")
)

const maxCapturedOutput = 8192

// Engine coordinates Action validation, Run durability, command execution,
// verification, Reconciliation, and signed Proof generation.
type Engine struct {
	Config   *config.Config
	Store    *store.Store
	Identity *proof.Identity
	WorkDir  string

	activeMu sync.Mutex
	active   map[string]struct{}
}

// RunRequest requests execution (or approval) of a configured Action.
type RunRequest struct {
	ActionName     string
	IdempotencyKey string
	Inputs         map[string]string
	Approve        bool
	Actor          string
}

// RunResult is returned by Engine.Run.
type RunResult struct {
	Run                store.RunRecord
	Deduplicated       bool
	BlockedBlindReplay bool
	AwaitingApproval   bool
}

// ReconcileRequest records an explicit human disposition for an UNCERTAIN Run.
type ReconcileRequest struct {
	RunID       string
	Disposition string
	Reason      string
	Actor       string
}

// New constructs an Engine.
func New(cfg *config.Config, st *store.Store, id *proof.Identity, workDir string) *Engine {
	return &Engine{
		Config:   cfg,
		Store:    st,
		Identity: id,
		WorkDir:  workDir,
		active:   make(map[string]struct{}),
	}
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

// GetRun returns a Run by ID, automatically recovering any crashed DISPATCHED
// run into UNCERTAIN so status/reconcile/proof always reflect truthful state.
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

// recoverIfStaleDispatched detects if the seigo process crashed while this Run
// was in DISPATCHED state and atomically transitions it to UNCERTAIN.
func (e *Engine) recoverIfStaleDispatched(ctx context.Context, run *store.RunRecord) error {
	if run.State != StateDispatched {
		return nil
	}
	if e.isActiveInProcess(run.ID) {
		return nil
	}
	// If another live OS process is actively dispatching this run, leave it DISPATCHED.
	if run.DispatchPID > 0 && run.DispatchPID != os.Getpid() && isProcessAlive(run.DispatchPID) {
		return nil
	}

	reason := fmt.Sprintf("Dispatching seigo process (pid=%d) terminated before recording outcome; external effect is unknown", run.DispatchPID)
	now := nowUTC()
	claimed, err := e.Store.ClaimTransition(ctx, run.ID, StateDispatched, StateUncertain, 0, reason, now)
	if err != nil {
		return fmt.Errorf("recover stale dispatched run: %w", err)
	}
	if claimed {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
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
		}); err != nil {
			return fmt.Errorf("record stale-dispatch uncertain event: %w", err)
		}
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
	key := strings.TrimSpace(req.IdempotencyKey)
	if key == "" {
		return nil, ErrMissingKey
	}
	act, ok := e.Config.Actions[actionName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAction, actionName)
	}
	inputs := req.Inputs
	if inputs == nil {
		inputs = map[string]string{}
	}
	for _, reqInput := range act.RequiredInputs {
		if strings.TrimSpace(inputs[reqInput]) == "" {
			return nil, fmt.Errorf("action %q requires input %q (--input %s=...)", actionName, reqInput, reqInput)
		}
	}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		return nil, fmt.Errorf("hash inputs: %w", err)
	}
	actor := resolveActor(req.Actor)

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
	now := nowUTC()
	candidate := store.RunRecord{
		ID:              newRunID(),
		ActionName:      actionName,
		IdempotencyKey:  key,
		Inputs:          inputs,
		InputHash:       inputHash,
		State:           StatePending,
		CommandRendered: renderedCmd.Command,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	run, created, err := e.Store.CreateRunIfNotExists(ctx, candidate)
	if err != nil {
		return nil, fmt.Errorf("create or lookup run: %w", err)
	}

	if !created {
		return e.handleExistingRun(ctx, run, actionName, inputHash, act, renderedCmd, renderedVerify, req.Approve, actor)
	}

	// New Run created by this caller.
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventAuthorized,
		TimestampUTC:   nowUTC(),
		Actor:          actor,
		Summary:        fmt.Sprintf("Authorized action %s (key=%s)", run.ActionName, run.IdempotencyKey),
		Details: map[string]any{
			"input_hash":       run.InputHash,
			"redacted_inputs":  proof.RedactInputs(inputs),
			"require_approval": act.RequireApproval,
		},
	}); err != nil {
		return nil, fmt.Errorf("record authorized event: %w", err)
	}

	// Approval gate.
	if act.RequireApproval && !req.Approve {
		run.State = StateAwaitingApproval
		run.UpdatedAt = nowUTC()
		if err := e.Store.UpdateRun(ctx, run); err != nil {
			return nil, fmt.Errorf("update awaiting approval: %w", err)
		}
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApprovalRequested,
			TimestampUTC:   nowUTC(),
			Actor:          actor,
			Summary:        fmt.Sprintf("Action %s requires explicit approval before dispatch", run.ActionName),
		}); err != nil {
			return nil, fmt.Errorf("record approval_requested event: %w", err)
		}
		return &RunResult{
			Run:              run,
			AwaitingApproval: true,
		}, nil
	}

	if act.RequireApproval && req.Approve {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApproved,
			TimestampUTC:   nowUTC(),
			Actor:          actor,
			Summary:        fmt.Sprintf("Run approved inline by %s", actor),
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

	if existing.State == StateUncertain {
		return &RunResult{
			Run:                existing,
			Deduplicated:       true,
			BlockedBlindReplay: true,
		}, fmt.Errorf("%w: run %s (key=%s) — inspect target state and run `seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"`", ErrBlindReplayBlocked, existing.ID, existing.IdempotencyKey, existing.ID)
	}

	if existing.State == StateAwaitingApproval && approve {
		return e.claimAndDispatch(ctx, existing, StateAwaitingApproval, act, renderedCmd, renderedVerify, actor)
	}

	return &RunResult{
		Run:              existing,
		Deduplicated:     true,
		AwaitingApproval: existing.State == StateAwaitingApproval,
	}, nil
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
	now := nowUTC()

	// Mark active BEFORE claiming DISPATCHED so a concurrent in-process caller
	// seeing DISPATCHED immediately knows this run is live, not crashed.
	e.markActive(run.ID)
	claimed, err := e.Store.ClaimTransition(ctx, run.ID, expectedFromState, StateDispatched, pid, "", now)
	if err != nil {
		e.unmarkActive(run.ID)
		return nil, fmt.Errorf("claim dispatch transition: %w", err)
	}
	if !claimed {
		e.unmarkActive(run.ID)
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

	run.State = StateDispatched
	run.DispatchPID = pid
	run.UpdatedAt = now

	if expectedFromState == StateAwaitingApproval {
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApproved,
			TimestampUTC:   nowUTC(),
			Actor:          actor,
			Summary:        fmt.Sprintf("Run approved by %s", actor),
		}); err != nil {
			return nil, fmt.Errorf("record approved event: %w", err)
		}
	}

	timeout, err := act.TimeoutDuration()
	if err != nil {
		return nil, err
	}
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventDispatched,
		TimestampUTC:   nowUTC(),
		Actor:          actor,
		Summary:        fmt.Sprintf("Dispatched command with timeout %s", timeout),
		Details: map[string]any{
			"timeout": timeout.String(),
			"pid":     pid,
		},
	}); err != nil {
		return nil, fmt.Errorf("record dispatched event: %w", err)
	}

	metaEnv := []string{
		"SEIGO_ACTION=" + run.ActionName,
		"SEIGO_RUN_ID=" + run.ID,
		"SEIGO_IDEMPOTENCY_KEY=" + run.IdempotencyKey,
	}
	execRes := runShellCommand(ctx, e.WorkDir, renderedCmd.Command, append(renderedCmd.Env, metaEnv...), timeout)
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
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventTargetReported,
		TimestampUTC:   nowUTC(),
		Actor:          "target",
		Summary:        targetSummary,
		Details: map[string]any{
			"exit_code":   execRes.ExitCode,
			"timed_out":   execRes.TimedOut,
			"signaled":    execRes.Signaled,
			"duration_ms": execRes.DurationMS,
			"output":      truncate(execRes.Output, 1024),
		},
	}); err != nil {
		return nil, fmt.Errorf("record target_reported event: %w", err)
	}

	// Case A: Ambiguous execution (timeout, signal, or ambiguous exit code).
	if execRes.IsAmbiguous() {
		run.State = StateUncertain
		run.ErrorSummary = targetSummary
		run.UpdatedAt = nowUTC()
		if err := e.Store.UpdateRun(ctx, run); err != nil {
			return nil, fmt.Errorf("update uncertain state: %w", err)
		}
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventUncertain,
			TimestampUTC:   nowUTC(),
			Actor:          "seigo",
			Summary:        "External effect is uncertain; blind replay is blocked until human reconciliation",
			Details: map[string]any{
				"reason":    targetSummary,
				"exit_code": execRes.ExitCode,
				"timed_out": execRes.TimedOut,
			},
		}); err != nil {
			return nil, fmt.Errorf("record uncertain event: %w", err)
		}
		return &RunResult{Run: run}, nil
	}

	// Case B: Clean non-zero failure.
	if execRes.ExitCode != 0 {
		run.State = StateFailed
		run.ErrorSummary = fmt.Sprintf("command exited with code %d", execRes.ExitCode)
		run.UpdatedAt = nowUTC()
		if err := e.Store.UpdateRun(ctx, run); err != nil {
			return nil, fmt.Errorf("update failed state: %w", err)
		}
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventFailed,
			TimestampUTC:   nowUTC(),
			Actor:          "seigo",
			Summary:        fmt.Sprintf("Run failed cleanly with exit code %d", execRes.ExitCode),
			Details: map[string]any{
				"exit_code": execRes.ExitCode,
			},
		}); err != nil {
			return nil, fmt.Errorf("record failed event: %w", err)
		}
		return &RunResult{Run: run}, nil
	}

	// Case C: Target reported exit 0. Run independent verify_cmd if configured.
	if strings.TrimSpace(act.VerifyCmd) != "" {
		vTimeout, err := act.VerifyTimeoutDuration()
		if err != nil {
			return nil, err
		}
		vRes := runShellCommand(ctx, e.WorkDir, renderedVerify.Command, append(renderedVerify.Env, metaEnv...), vTimeout)
		run.VerifyOutput = vRes.Output

		if vRes.ExitCode == 0 && !vRes.IsAmbiguous() {
			run.State = StateVerified
			run.UpdatedAt = nowUTC()
			if err := e.Store.UpdateRun(ctx, run); err != nil {
				return nil, fmt.Errorf("update verified state: %w", err)
			}
			if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
				RunID:          run.ID,
				ActionName:     run.ActionName,
				IdempotencyKey: run.IdempotencyKey,
				EventType:      proof.EventIndependentlyVerified,
				TimestampUTC:   nowUTC(),
				Actor:          "seigo",
				Summary:        fmt.Sprintf("Independent verify_cmd succeeded in %dms", vRes.DurationMS),
				Details: map[string]any{
					"exit_code":   vRes.ExitCode,
					"duration_ms": vRes.DurationMS,
					"output":      truncate(vRes.Output, 1024),
				},
			}); err != nil {
				return nil, fmt.Errorf("record independently_verified event: %w", err)
			}
			return &RunResult{Run: run}, nil
		}

		vReason := fmt.Sprintf("target exited 0 but verify_cmd failed (exit=%d, timed_out=%v)", vRes.ExitCode, vRes.TimedOut)
		run.State = StateUncertain
		run.ErrorSummary = vReason
		run.UpdatedAt = nowUTC()
		if err := e.Store.UpdateRun(ctx, run); err != nil {
			return nil, fmt.Errorf("update uncertain after verify failure: %w", err)
		}
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventVerificationFailed,
			TimestampUTC:   nowUTC(),
			Actor:          "seigo",
			Summary:        vReason,
			Details: map[string]any{
				"exit_code": vRes.ExitCode,
				"timed_out": vRes.TimedOut,
				"output":    truncate(vRes.Output, 1024),
			},
		}); err != nil {
			return nil, fmt.Errorf("record verification_failed event: %w", err)
		}
		if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventUncertain,
			TimestampUTC:   nowUTC(),
			Actor:          "seigo",
			Summary:        "Target reported success, but independent verification failed; human reconciliation required",
		}); err != nil {
			return nil, fmt.Errorf("record uncertain event: %w", err)
		}
		return &RunResult{Run: run}, nil
	}

	run.State = StateVerified
	run.UpdatedAt = nowUTC()
	if err := e.Store.UpdateRun(ctx, run); err != nil {
		return nil, fmt.Errorf("update verified state: %w", err)
	}
	return &RunResult{Run: run}, nil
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

	now := nowUTC()
	run.State = StateReconciled
	run.ReconciliationDisposition = disp
	run.ReconciliationReason = reason
	run.ReconciliationActor = actor
	run.ReconciledAt = now
	run.UpdatedAt = now

	if err := e.Store.UpdateRun(ctx, *run); err != nil {
		return nil, fmt.Errorf("update reconciled run: %w", err)
	}
	if _, err := e.Store.AppendEvent(ctx, e.Identity, proof.Event{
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
		GeneratedAt:   nowUTC(),
		Run: proof.RunSummary{
			RunID:                     run.ID,
			ActionName:                run.ActionName,
			IdempotencyKey:            run.IdempotencyKey,
			State:                     run.State,
			InputHash:                 run.InputHash,
			RedactedInputs:            proof.RedactInputs(run.Inputs),
			ExitCode:                  run.ExitCode,
			ReconciliationDisposition: run.ReconciliationDisposition,
			ReconciliationReason:      run.ReconciliationReason,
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
		case proof.EventReconciled:
			c.Reconciled = fmt.Sprintf("Human disposition=%q by %s at %s — %s (operator assertion, not cryptographic proof of external state)",
				run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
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

func (r shellResult) IsAmbiguous() bool {
	if r.TimedOut || r.Signaled {
		return true
	}
	// Standard ambiguous/interrupted exit codes:
	// 124 = timeout, 130 = SIGINT, 137 = SIGKILL, 143 = SIGTERM, 75 = EX_TEMPFAIL.
	switch r.ExitCode {
	case 75, 124, 130, 137, 143:
		return true
	}
	return !r.HasExitCode && r.ErrText != ""
}

func runShellCommand(parentCtx context.Context, workDir, command string, extraEnv []string, timeout time.Duration) shellResult {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cmd := exec.Command("sh", "-c", command)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = append(os.Environ(), extraEnv...)
	// Put child in its own process group so timeouts terminate subshells cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return shellResult{
			ExitCode:   -1,
			ErrText:    err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	done := make(chan error, 1)
	go func() {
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
		waitErr = <-done
	}

	durMS := time.Since(start).Milliseconds()
	output := truncate(strings.TrimSpace(outBuf.String()), maxCapturedOutput)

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

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}

func resolveActor(actor string) string {
	if s := strings.TrimSpace(actor); s != "" {
		return s
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "local-operator"
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
