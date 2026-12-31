package tx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Saga lifecycle states.
const (
	StateOpen                  = "OPEN"
	StateCommitted             = "COMMITTED"
	StateCompensating          = "COMPENSATING"
	StateCompensated           = "COMPENSATED"
	StateCompensationUncertain = "COMPENSATION_UNCERTAIN"
	StateAborted               = "ABORTED"
)

// Step lifecycle states.
const (
	StepPending               = "PENDING"
	StepCommitted             = "COMMITTED"
	StepFailed                = "FAILED"
	StepCompensating          = "COMPENSATING"
	StepCompensated           = "COMPENSATED"
	StepCompensationUncertain = "COMPENSATION_UNCERTAIN"
	StepCompensationFailed    = "COMPENSATION_FAILED"
)

const (
	kvNamespace            = "sagas"
	defaultCompStepTimeout = 30 * time.Second
)

var (
	ErrTxExists                = errors.New("transaction already exists")
	ErrTxNotFound              = errors.New("transaction not found")
	ErrTxClosed                = errors.New("transaction is not open")
	ErrStepNotFound            = errors.New("step not found")
	ErrStepAlreadyCommitted    = errors.New("step is already committed")
	ErrDependencyUnmet         = errors.New("step dependency is not committed")
	ErrCycleDetected           = errors.New("dependency cycle detected in saga DAG")
	ErrNilCompensateExecutor   = errors.New("compensation executor is required (refusing to sign unexecuted compensation)")
	ErrMissingCompensateAction = errors.New("step has no registered compensate_action")
	ErrCompensationUncertain   = errors.New("compensation outcome is uncertain")
	ErrUnverifiedCompensation  = errors.New("compensation action lacks independent verification")
	ErrCompensationInProgress  = errors.New("saga compensation is already in progress by another owner")
	// ErrPivotOrdering rejects a saga shape that could strand an irreversible
	// pivot step (RFC-002 §2.3): nothing after a pivot may need compensation.
	ErrPivotOrdering = errors.New("pivot ordering violation")
	// ErrPivotCommitted refuses backward compensation once a pivot step has
	// committed: the saga can only be completed by forward recovery.
	ErrPivotCommitted = errors.New("saga passed its pivot step; only forward recovery is allowed")
	// ErrStaleCompletion refuses the outcome of a compensation attempt that
	// is no longer the current one: another owner took over the lease or
	// started a newer attempt.
	ErrStaleCompletion = errors.New("stale compensation completion")
	// ErrRunAlreadyBound refuses a run that already backs another step, of this
	// or any other saga: its one effect would be compensated twice.
	ErrRunAlreadyBound = errors.New("run already backs another saga step")
	// ErrUnresolvedCompensation: an earlier attempt may already have applied
	// the inverse, and the executor is not declared idempotent, so the
	// inverse is not invoked again. It wraps ErrCompensationUncertain.
	ErrUnresolvedCompensation = fmt.Errorf("%w: an earlier attempt may have been applied and the executor is not declared idempotent", ErrCompensationUncertain)
)

// ErrCompensationRejected is how a CompensateFunc says that the inverse was
// certainly not applied, so that it may be tried again. Every other error
// leaves the step COMPENSATION_UNCERTAIN.
var ErrCompensationRejected = errors.New("compensation was not applied")

// notApplied reports whether a CompensateFunc's error is a definite refusal.
// An error that says nothing, like "502 bad gateway", is not: the request may
// have arrived.
func notApplied(err error) bool {
	return errors.Is(err, ErrCompensationRejected) && !errors.Is(err, ErrCompensationUncertain) &&
		!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

// Effect classes a step may declare (mirrors config.EffectClass, RFC-002).
const (
	effectReadOnly      = "read_only"
	effectPivot         = "pivot"
	effectCompensatable = "compensatable"
)

// Step represents one action node in a multi-step saga DAG.
type Step struct {
	ID string `json:"id"`
	// RunID is the run that committed the step, or, while the step is PENDING,
	// the run attached to it (AttachRun).
	RunID string `json:"run_id,omitempty"`
	// OperationKey is the key that the step's run has or will have. With it,
	// compensation sees that run before anybody reports it.
	OperationKey string `json:"operation_key,omitempty"`
	Action       string `json:"action"`
	// DependsOn also holds the edges that AddStep derives from the pivot.
	DependsOn        []string          `json:"depends_on,omitempty"`
	CompensateAction string            `json:"compensate_action,omitempty"`
	CompensateInputs map[string]string `json:"compensate_inputs,omitempty"`
	// Effect is the RFC-002 effect class of Action (resolved from seigo.yaml
	// when the coordinator has an effect resolver and the caller left it empty).
	Effect        string `json:"effect,omitempty"`
	State         string `json:"state"`
	CommitSeq     int    `json:"commit_seq,omitempty"`
	CompAttempt   int    `json:"comp_attempt,omitempty"`
	CompAttemptID string `json:"comp_attempt_id,omitempty"`
	ErrorSummary  string `json:"error_summary,omitempty"`
	// Policy is the step's repair policy (v0.8 B4); nil means no retry,
	// default timeout, compensation required.
	Policy *StepPolicy `json:"policy,omitempty"`
	// Attempts counts forward retries made by RepairStep.
	Attempts int `json:"attempts,omitempty"`
	// Repaired marks a step resolved by minimal-region repair (compensated,
	// never run, or retained by policy); CommitTx accepts it.
	Repaired bool `json:"repaired,omitempty"`
	// Resolving is an operator's resolution that is not finished (ResolveStep).
	Resolving *Resolution `json:"resolving,omitempty"`
}

// Saga is a durable multi-step transaction group with an Ed25519 hash-chained event log.
type Saga struct {
	TxID               string           `json:"tx_id"`
	State              string           `json:"state"`
	Steps              map[string]*Step `json:"steps"`
	StepOrder          []string         `json:"step_order"`
	CommitSeq          int              `json:"commit_seq"`
	CompOwner          string           `json:"comp_owner,omitempty"`
	CompLeaseExpiresAt string           `json:"comp_lease_expires_at,omitempty"`
	// Repair is the persisted plan of an in-progress minimal-region repair.
	Repair    *RepairPlan   `json:"repair,omitempty"`
	Events    []proof.Event `json:"events"`
	CreatedAt string        `json:"created_at"`
	UpdatedAt string        `json:"updated_at"`
}

// CompensationReport summarizes a Dependency-Closed Compensation (DCC) execution.
type CompensationReport struct {
	TxID               string   `json:"tx_id"`
	FailedStepID       string   `json:"failed_step_id"`
	CompensatedOrder   []string `json:"compensated_order"`
	FinalState         string   `json:"final_state"`
	OrphanedDependents int      `json:"orphaned_dependents"`
	// Unlinked lists steps that never committed and have no known run. Whether
	// their actions had an effect was not checked.
	Unlinked []string `json:"unlinked_steps,omitempty"`
}

// CompensateFunc executes the inverse action for a committed step during DCC.
type CompensateFunc func(ctx context.Context, step Step) error

// CompensateOption configures FailStepAndCompensate.
type CompensateOption func(*compensateConfig)

type compensateConfig struct{ idempotent bool }

// WithIdempotentCompensate declares that the CompensateFunc applies a step's
// inverse at most once however often it is called for that step (for example
// EngineCompensator, which resolves every earlier attempt by its durable
// operation key first). Only then may a resumed compensation call it again
// for a step left COMPENSATING or COMPENSATION_UNCERTAIN.
func WithIdempotentCompensate() CompensateOption {
	return func(c *compensateConfig) { c.idempotent = true }
}

// unresolved reports whether an earlier attempt of st's inverse started and
// its outcome is unknown. COMPENSATION_FAILED is a definite outcome.
func unresolved(st *Step) bool {
	return st.State == StepCompensating || st.State == StepCompensationUncertain
}

// holdUnresolved parks an unresolved step as COMPENSATION_UNCERTAIN without
// starting an attempt.
func (c *Coordinator) holdUnresolved(s *Saga, st *Step) error {
	st.State = StepCompensationUncertain
	st.ErrorSummary = ErrUnresolvedCompensation.Error()
	s.UpdatedAt = nowUTC()
	return c.appendSigned(s, "saga_step_compensation_held", "seigo-tx",
		fmt.Sprintf("Compensation of step %s not repeated: attempt %d has no known outcome and the executor is not idempotent", st.ID, st.CompAttempt),
		map[string]any{"step_id": st.ID, "attempt_id": st.CompAttemptID, "compensate_action": st.CompensateAction})
}

// checkCurrentAttempt is the compare half of the compare-and-swap that every
// compensation outcome write performs: the lease owner, the attempt and the
// COMPENSATING state must all be the ones the attempt started under.
func checkCurrentAttempt(st *Step, holder, owner, attemptID string) error {
	if st == nil || holder != owner || st.CompAttemptID != attemptID || st.State != StepCompensating {
		return fmt.Errorf("%w: attempt %s by %s", ErrStaleCompletion, attemptID, owner)
	}
	return nil
}

// Coordinator manages multi-step sagas backed by store.Backend (SQLite/PostgreSQL)
// or optional local file persistence, with Ed25519 signing.
type Coordinator struct {
	mu        sync.Mutex
	be        store.Backend
	sagas     map[string]*Saga
	identity  *proof.Identity
	stateFile string
	effectOf  func(action string) string

	bindingsReady atomic.Bool
}

// SetEffectResolver installs a lookup from action name to its configured
// RFC-002 effect class, used for steps registered without an explicit Effect.
func (c *Coordinator) SetEffectResolver(fn func(action string) string) {
	c.mu.Lock()
	c.effectOf = fn
	c.mu.Unlock()
}

// NewCoordinatorWithBackend creates a durable saga coordinator persisted
// transactionally in store.Backend (SQLite WAL or PostgreSQL).
func NewCoordinatorWithBackend(id *proof.Identity, be store.Backend) *Coordinator {
	return &Coordinator{
		be:       be,
		sagas:    make(map[string]*Saga),
		identity: id,
	}
}

// NewCoordinator creates a saga coordinator with optional file persistence.
func NewCoordinator(id *proof.Identity, stateDir string) (*Coordinator, error) {
	c := &Coordinator{
		sagas:    make(map[string]*Saga),
		identity: id,
	}
	if strings.TrimSpace(stateDir) != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, err
		}
		c.stateFile = filepath.Join(stateDir, "sagas.json")
		// Without its file a coordinator would begin every saga anew, and undo nothing
		// of what was done.
		data, err := os.ReadFile(c.stateFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if len(data) > 0 {
			if err := json.Unmarshal(data, &c.sagas); err != nil {
				return nil, fmt.Errorf("read %s: %w", c.stateFile, err)
			}
		}
	}
	return c, nil
}

// mutateSagaByRuns is mutateSaga for a change that depends on what became of the
// runs of the steps. facts are read in the transaction of the change, and until
// that ends none of these runs can be claimed, whether it exists already or not.
func (c *Coordinator) mutateSagaByRuns(ctx context.Context, txID string, fn func(s *Saga, facts RunFacts) error) (*Saga, error) {
	if c.be == nil {
		return c.mutateSaga(ctx, txID, false, func(s *Saga) error { return fn(s, nil) })
	}
	return c.mutateStored(ctx, txID, false, func(s *Saga, runs store.RunView) error {
		facts, err := factsOf(ctx, s, runs.RunByID, runs.RunByKey)
		if err != nil {
			return err
		}
		if err := fn(s, facts); err != nil {
			return err
		}
		return facts.closeKeys(ctx, s, runs)
	})
}

// persist changes a stored saga around an effect: also when the caller has gone, and for
// a limited time. If it fails, the lease of whoever compensates ends by itself, and a
// step that was being undone counts as uncertain.
func (c *Coordinator) persist(ctx context.Context, txID string, fn func(*Saga) error) (*Saga, error) {
	ctx, cancel := store.Detached(ctx)
	defer cancel()
	return c.mutateSaga(ctx, txID, false, fn)
}

func (c *Coordinator) mutateSaga(ctx context.Context, txID string, createOnly bool, fn func(*Saga) error) (*Saga, error) {
	if c.be != nil {
		return c.mutateStored(ctx, txID, createOnly, func(s *Saga, _ store.RunView) error { return fn(s) })
	}
	return c.mutateLocal(txID, createOnly, fn)
}

// mutateSagaWithRuns is mutateSaga for a change that writes a reference to a run. It has
// to read that run from runs, which keeps it from being pruned. runs is nil without a
// store.
func (c *Coordinator) mutateSagaWithRuns(ctx context.Context, txID string, fn func(*Saga, store.RunView) error) (*Saga, error) {
	if c.be != nil {
		return c.mutateStored(ctx, txID, false, fn)
	}
	return c.mutateLocal(txID, false, func(s *Saga) error { return fn(s, nil) })
}

func (c *Coordinator) mutateStored(ctx context.Context, txID string, createOnly bool, change func(*Saga, store.RunView) error) (*Saga, error) {
	var out Saga
	err := c.be.UpdateKVWithRuns(ctx, kvNamespace, txID, func(runs store.RunView, cur []byte, exists bool) ([]byte, error) {
		fn := func(s *Saga) error { return change(s, runs) }
		if createOnly {
			if exists {
				return nil, fmt.Errorf("%w: %s", ErrTxExists, txID)
			}
			s := &Saga{TxID: txID, Steps: make(map[string]*Step)}
			if err := fn(s); err != nil {
				return nil, err
			}
			if err := validateSagaMutation(nil, s); err != nil {
				return nil, err
			}
			out = *cloneSaga(s)
			return json.Marshal(s)
		}
		if !exists {
			return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
		}
		var s Saga
		if err := json.Unmarshal(cur, &s); err != nil {
			return nil, err
		}
		if s.Steps == nil {
			s.Steps = make(map[string]*Step)
		}
		before := cloneSaga(&s)
		if err := fn(&s); err != nil {
			return nil, err
		}
		if err := validateSagaMutation(before, &s); err != nil {
			return nil, err
		}
		out = *cloneSaga(&s)
		return json.Marshal(&s)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Coordinator) mutateLocal(txID string, createOnly bool, fn func(*Saga) error) (*Saga, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if createOnly {
		if _, exists := c.sagas[txID]; exists {
			return nil, fmt.Errorf("%w: %s", ErrTxExists, txID)
		}
		s := &Saga{TxID: txID, Steps: make(map[string]*Step)}
		if err := fn(s); err != nil {
			return nil, err
		}
		if err := validateSagaMutation(nil, s); err != nil {
			return nil, err
		}
		c.sagas[txID] = s
		if err := c.saveFileLocked(); err != nil {
			return nil, err
		}
		return cloneSaga(s), nil
	}
	current, ok := c.sagas[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	// Mutate a working copy so a failed or illegal mutation never leaks into memory.
	s := cloneSaga(current)
	if s.Steps == nil {
		s.Steps = make(map[string]*Step)
	}
	if err := fn(s); err != nil {
		return nil, err
	}
	if err := validateSagaMutation(current, s); err != nil {
		return nil, err
	}
	c.sagas[txID] = s
	if err := c.saveFileLocked(); err != nil {
		return nil, err
	}
	return cloneSaga(s), nil
}

func (c *Coordinator) saveFileLocked() error {
	if c.stateFile == "" {
		return nil
	}
	data, err := json.MarshalIndent(c.sagas, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(c.stateFile, data, 0o600)
}

func (c *Coordinator) appendSigned(s *Saga, eventType, actor, summary string, details map[string]any) error {
	if c.identity == nil {
		return nil
	}
	prevHash := ""
	if n := len(s.Events); n > 0 {
		prevHash = s.Events[n-1].EventHash
	}
	ev := proof.Event{
		Seq:               len(s.Events) + 1,
		RunID:             s.TxID,
		ActionName:        "saga:" + s.TxID,
		IdempotencyKey:    s.TxID,
		EventType:         eventType,
		TimestampUTC:      nowUTC(),
		Actor:             actor,
		Summary:           summary,
		Details:           details,
		PreviousEventHash: prevHash,
	}
	signed, err := c.identity.SignEvent(ev)
	if err != nil {
		return err
	}
	s.Events = append(s.Events, signed)
	return nil
}

// Begin starts a new multi-step saga transaction group.
func (c *Coordinator) Begin(ctx context.Context, txID string) (*Saga, error) {
	txID = strings.TrimSpace(txID)
	if txID == "" {
		return nil, errors.New("tx_id is required")
	}
	return c.mutateSaga(ctx, txID, true, func(s *Saga) error {
		now := nowUTC()
		s.State = StateOpen
		s.CreatedAt = now
		s.UpdatedAt = now
		return c.appendSigned(s, "saga_begun", "seigo-tx", fmt.Sprintf("Started saga %s", txID), nil)
	})
}

// AddStep registers a step and its explicit depends_on edges in an open saga.
func (c *Coordinator) AddStep(ctx context.Context, txID string, step Step) error {
	step.ID = strings.TrimSpace(step.ID)
	if step.ID == "" {
		return errors.New("step id is required")
	}
	c.mu.Lock()
	resolver := c.effectOf
	c.mu.Unlock()
	// Only what a caller declares about a step is taken from it. Execution
	// state (run, commit order, attempts, repair, outcome) is the
	// coordinator's own and starts empty.
	step = Step{
		ID: step.ID, Action: step.Action, DependsOn: step.DependsOn,
		CompensateAction: step.CompensateAction, CompensateInputs: step.CompensateInputs,
		Effect: step.Effect, Policy: step.Policy, OperationKey: strings.TrimSpace(step.OperationKey),
	}
	callerEffect := strings.ToLower(strings.TrimSpace(step.Effect))
	if resolver != nil {
		configuredEffect := strings.ToLower(strings.TrimSpace(resolver(step.Action)))
		if configuredEffect != "" {
			if callerEffect != "" && callerEffect != configuredEffect {
				return fmt.Errorf("%w: step %q caller effect %q conflicts with configured effect %q for action %q",
					ErrPivotOrdering, step.ID, callerEffect, configuredEffect, step.Action)
			}
			step.Effect = configuredEffect
		} else {
			step.Effect = callerEffect
		}
	} else {
		step.Effect = callerEffect
	}
	if err := step.Policy.validate(); err != nil {
		return fmt.Errorf("step %q: %w", step.ID, err)
	}
	if step.Effect == effectPivot && strings.TrimSpace(step.CompensateAction) != "" {
		return fmt.Errorf("%w: pivot step %q is irreversible and cannot declare compensate_action", ErrPivotOrdering, step.ID)
	}
	_, err := c.mutateSagaWithRuns(ctx, txID, func(s *Saga, runs store.RunView) error {
		if s.State != StateOpen {
			return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		}
		if runs != nil && step.OperationKey != "" {
			// The key can be that of an old run. The step holds it from here on.
			if _, err := runs.RunByKey(ctx, step.OperationKey); err != nil && !errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("the run of step %q: %w", step.ID, err)
			}
		}
		if _, dup := s.Steps[step.ID]; dup {
			return fmt.Errorf("duplicate step id %q in saga %s", step.ID, txID)
		}
		// RFC-002 §2.3 pivot ordering: once a pivot step is registered, every later
		// step must be retriable (no compensation, no second pivot), so a failure
		// after the pivot is resolved by forward recovery only.
		for _, prevID := range s.StepOrder {
			if prev := s.Steps[prevID]; prev != nil && prev.Effect == effectPivot {
				if step.Effect == effectPivot || step.Effect == effectCompensatable || strings.TrimSpace(step.CompensateAction) != "" {
					return fmt.Errorf("%w: step %q follows pivot step %q and must be retriable (no compensate_action, not compensatable or pivot)", ErrPivotOrdering, step.ID, prevID)
				}
			}
		}
		for _, dep := range step.DependsOn {
			if dep == step.ID {
				return fmt.Errorf("%w: step %q cannot depend on itself", ErrCycleDetected, step.ID)
			}
			if _, exists := s.Steps[dep]; !exists {
				return fmt.Errorf("%w: dependency %q not registered before %q", ErrStepNotFound, dep, step.ID)
			}
		}
		if step.OperationKey != "" {
			for id, other := range s.Steps {
				if other.OperationKey == step.OperationKey {
					return fmt.Errorf("%w: step %q has operation key %q too", ErrRunAlreadyBound, id, step.OperationKey)
				}
			}
		}
		if err := orderAroundPivot(s, &step); err != nil {
			return err
		}
		step.State = StepPending
		cp := step
		s.Steps[step.ID] = &cp
		s.StepOrder = append(s.StepOrder, step.ID)
		if hasCycle(s) {
			delete(s.Steps, step.ID)
			s.StepOrder = s.StepOrder[:len(s.StepOrder)-1]
			return ErrCycleDetected
		}
		s.UpdatedAt = nowUTC()
		return nil
	})
	return err
}

// orderAroundPivot turns the order of registration into edges, so that the
// steps also run in it: every step with an effect comes before the pivot or
// after it. Before it, each must have an inverse; otherwise a pivot that fails
// leaves a saga that can go neither back nor forward.
func orderAroundPivot(s *Saga, step *Step) error {
	if step.Effect == effectReadOnly {
		return nil
	}
	deps := slices.Clone(step.DependsOn)
	for _, id := range s.StepOrder {
		prev := s.Steps[id]
		switch {
		case prev == nil || prev.Effect == effectReadOnly:
			continue
		case prev.Effect == effectPivot:
		case step.Effect != effectPivot:
			continue
		case strings.TrimSpace(prev.CompensateAction) == "":
			return fmt.Errorf("%w: step %q comes before pivot step %q and has no compensate_action; add one, register it after the pivot, or declare it read_only", ErrPivotOrdering, id, step.ID)
		}
		if !slices.Contains(deps, id) {
			deps = append(deps, id)
		}
	}
	step.DependsOn = deps
	return nil
}

// CommitStep marks a PENDING step COMMITTED after verifying all depends_on steps
// are COMMITTED, preventing duplicate recommits, and validating runID (required,
// committed/successful state, and matching action) when backed by store.Backend.
// A run backs at most one step over all sagas (ErrRunAlreadyBound).
func (c *Coordinator) CommitStep(ctx context.Context, txID, stepID, runID string) error {
	runID = strings.TrimSpace(runID)
	var validatedRun *store.RunRecord
	if c.be != nil {
		if runID == "" {
			return errors.New("run_id is required when saga coordinator is backed by store.Backend")
		}
		var err error
		if validatedRun, err = committedRun(ctx, c.be.GetRunByID, runID); err != nil {
			return err
		}
	}
	check := func(s *Saga) error {
		if s.State != StateOpen {
			return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		}
		st, ok := s.Steps[stepID]
		if !ok {
			return fmt.Errorf("%w: %s", ErrStepNotFound, stepID)
		}
		if validatedRun != nil && strings.TrimSpace(st.Action) != "" && validatedRun.ActionName != st.Action {
			return fmt.Errorf("run_id %q action %q does not match step %q action %q", runID, validatedRun.ActionName, stepID, st.Action)
		}
		if st.State == StepCommitted {
			return fmt.Errorf("%w: step %q in saga %s", ErrStepAlreadyCommitted, stepID, txID)
		}
		if st.State != StepPending {
			// A failed, compensating or compensated step never commits: its
			// effect is absent, or is being or has been undone.
			return fmt.Errorf("%w: step %q in saga %s is %s and cannot commit", ErrIllegalSagaTransition, stepID, txID, st.State)
		}
		for _, dep := range st.DependsOn {
			if s.Steps[dep].State != StepCommitted {
				return fmt.Errorf("%w: step %q requires %q (state=%s)", ErrDependencyUnmet, stepID, dep, s.Steps[dep].State)
			}
		}
		return nil
	}
	if c.be != nil {
		// The binding is durable before the step commits. A crash in between
		// leaves a binding that only this same step can use: nothing can be
		// undone twice. The step is checked first, so that a call that could
		// not commit does not use up the run.
		s, err := c.Get(ctx, txID)
		if err != nil {
			return err
		}
		if err := check(s); err != nil {
			return err
		}
		if err := c.bindRun(ctx, runID, txID, stepID); err != nil {
			return err
		}
	}
	_, err := c.mutateSagaWithRuns(ctx, txID, func(s *Saga, runs store.RunView) error {
		if runs != nil {
			// Once more, in the transaction of the reference: the run can have been
			// pruned since. From here on it cannot.
			var err error
			if validatedRun, err = committedRun(ctx, runs.RunByID, runID); err != nil {
				return err
			}
		}
		if err := check(s); err != nil {
			return err
		}
		if err := s.Steps[stepID].admits(runID, validatedRun); err != nil {
			return err
		}
		if c.be == nil && runID != "" {
			for _, other := range c.sagas { // under c.mu
				for _, st := range other.Steps {
					if st.RunID == runID && (other.TxID != txID || st.ID != stepID) {
						return fmt.Errorf("%w: run %q, step %q of saga %s", ErrRunAlreadyBound, runID, st.ID, other.TxID)
					}
				}
			}
		}
		st := s.Steps[stepID]
		s.CommitSeq++
		st.State = StepCommitted
		st.RunID = runID
		st.CommitSeq = s.CommitSeq
		s.UpdatedAt = nowUTC()
		return c.appendSigned(s, "saga_step_committed", "seigo-tx",
			fmt.Sprintf("Committed step %s (action=%s, run=%s)", st.ID, st.Action, runID),
			map[string]any{"step_id": st.ID, "action": st.Action, "run_id": runID, "depends_on": st.DependsOn},
		)
	})
	return err
}

// committedRun returns a run that is evidence of an effect.
func committedRun(ctx context.Context, byID readRun, runID string) (*store.RunRecord, error) {
	rec, err := byID(ctx, runID)
	if err != nil {
		return nil, fmt.Errorf("validate run_id %q: %w", runID, err)
	}
	switch rec.State {
	case "REPORTED_SUCCESS", "VERIFIED", "RECONCILED":
		// Fail closed: a RECONCILED run without an explicit succeeded
		// disposition is never evidence that the step's effect happened.
		if rec.State == "RECONCILED" && rec.ReconciliationDisposition != "succeeded" {
			return nil, fmt.Errorf("run_id %q reconciled with non-succeeded disposition %q", runID, rec.ReconciliationDisposition)
		}
	default:
		return nil, fmt.Errorf("run_id %q is in non-committed state %q", runID, rec.State)
	}
	return rec, nil
}

// CommitTx finalizes an OPEN saga once all registered steps are COMMITTED.
func (c *Coordinator) CommitTx(ctx context.Context, txID string) error {
	_, err := c.mutateSaga(ctx, txID, false, func(s *Saga) error {
		if s.State != StateOpen {
			return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		}
		if s.Repair != nil {
			return fmt.Errorf("%w: repair of step %q in progress", ErrRepairInProgress, s.Repair.FailedStep)
		}
		for _, id := range s.StepOrder {
			st := s.Steps[id]
			if st.State == StepCommitted && !st.Repaired {
				continue
			}
			if st.Repaired && (st.State == StepFailed || st.State == StepCompensated || st.State == StepCommitted) {
				continue // resolved by minimal-region repair
			}
			return fmt.Errorf("%w: step %q is %s", ErrDependencyUnmet, id, st.State)
		}
		s.State = StateCommitted
		s.UpdatedAt = nowUTC()
		return c.appendSigned(s, "saga_committed", "seigo-tx", fmt.Sprintf("Committed saga %s (%d steps)", txID, len(s.StepOrder)), nil)
	})
	return err
}

// FailStepAndCompensate executes crash-safe, resumable Dependency-Closed Compensation (DCC):
//   - Fails closed if execFn is nil or any committed step lacks a CompensateAction.
//   - Persists each step transition BEFORE and AFTER external execution without
//     holding any global mutex across network/command calls.
//   - Transitions timed-out or interrupted compensations to COMPENSATION_UNCERTAIN
//     and halts upstream compensation so dependent state is never orphaned.
//   - Never calls execFn again for a step whose earlier attempt has no known
//     outcome, unless WithIdempotentCompensate is given: the step stays
//     COMPENSATION_UNCERTAIN and compensation halts there.
//   - Records an outcome only while its owner and attempt are still current
//     (ErrStaleCompletion otherwise).
func (c *Coordinator) FailStepAndCompensate(ctx context.Context, txID, failedStepID, reason string, execFn CompensateFunc, opts ...CompensateOption) (*CompensationReport, error) {
	if execFn == nil {
		return nil, ErrNilCompensateExecutor
	}
	var cfg compensateConfig
	for _, o := range opts {
		o(&cfg)
	}

	compOwner := fmt.Sprintf("comp-%d-%d", os.Getpid(), time.Now().UTC().UnixNano())
	var order, unlinked []string
	_, err := c.mutateSagaByRuns(ctx, txID, func(s *Saga, facts RunFacts) error {
		switch s.State {
		case StateOpen, StateCompensationUncertain, StateAborted:
			// Allowed to start or resume compensation.
		case StateCompensating:
			if s.CompOwner != "" && s.CompLeaseExpiresAt != "" {
				if exp, parseErr := time.Parse(time.RFC3339Nano, s.CompLeaseExpiresAt); parseErr == nil && time.Now().UTC().Before(exp) {
					return fmt.Errorf("%w: %s held by %s", ErrCompensationInProgress, txID, s.CompOwner)
				}
			}
		default:
			return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		}
		if s.Repair != nil && s.Repair.leaseHeld(time.Now().UTC()) {
			return fmt.Errorf("%w: held by %s", ErrRepairInProgress, s.Repair.Owner)
		}
		for _, id := range s.StepOrder {
			if err := blocked(s, id, facts); err != nil {
				return err
			}
		}
		if err := s.beingResolved(s.StepOrder); err != nil {
			return err
		}
		if err := facts.pivotKnown(s, failedStepID); err != nil {
			return err
		}
		unlinked = facts.unlinked(s, s.StepOrder)
		var oErr error
		order, oErr = reverseTopoCommitted(s)
		if oErr != nil {
			return oErr
		}
		for _, stepID := range order {
			if strings.TrimSpace(s.Steps[stepID].CompensateAction) == "" {
				return fmt.Errorf("%w: step %q in saga %s", ErrMissingCompensateAction, stepID, txID)
			}
		}
		if failedStepID != "" {
			// RFC-001: only a PENDING step may be marked FAILED. A committed or
			// compensating step keeps its state so it is compensated (or stays
			// COMPENSATION_UNCERTAIN) instead of silently losing its history.
			if st, exists := s.Steps[failedStepID]; exists {
				if st.State == StepPending {
					st.State = StepFailed
				}
				st.ErrorSummary = reason
			}
		}
		s.State = StateCompensating
		s.Repair = nil // whole-saga compensation supersedes an abandoned repair
		s.CompOwner = compOwner
		s.CompLeaseExpiresAt = time.Now().UTC().Add(defaultCompStepTimeout + 15*time.Second).Format(time.RFC3339Nano)
		s.UpdatedAt = nowUTC()
		return c.appendSigned(s, "saga_compensation_started", "seigo-tx",
			fmt.Sprintf("Starting Dependency-Closed Compensation for %s (failed=%s: %s)", txID, failedStepID, reason),
			map[string]any{"failed_step_id": failedStepID, "reason": reason, "unlinked_steps": unlinked},
		)
	})
	if err != nil {
		return nil, err
	}

	report := &CompensationReport{
		TxID:         txID,
		FailedStepID: failedStepID,
		Unlinked:     unlinked,
	}

	allOK := true
	uncertain := false

	for _, stepID := range order {
		var (
			stepSnapshot Step
			stepOrphans  int
			held         bool
		)
		// 1. Durably persist COMPENSATING + attempt ID BEFORE external execution (no lock held during execFn!).
		_, err := c.persist(ctx, txID, func(s *Saga) error {
			if s.CompOwner != compOwner {
				return fmt.Errorf("%w: ownership lost on %s", ErrCompensationInProgress, txID)
			}
			st := s.Steps[stepID]
			if st.Resolving != nil {
				return st.Resolving.pending(st.ID)
			}
			held = !cfg.idempotent && unresolved(st)
			if held {
				return c.holdUnresolved(s, st)
			}
			localOrphans := 0
			for _, other := range s.Steps {
				if (other.State == StepCommitted || other.State == StepCompensating || other.State == StepCompensationUncertain || other.State == StepCompensationFailed) &&
					containsStr(other.DependsOn, st.ID) {
					localOrphans++
				}
			}
			stepOrphans = localOrphans
			st.CompAttempt++
			st.CompAttemptID = fmt.Sprintf("comp:%s:%s:%d", txID, st.ID, st.CompAttempt)
			st.State = StepCompensating
			s.CompLeaseExpiresAt = time.Now().UTC().Add(defaultCompStepTimeout + 15*time.Second).Format(time.RFC3339Nano)
			s.UpdatedAt = nowUTC()
			stepSnapshot = *st
			return nil
		})
		if err != nil {
			return report, err
		}
		if held {
			allOK, uncertain = false, true
			break
		}
		report.OrphanedDependents += stepOrphans

		// 2. Execute inverse action OUTSIDE any mutex with bounded timeout.
		stepCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			stepCtx, cancel = context.WithTimeout(ctx, defaultCompStepTimeout)
		}
		compErr := execFn(stepCtx, stepSnapshot)
		if cancel != nil {
			cancel()
		}

		// 3. Durably persist post-execution outcome.
		if compErr != nil {
			allOK = false
			isUncertain := !notApplied(compErr)
			if isUncertain {
				uncertain = true
			}
			if _, persistErr := c.persist(ctx, txID, func(s *Saga) error {
				st := s.Steps[stepID]
				if err := checkCurrentAttempt(st, s.CompOwner, compOwner, stepSnapshot.CompAttemptID); err != nil {
					return err
				}
				if isUncertain {
					st.State = StepCompensationUncertain
				} else {
					st.State = StepCompensationFailed
				}
				st.ErrorSummary = compErr.Error()
				s.UpdatedAt = nowUTC()
				return c.appendSigned(s, "saga_step_compensation_failed", "seigo-tx",
					fmt.Sprintf("Compensation %s for step %s: %v", st.State, st.ID, compErr),
					map[string]any{"step_id": st.ID, "attempt_id": st.CompAttemptID, "compensate_action": st.CompensateAction, "error": compErr.Error()},
				)
			}); persistErr != nil {
				return report, fmt.Errorf("persist compensation failure for step %s: %w", stepID, persistErr)
			}
			// Halt upstream compensation so dependent state is never orphaned!
			break
		}

		_, err = c.persist(ctx, txID, func(s *Saga) error {
			st := s.Steps[stepID]
			if err := checkCurrentAttempt(st, s.CompOwner, compOwner, stepSnapshot.CompAttemptID); err != nil {
				return err
			}
			st.State = StepCompensated
			s.UpdatedAt = nowUTC()
			return c.appendSigned(s, "saga_step_compensated", "seigo-tx",
				fmt.Sprintf("Compensated step %s via %s", st.ID, st.CompensateAction),
				map[string]any{"step_id": st.ID, "attempt_id": st.CompAttemptID, "compensate_action": st.CompensateAction},
			)
		})
		if err != nil {
			return report, err
		}
		report.CompensatedOrder = append(report.CompensatedOrder, stepID)
	}

	finalSaga, err := c.persist(ctx, txID, func(s *Saga) error {
		if s.CompOwner != compOwner {
			return fmt.Errorf("%w: saga %s is no longer owned by %s", ErrStaleCompletion, txID, compOwner)
		}
		s.CompOwner = ""
		s.CompLeaseExpiresAt = ""
		switch {
		case allOK:
			s.State = StateCompensated
			if err := c.appendSigned(s, "saga_compensated", "seigo-tx",
				fmt.Sprintf("Saga %s fully compensated (%d steps in reverse topological order)", txID, len(report.CompensatedOrder)),
				map[string]any{"order": report.CompensatedOrder},
			); err != nil {
				return err
			}
		case uncertain:
			s.State = StateCompensationUncertain
		default:
			s.State = StateAborted
		}
		s.UpdatedAt = nowUTC()
		return nil
	})
	if err != nil {
		return report, err
	}
	report.FinalState = finalSaga.State
	return report, nil
}

// Get returns a snapshot of a saga by txID.
func (c *Coordinator) Get(ctx context.Context, txID string) (*Saga, error) {
	if c.be != nil {
		cur, exists, err := c.be.GetKV(ctx, kvNamespace, txID)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
		}
		var s Saga
		if err := json.Unmarshal(cur, &s); err != nil {
			return nil, err
		}
		return &s, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	return cloneSaga(s), nil
}

// List returns all sagas sorted by txID.
func (c *Coordinator) List(ctx context.Context) ([]*Saga, error) {
	return c.ListFiltered(ctx, nil)
}

// ListFiltered returns all sagas whose txID matches accept (or all sagas when
// accept is nil), sorted by txID. Rows rejected by accept are not decoded, so
// a corrupt record outside the caller's scope does not fail the caller's list.
func (c *Coordinator) ListFiltered(ctx context.Context, accept func(txID string) bool) ([]*Saga, error) {
	if c.be != nil {
		all, err := c.be.ListKV(ctx, kvNamespace)
		if err != nil {
			return nil, fmt.Errorf("list sagas: %w", err)
		}
		ids := make([]string, 0, len(all))
		for id := range all {
			if accept != nil && !accept(id) {
				continue
			}
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out := make([]*Saga, 0, len(ids))
		for _, id := range ids {
			var s Saga
			if err := json.Unmarshal(all[id], &s); err != nil {
				return nil, fmt.Errorf("decode saga %q: %w", id, err)
			}
			out = append(out, &s)
		}
		return out, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.sagas))
	for id := range c.sagas {
		if accept != nil && !accept(id) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*Saga, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneSaga(c.sagas[id]))
	}
	return out, nil
}

// VerifyProof verifies the Ed25519 hash-chained event log of a saga offline.
func (c *Coordinator) VerifyProof(ctx context.Context, txID string) (*proof.VerifyResult, error) {
	s, err := c.Get(ctx, txID)
	if err != nil {
		return nil, err
	}
	if c.identity == nil || len(s.Events) == 0 {
		return nil, errors.New("saga has no signed events")
	}
	bundle := proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		GeneratedAt:   nowUTC(),
		Run: proof.RunSummary{
			RunID:          s.TxID,
			ActionName:     "saga:" + s.TxID,
			IdempotencyKey: s.TxID,
			State:          s.State,
			CreatedAt:      s.CreatedAt,
			UpdatedAt:      s.UpdatedAt,
		},
		KeyID:        c.identity.KeyID,
		PublicKeyPEM: c.identity.PublicPEM,
		RootHash:     s.Events[len(s.Events)-1].EventHash,
		Events:       s.Events,
	}
	return proof.VerifyBundle(bundle)
}

func reverseTopoCommitted(s *Saga) ([]string, error) {
	committed := make(map[string]*Step)
	for id, st := range s.Steps {
		if st.State == StepCommitted || st.State == StepCompensating || st.State == StepCompensationUncertain || st.State == StepCompensationFailed {
			committed[id] = st
		}
	}
	if len(committed) == 0 {
		return nil, nil
	}

	inDegree := make(map[string]int, len(committed))
	revAdj := make(map[string][]string, len(committed))
	for id := range committed {
		inDegree[id] = 0
	}
	for id, st := range committed {
		for _, dep := range st.DependsOn {
			if _, ok := committed[dep]; ok {
				revAdj[id] = append(revAdj[id], dep)
				inDegree[dep]++
			}
		}
	}

	var ready []string
	for id, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, id)
		}
	}
	sortByReverseCommitSeq := func(ids []string) {
		sort.Slice(ids, func(i, j int) bool {
			ci, cj := committed[ids[i]].CommitSeq, committed[ids[j]].CommitSeq
			if ci != cj {
				return ci > cj
			}
			return ids[i] > ids[j]
		})
	}
	sortByReverseCommitSeq(ready)

	var order []string
	for len(ready) > 0 {
		curr := ready[0]
		ready = ready[1:]
		order = append(order, curr)
		for _, dep := range revAdj[curr] {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
			}
		}
		sortByReverseCommitSeq(ready)
	}
	if len(order) != len(committed) {
		return nil, ErrCycleDetected
	}
	return order, nil
}

func hasCycle(s *Saga) bool {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	color := make(map[string]int, len(s.Steps))
	var dfs func(string) bool
	dfs = func(u string) bool {
		color[u] = visiting
		for _, dep := range s.Steps[u].DependsOn {
			if color[dep] == visiting {
				return true
			}
			if color[dep] == unvisited && dfs(dep) {
				return true
			}
		}
		color[u] = visited
		return false
	}
	for id := range s.Steps {
		if color[id] == unvisited && dfs(id) {
			return true
		}
	}
	return false
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func cloneSaga(s *Saga) *Saga {
	b, _ := json.Marshal(s)
	var cp Saga
	_ = json.Unmarshal(b, &cp)
	return &cp
}

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}
