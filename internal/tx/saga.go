package tx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// Saga lifecycle states.
const (
	StateOpen         = "OPEN"
	StateCommitted    = "COMMITTED"
	StateCompensating = "COMPENSATING"
	StateCompensated  = "COMPENSATED"
	StateAborted      = "ABORTED"
)

// Step lifecycle states.
const (
	StepPending            = "PENDING"
	StepCommitted          = "COMMITTED"
	StepFailed             = "FAILED"
	StepCompensated        = "COMPENSATED"
	StepCompensationFailed = "COMPENSATION_FAILED"
)

var (
	ErrTxExists        = errors.New("transaction already exists")
	ErrTxNotFound      = errors.New("transaction not found")
	ErrTxClosed        = errors.New("transaction is not open")
	ErrStepNotFound    = errors.New("step not found")
	ErrDependencyUnmet         = errors.New("step dependency is not committed")
	ErrCycleDetected           = errors.New("dependency cycle detected in saga DAG")
	ErrNilCompensateExecutor   = errors.New("compensation executor is required (refusing to sign unexecuted compensation)")
	ErrMissingCompensateAction = errors.New("step has no registered compensate_action")
)

// Step represents one action node in a multi-step saga DAG.
type Step struct {
	ID               string            `json:"id"`
	RunID            string            `json:"run_id,omitempty"`
	Action           string            `json:"action"`
	DependsOn        []string          `json:"depends_on,omitempty"`
	CompensateAction string            `json:"compensate_action,omitempty"`
	CompensateInputs map[string]string `json:"compensate_inputs,omitempty"`
	State            string            `json:"state"`
	CommitSeq        int               `json:"commit_seq,omitempty"`
	ErrorSummary     string            `json:"error_summary,omitempty"`
}

// Saga is a durable multi-step transaction group with an Ed25519 hash-chained event log.
type Saga struct {
	TxID      string           `json:"tx_id"`
	State     string           `json:"state"`
	Steps     map[string]*Step `json:"steps"`
	StepOrder []string         `json:"step_order"`
	CommitSeq int              `json:"commit_seq"`
	Events    []proof.Event    `json:"events"`
	CreatedAt string           `json:"created_at"`
	UpdatedAt string           `json:"updated_at"`
}

// CompensationReport summarizes a Dependency-Closed Compensation (DCC) execution.
type CompensationReport struct {
	TxID               string   `json:"tx_id"`
	FailedStepID       string   `json:"failed_step_id"`
	CompensatedOrder   []string `json:"compensated_order"`
	FinalState         string   `json:"final_state"`
	OrphanedDependents int      `json:"orphaned_dependents"`
}

// CompensateFunc executes the inverse action for a committed step during DCC.
type CompensateFunc func(ctx context.Context, step Step) error

// Coordinator manages multi-step sagas with optional file persistence and Ed25519 signing.
type Coordinator struct {
	mu        sync.Mutex
	sagas     map[string]*Saga
	identity  *proof.Identity
	stateFile string
}

// NewCoordinator creates a saga coordinator. If stateDir != "", sagas are persisted
// atomically to <stateDir>/sagas.json across CLI/server invocations.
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
		if data, err := os.ReadFile(c.stateFile); err == nil && len(data) > 0 {
			_ = json.Unmarshal(data, &c.sagas)
		}
	}
	return c, nil
}

func (c *Coordinator) saveLocked() error {
	if c.stateFile == "" {
		return nil
	}
	data, err := json.MarshalIndent(c.sagas, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.stateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.stateFile)
}

func (c *Coordinator) appendSignedLocked(s *Saga, eventType, actor, summary string, details map[string]any) error {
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
func (c *Coordinator) Begin(txID string) (*Saga, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	txID = strings.TrimSpace(txID)
	if txID == "" {
		return nil, errors.New("tx_id is required")
	}
	if _, exists := c.sagas[txID]; exists {
		return nil, fmt.Errorf("%w: %s", ErrTxExists, txID)
	}
	now := nowUTC()
	s := &Saga{
		TxID:      txID,
		State:     StateOpen,
		Steps:     make(map[string]*Step),
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := c.appendSignedLocked(s, "saga_begun", "seigo-tx", fmt.Sprintf("Started saga %s", txID), nil); err != nil {
		return nil, err
	}
	c.sagas[txID] = s
	if err := c.saveLocked(); err != nil {
		return nil, err
	}
	return cloneSaga(s), nil
}

// AddStep registers a step and its explicit depends_on edges in an open saga.
func (c *Coordinator) AddStep(txID string, step Step) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	if s.State != StateOpen {
		return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
	}
	step.ID = strings.TrimSpace(step.ID)
	if step.ID == "" {
		return errors.New("step id is required")
	}
	if _, dup := s.Steps[step.ID]; dup {
		return fmt.Errorf("duplicate step id %q in saga %s", step.ID, txID)
	}
	for _, dep := range step.DependsOn {
		if dep == step.ID {
			return fmt.Errorf("%w: step %q cannot depend on itself", ErrCycleDetected, step.ID)
		}
		if _, exists := s.Steps[dep]; !exists {
			return fmt.Errorf("%w: dependency %q not registered before %q", ErrStepNotFound, dep, step.ID)
		}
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
	return c.saveLocked()
}

// CommitStep marks a step COMMITTED after verifying all its depends_on steps are COMMITTED.
func (c *Coordinator) CommitStep(txID, stepID, runID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	if s.State != StateOpen {
		return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
	}
	st, ok := s.Steps[stepID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrStepNotFound, stepID)
	}
	for _, dep := range st.DependsOn {
		if s.Steps[dep].State != StepCommitted {
			return fmt.Errorf("%w: step %q requires %q (state=%s)", ErrDependencyUnmet, stepID, dep, s.Steps[dep].State)
		}
	}
	s.CommitSeq++
	st.State = StepCommitted
	st.RunID = runID
	st.CommitSeq = s.CommitSeq
	s.UpdatedAt = nowUTC()
	if err := c.appendSignedLocked(s, "saga_step_committed", "seigo-tx",
		fmt.Sprintf("Committed step %s (action=%s, run=%s)", st.ID, st.Action, runID),
		map[string]any{"step_id": st.ID, "action": st.Action, "run_id": runID, "depends_on": st.DependsOn},
	); err != nil {
		return err
	}
	return c.saveLocked()
}

// CommitTx finalizes an OPEN saga once all registered steps are COMMITTED.
func (c *Coordinator) CommitTx(txID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	if s.State != StateOpen {
		return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
	}
	for _, id := range s.StepOrder {
		if s.Steps[id].State != StepCommitted {
			return fmt.Errorf("%w: step %q is %s", ErrDependencyUnmet, id, s.Steps[id].State)
		}
	}
	s.State = StateCommitted
	s.UpdatedAt = nowUTC()
	if err := c.appendSignedLocked(s, "saga_committed", "seigo-tx", fmt.Sprintf("Committed saga %s (%d steps)", txID, len(s.StepOrder)), nil); err != nil {
		return err
	}
	return c.saveLocked()
}

// FailStepAndCompensate executes Dependency-Closed Compensation (DCC):
// it computes the exact reverse topological order over all COMMITTED steps
// (guaranteeing dependents are always compensated before their dependencies)
// and executes each step's inverse compensation with signed Ed25519 proof events.
//
// Fail-closed: execFn MUST be non-nil and every committed step MUST declare a
// non-empty CompensateAction; Seigo never signs proof of unexecuted compensations.
func (c *Coordinator) FailStepAndCompensate(ctx context.Context, txID, failedStepID, reason string, execFn CompensateFunc) (*CompensationReport, error) {
	if execFn == nil {
		return nil, ErrNilCompensateExecutor
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	s, ok := c.sagas[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	if s.State != StateOpen && s.State != StateCompensating {
		return nil, fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
	}

	order, err := reverseTopoCommitted(s)
	if err != nil {
		return nil, err
	}
	for _, stepID := range order {
		if strings.TrimSpace(s.Steps[stepID].CompensateAction) == "" {
			return nil, fmt.Errorf("%w: step %q in saga %s", ErrMissingCompensateAction, stepID, txID)
		}
	}

	if failedStepID != "" {
		if st, exists := s.Steps[failedStepID]; exists {
			st.State = StepFailed
			st.ErrorSummary = reason
		}
	}
	s.State = StateCompensating
	s.UpdatedAt = nowUTC()
	if err := c.appendSignedLocked(s, "saga_compensation_started", "seigo-tx",
		fmt.Sprintf("Starting Dependency-Closed Compensation for %s (failed=%s: %s)", txID, failedStepID, reason),
		map[string]any{"failed_step_id": failedStepID, "reason": reason},
	); err != nil {
		return nil, err
	}

	report := &CompensationReport{
		TxID:         txID,
		FailedStepID: failedStepID,
	}

	allOK := true
	for _, stepID := range order {
		st := s.Steps[stepID]
		// Invariant check: no dependent of st may still be COMMITTED.
		for _, other := range s.Steps {
			if other.State == StepCommitted && containsStr(other.DependsOn, st.ID) {
				report.OrphanedDependents++
			}
		}

		compErr := execFn(ctx, *st)
		if compErr != nil {
			allOK = false
			st.State = StepCompensationFailed
			st.ErrorSummary = compErr.Error()
			_ = c.appendSignedLocked(s, "saga_step_compensation_failed", "seigo-tx",
				fmt.Sprintf("Compensation failed for step %s: %v", st.ID, compErr),
				map[string]any{"step_id": st.ID, "compensate_action": st.CompensateAction, "error": compErr.Error()},
			)
			// Stop compensating upstream dependencies to prevent orphaning this failed dependent!
			break
		}

		st.State = StepCompensated
		report.CompensatedOrder = append(report.CompensatedOrder, st.ID)
		if err := c.appendSignedLocked(s, "saga_step_compensated", "seigo-tx",
			fmt.Sprintf("Compensated step %s via %s", st.ID, st.CompensateAction),
			map[string]any{"step_id": st.ID, "compensate_action": st.CompensateAction},
		); err != nil {
			return report, err
		}
	}

	if allOK {
		s.State = StateCompensated
		_ = c.appendSignedLocked(s, "saga_compensated", "seigo-tx",
			fmt.Sprintf("Saga %s fully compensated (%d steps in reverse topological order)", txID, len(report.CompensatedOrder)),
			map[string]any{"order": report.CompensatedOrder},
		)
	} else {
		s.State = StateAborted
	}
	report.FinalState = s.State
	s.UpdatedAt = nowUTC()
	if err := c.saveLocked(); err != nil {
		return report, err
	}
	return report, nil
}

// Get returns a snapshot of a saga by txID.
func (c *Coordinator) Get(txID string) (*Saga, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
	}
	return cloneSaga(s), nil
}

// List returns all sagas sorted by txID.
func (c *Coordinator) List() []*Saga {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.sagas))
	for id := range c.sagas {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]*Saga, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneSaga(c.sagas[id]))
	}
	return out
}

// VerifyProof verifies the Ed25519 hash-chained event log of a saga offline.
func (c *Coordinator) VerifyProof(txID string) (*proof.VerifyResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sagas[txID]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrTxNotFound, txID)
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

// reverseTopoCommitted returns all COMMITTED steps in exact reverse topological order:
// if B depends_on A, then B ALWAYS appears before A.
func reverseTopoCommitted(s *Saga) ([]string, error) {
	committed := make(map[string]*Step)
	for id, st := range s.Steps {
		if st.State == StepCommitted {
			committed[id] = st
		}
	}
	if len(committed) == 0 {
		return nil, nil
	}

	// Build reverse-edge in-degree: for each committed B depending on committed A,
	// add edge B -> A (B must be compensated before A), so inDegree[A]++.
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

	// Ready set: committed steps with no remaining committed dependents.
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
