package tx

// Minimal-region saga repair (v0.8 Phase B item 4).
//
// FailStepAndCompensate is backward recovery of the whole saga. RepairStep
// is localized: when step F fails it first retries F under F's policy; if
// F stays failed, only the affected region -- F and the steps that
// transitively depend on it -- is repaired, and every other step keeps its
// state. Committed region steps are compensated in reverse topological
// order (dependents before what they depend on); region steps that never
// ran are closed as FAILED; a step whose policy says "retain" keeps its
// effect, which needs RepairOptions.AcceptOrphans when a step it depends on is
// undone. A step whose run may still act, or that a pivot was built on, stops
// the repair before anything changes (runs.go).
//
// The repair is deterministic: PlanRepair is a pure function of the saga's
// recorded state, the plan is persisted (and signed) before any inverse
// action runs, and a resumed repair continues the persisted plan instead of
// recomputing it. Each step is persisted COMPENSATING before its inverse
// runs and COMPENSATED/UNCERTAIN/FAILED after, as in FailStepAndCompensate.
// The outcome is written only while the attempt and the repair lease are
// still the ones it started under, and an attempt whose outcome is unknown is
// not repeated unless the executor is declared idempotent.
//
// The approach is inspired by localized repair in long-running agent
// workflows; it is Seigo's own deterministic formulation, with no model
// calls: the region, the order and every decision are computed from the
// DAG and the step policies alone.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Repair policy values for StepPolicy.Compensate.
const (
	CompensateRequired = "required" // default: a committed region step must be compensated
	CompensateRetain   = "retain"   // keep the step's effect when its region is repaired
)

const (
	maxStepRetries   = 10
	maxStepTimeout   = 10 * time.Minute
	repairLeaseExtra = 15 * time.Second
)

var (
	// ErrRepairInProgress: another owner holds the saga's repair lease, or a
	// different step's repair is still in progress.
	ErrRepairInProgress = errors.New("saga repair is in progress")
	// ErrInvalidPolicy: a step policy is out of range.
	ErrInvalidPolicy = errors.New("invalid step policy")
	// ErrRetainedDependent: the plan would undo a step that a retained step
	// depends on, and nobody accepted that.
	ErrRetainedDependent = errors.New("a retained step depends on a step that would be compensated")
)

// StepPolicy is the per-step repair policy.
type StepPolicy struct {
	// Retry is how many times RepairStep re-executes the failed step
	// forward before repairing its region.
	Retry int `json:"retry,omitempty"`
	// TimeoutMS bounds each forward retry and each inverse action (0 =
	// the default, 30s).
	TimeoutMS int64 `json:"timeout_ms,omitempty"`
	// Compensate is "required" (default) or "retain".
	Compensate string `json:"compensate,omitempty"`
}

func (p *StepPolicy) validate() error {
	if p == nil {
		return nil
	}
	if p.Retry < 0 || p.Retry > maxStepRetries {
		return fmt.Errorf("%w: retry %d outside 0..%d", ErrInvalidPolicy, p.Retry, maxStepRetries)
	}
	if p.TimeoutMS < 0 || time.Duration(p.TimeoutMS)*time.Millisecond > maxStepTimeout {
		return fmt.Errorf("%w: timeout_ms %d outside 0..%d", ErrInvalidPolicy, p.TimeoutMS, maxStepTimeout.Milliseconds())
	}
	switch p.Compensate {
	case "", CompensateRequired, CompensateRetain:
	default:
		return fmt.Errorf("%w: compensate %q (want %q or %q)", ErrInvalidPolicy, p.Compensate, CompensateRequired, CompensateRetain)
	}
	return nil
}

func (p *StepPolicy) retries() int {
	if p == nil {
		return 0
	}
	return p.Retry
}

func (p *StepPolicy) timeout() time.Duration {
	if p == nil || p.TimeoutMS == 0 {
		return defaultCompStepTimeout
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

func (p *StepPolicy) retain() bool { return p != nil && p.Compensate == CompensateRetain }

// RepairPlan is the deterministic plan of one minimal-region repair.
type RepairPlan struct {
	FailedStep string `json:"failed_step"`
	Reason     string `json:"reason,omitempty"`
	// Region is the failed step and its transitive dependents, sorted.
	Region []string `json:"region"`
	// Compensate lists committed region steps in reverse topological order.
	Compensate []string `json:"compensate"`
	// Close lists region steps that never committed (closed as FAILED).
	Close []string `json:"close,omitempty"`
	// Retain lists committed region steps kept by policy.
	Retain []string `json:"retain,omitempty"`
	// Untouched lists every step outside the region, sorted.
	Untouched []string `json:"untouched,omitempty"`
	// Orphans lists retained steps that depend on a step in Compensate. Such a
	// plan runs only with RepairOptions.AcceptOrphans.
	Orphans []string `json:"orphans,omitempty"`
	// Unlinked lists region steps that never committed and have no known run.
	Unlinked []string `json:"unlinked_steps,omitempty"`

	Owner          string `json:"owner,omitempty"`
	LeaseExpiresAt string `json:"lease_expires_at,omitempty"`
}

func (p *RepairPlan) leaseHeld(now time.Time) bool {
	exp, err := time.Parse(time.RFC3339Nano, p.LeaseExpiresAt)
	return p.Owner != "" && err == nil && now.Before(exp)
}

// RetryFunc re-executes step forward (attempt counts from 1) and returns
// the run that committed it.
type RetryFunc func(ctx context.Context, step Step, attempt int) (runID string, err error)

// RepairOptions configures RepairStep. Compensate is required; Retry may be
// nil (no forward retry). Owner identifies the repairing process; a resumed
// repair by the same owner may take over its own lease.
type RepairOptions struct {
	Retry      RetryFunc
	Compensate CompensateFunc
	Owner      string
	// Actor is who asked for the repair, recorded in the signed plan and
	// resume events (default "seigo-tx").
	Actor string
	// IdempotentCompensate declares that Compensate applies a step's inverse
	// at most once however often it is called for that step. Without it, a
	// resumed repair never calls Compensate again for a step left
	// COMPENSATING or COMPENSATION_UNCERTAIN: the step stays
	// COMPENSATION_UNCERTAIN and the repair halts.
	IdempotentCompensate bool
	// AcceptOrphans allows a plan that undoes a step while a step that depends
	// on it is retained.
	AcceptOrphans bool
}

// RepairReport summarizes a RepairStep call.
type RepairReport struct {
	TxID         string      `json:"tx_id"`
	FailedStepID string      `json:"failed_step_id"`
	Retries      int         `json:"retries"`
	Recovered    bool        `json:"recovered"` // a forward retry committed the step
	Resumed      bool        `json:"resumed"`   // continued a persisted plan
	Plan         *RepairPlan `json:"plan,omitempty"`
	Compensated  []string    `json:"compensated,omitempty"`
	Uncertain    []string    `json:"uncertain,omitempty"`
	Failed       []string    `json:"failed,omitempty"`
	Complete     bool        `json:"complete"`
}

// Region returns failed and every step that transitively depends on it,
// sorted.
func Region(s *Saga, failed string) []string {
	children := map[string][]string{}
	for id, st := range s.Steps {
		for _, dep := range st.DependsOn {
			children[dep] = append(children[dep], id)
		}
	}
	seen := map[string]bool{failed: true}
	queue := []string{failed}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range children[cur] {
			if !seen[ch] {
				seen[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func compensable(st *Step) bool {
	switch st.State {
	case StepCommitted, StepCompensating, StepCompensationUncertain, StepCompensationFailed:
		return true
	}
	return false
}

// PlanRepair computes the minimal-region repair plan for failed. It is a
// pure function of the saga's state and of what is known about its runs.
func PlanRepair(s *Saga, failed string, facts RunFacts) (RepairPlan, error) {
	if _, ok := s.Steps[failed]; !ok {
		return RepairPlan{}, fmt.Errorf("%w: %s", ErrStepNotFound, failed)
	}
	region := Region(s, failed)
	in := map[string]bool{}
	for _, id := range region {
		in[id] = true
	}
	if err := facts.pivotKnown(s, failed); err != nil {
		return RepairPlan{}, err
	}
	plan := RepairPlan{FailedStep: failed, Region: region, Unlinked: facts.unlinked(s, region)}
	for _, id := range region {
		st := s.Steps[id]
		if err := blocked(s, id, facts); err != nil {
			return RepairPlan{}, err
		}
		switch {
		case st.State == StepCompensated:
			// already undone (a resumed or earlier repair)
		case compensable(st) && st.Policy.retain():
			plan.Retain = append(plan.Retain, id)
		case compensable(st):
			if strings.TrimSpace(st.CompensateAction) == "" {
				return RepairPlan{}, fmt.Errorf("%w: step %q in the region of %q", ErrMissingCompensateAction, id, failed)
			}
		case st.State == StepPending || st.State == StepFailed:
			plan.Close = append(plan.Close, id)
		}
	}
	order, err := reverseTopo(s, func(st *Step) bool { return in[st.ID] && compensable(st) && !st.Policy.retain() })
	if err != nil {
		return RepairPlan{}, err
	}
	plan.Compensate = order
	undone := map[string]bool{}
	for _, id := range order {
		for _, d := range Region(s, id) {
			undone[d] = true
		}
	}
	for _, id := range plan.Retain {
		if undone[id] {
			plan.Orphans = append(plan.Orphans, id)
		}
	}
	for _, id := range s.StepOrder {
		if !in[id] {
			plan.Untouched = append(plan.Untouched, id)
		}
	}
	sort.Strings(plan.Untouched)
	return plan, nil
}

// PlanFor is the plan a repair of failed would follow now: the persisted one
// when that repair is already open, else PlanRepair. It changes nothing.
func (c *Coordinator) PlanFor(ctx context.Context, s *Saga, failed string) (RepairPlan, error) {
	if s.State != StateOpen {
		return RepairPlan{}, fmt.Errorf("%w: %s is %s", ErrTxClosed, s.TxID, s.State)
	}
	if s.Repair != nil {
		if s.Repair.FailedStep != failed {
			return RepairPlan{}, fmt.Errorf("%w: step %q", ErrRepairInProgress, s.Repair.FailedStep)
		}
		return *s.Repair, nil
	}
	facts, err := c.runFacts(ctx, s)
	if err != nil {
		return RepairPlan{}, err
	}
	return PlanRepair(s, failed, facts)
}

// RepairStep repairs the failure of step failedStepID: forward retries
// first (step policy), then minimal-region compensation. Calling it again
// after an interruption resumes the persisted plan.
func (c *Coordinator) RepairStep(ctx context.Context, txID, failedStepID, reason string, opts RepairOptions) (*RepairReport, error) {
	if opts.Compensate == nil {
		return nil, ErrNilCompensateExecutor
	}
	owner := opts.Owner
	if owner == "" {
		owner = fmt.Sprintf("repair-%d", time.Now().UTC().UnixNano())
	}
	actor := strings.TrimSpace(opts.Actor)
	if actor == "" {
		actor = "seigo-tx"
	}
	rep := &RepairReport{TxID: txID, FailedStepID: failedStepID}

	// 1. Forward retries, attempt counter persisted before each try.
	for opts.Retry != nil {
		var snap Step
		attempt := 0
		_, err := c.mutateSaga(context.WithoutCancel(ctx), txID, false, func(s *Saga) error {
			if s.State != StateOpen {
				return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
			}
			if s.Repair != nil {
				return errStopRetry // a region repair already started: resume it
			}
			st, ok := s.Steps[failedStepID]
			if !ok {
				return fmt.Errorf("%w: %s", ErrStepNotFound, failedStepID)
			}
			if st.State != StepPending || st.Attempts >= st.Policy.retries() {
				return errStopRetry
			}
			for _, dep := range st.DependsOn {
				if s.Steps[dep].State != StepCommitted {
					return errStopRetry // cannot run forward: repair the region
				}
			}
			st.Attempts++
			attempt = st.Attempts
			snap = *st
			s.UpdatedAt = nowUTC()
			return c.appendSigned(s, "saga_step_retry", "seigo-tx",
				fmt.Sprintf("Retrying step %s (attempt %d of %d): %s", st.ID, st.Attempts, st.Policy.retries(), reason),
				map[string]any{"step_id": st.ID, "attempt": st.Attempts, "reason": reason})
		})
		if errors.Is(err, errStopRetry) {
			break
		}
		if err != nil {
			return rep, err
		}
		rep.Retries++
		stepCtx, cancel := context.WithTimeout(ctx, snap.Policy.timeout())
		runID, rerr := opts.Retry(stepCtx, snap, attempt)
		cancel()
		if rerr == nil {
			if err := c.CommitStep(context.WithoutCancel(ctx), txID, failedStepID, runID); err != nil {
				return rep, err
			}
			rep.Recovered, rep.Complete = true, true
			return rep, nil
		}
		reason = rerr.Error()
	}

	// 2. Plan (or resume the persisted plan) under the repair lease.
	var plan RepairPlan
	_, err := c.mutateSagaByRuns(ctx, txID, func(s *Saga, facts RunFacts) error {
		if s.State != StateOpen {
			return fmt.Errorf("%w: %s is %s", ErrTxClosed, txID, s.State)
		}
		now := time.Now().UTC()
		if s.Repair != nil {
			if s.Repair.FailedStep != failedStepID {
				return fmt.Errorf("%w: step %q", ErrRepairInProgress, s.Repair.FailedStep)
			}
			if s.Repair.Owner != owner && s.Repair.leaseHeld(now) {
				return fmt.Errorf("%w: held by %s", ErrRepairInProgress, s.Repair.Owner)
			}
			if err := s.beingResolved(s.Repair.Compensate); err != nil {
				return err
			}
			rep.Resumed = true
			s.Repair.Owner = owner
			s.Repair.LeaseExpiresAt = now.Add(defaultCompStepTimeout + repairLeaseExtra).Format(time.RFC3339Nano)
			plan = *s.Repair
			s.UpdatedAt = nowUTC()
			return c.appendSigned(s, "saga_repair_resumed", actor,
				fmt.Sprintf("Resumed the repair of %s from its persisted plan", failedStepID),
				map[string]any{"failed_step_id": failedStepID, "reason": reason, "compensate": plan.Compensate})
		}
		p, perr := PlanRepair(s, failedStepID, facts)
		if perr != nil {
			return perr
		}
		if len(p.Orphans) > 0 && !opts.AcceptOrphans {
			return fmt.Errorf("%w: %v; accept the orphans, or compensate them", ErrRetainedDependent, p.Orphans)
		}
		p.Reason = reason
		p.Owner = owner
		p.LeaseExpiresAt = now.Add(defaultCompStepTimeout + repairLeaseExtra).Format(time.RFC3339Nano)
		for _, id := range p.Close {
			st := s.Steps[id]
			if st.State == StepPending {
				st.State = StepFailed
			}
			if id == failedStepID {
				st.ErrorSummary = reason
			} else {
				st.ErrorSummary = fmt.Sprintf("not run: upstream step %s failed", failedStepID)
			}
		}
		if st := s.Steps[failedStepID]; st.ErrorSummary == "" {
			st.ErrorSummary = reason
		}
		s.Repair = &p
		plan = p
		s.UpdatedAt = nowUTC()
		return c.appendSigned(s, "saga_repair_planned", actor,
			fmt.Sprintf("Minimal-region repair of %s: region %v, compensate %v", failedStepID, p.Region, p.Compensate),
			map[string]any{"failed_step_id": failedStepID, "reason": reason, "region": p.Region,
				"compensate": p.Compensate, "close": p.Close, "retain": p.Retain, "untouched": p.Untouched,
				"orphans": p.Orphans, "unlinked_steps": p.Unlinked})
	})
	if err != nil {
		return rep, err
	}
	rep.Plan = &plan

	// 3. Compensate the region in the planned order.
	for _, stepID := range plan.Compensate {
		var snap Step
		skip, held := false, false
		_, err := c.mutateSaga(context.WithoutCancel(ctx), txID, false, func(s *Saga) error {
			if s.Repair == nil || s.Repair.Owner != owner {
				return fmt.Errorf("%w: lease lost on %s", ErrRepairInProgress, txID)
			}
			st := s.Steps[stepID]
			if st.State == StepCompensated {
				skip = true
				return nil
			}
			if st.Resolving != nil {
				return st.Resolving.pending(st.ID)
			}
			if held = !opts.IdempotentCompensate && unresolved(st); held {
				s.Repair.Owner, s.Repair.LeaseExpiresAt = "", ""
				return c.holdUnresolved(s, st)
			}
			st.CompAttempt++
			st.CompAttemptID = fmt.Sprintf("comp:%s:%s:%d", txID, st.ID, st.CompAttempt)
			st.State = StepCompensating
			s.Repair.LeaseExpiresAt = time.Now().UTC().Add(st.Policy.timeout() + repairLeaseExtra).Format(time.RFC3339Nano)
			s.UpdatedAt = nowUTC()
			snap = *st
			return nil
		})
		if err != nil {
			return rep, err
		}
		if skip {
			rep.Compensated = append(rep.Compensated, stepID)
			continue
		}
		if held {
			rep.Uncertain = append(rep.Uncertain, stepID)
			return rep, nil
		}
		stepCtx, cancel := context.WithTimeout(ctx, snap.Policy.timeout())
		compErr := opts.Compensate(stepCtx, snap)
		cancel()
		if compErr != nil {
			isUncertain := !notApplied(compErr)
			if _, perr := c.mutateSaga(context.WithoutCancel(ctx), txID, false, func(s *Saga) error {
				st := s.Steps[stepID]
				if err := checkCurrentAttempt(st, s.repairOwner(), owner, snap.CompAttemptID); err != nil {
					return err
				}
				if isUncertain {
					st.State = StepCompensationUncertain
				} else {
					st.State = StepCompensationFailed
				}
				st.ErrorSummary = compErr.Error()
				s.Repair.Owner, s.Repair.LeaseExpiresAt = "", ""
				s.UpdatedAt = nowUTC()
				return c.appendSigned(s, "saga_step_compensation_failed", "seigo-tx",
					fmt.Sprintf("Repair compensation %s for step %s: %v", st.State, st.ID, compErr),
					map[string]any{"step_id": st.ID, "attempt_id": st.CompAttemptID, "compensate_action": st.CompensateAction, "error": compErr.Error()})
			}); perr != nil {
				return rep, perr
			}
			if isUncertain {
				rep.Uncertain = append(rep.Uncertain, stepID)
			} else {
				rep.Failed = append(rep.Failed, stepID)
			}
			// Halt: what this step depends on stays committed until the
			// step's own inverse is resolved (no orphaned dependents).
			return rep, nil
		}
		if _, err := c.mutateSaga(context.WithoutCancel(ctx), txID, false, func(s *Saga) error {
			st := s.Steps[stepID]
			if err := checkCurrentAttempt(st, s.repairOwner(), owner, snap.CompAttemptID); err != nil {
				return err
			}
			st.State = StepCompensated
			s.UpdatedAt = nowUTC()
			return c.appendSigned(s, "saga_step_compensated", "seigo-tx",
				fmt.Sprintf("Compensated step %s via %s (minimal-region repair of %s)", st.ID, st.CompensateAction, failedStepID),
				map[string]any{"step_id": st.ID, "attempt_id": st.CompAttemptID, "compensate_action": st.CompensateAction})
		}); err != nil {
			return rep, err
		}
		rep.Compensated = append(rep.Compensated, stepID)
	}

	// 4. Close the repair: region steps are resolved, the rest untouched.
	if _, err := c.mutateSaga(context.WithoutCancel(ctx), txID, false, func(s *Saga) error {
		if s.Repair == nil || s.Repair.Owner != owner {
			return fmt.Errorf("%w: lease lost on %s", ErrRepairInProgress, txID)
		}
		for _, id := range s.Repair.Region {
			s.Steps[id].Repaired = true
		}
		s.Repair = nil
		s.UpdatedAt = nowUTC()
		return c.appendSigned(s, "saga_repaired", "seigo-tx",
			fmt.Sprintf("Repaired region of %s (%d compensated, %d closed, %d retained, %d untouched)",
				failedStepID, len(plan.Compensate), len(plan.Close), len(plan.Retain), len(plan.Untouched)),
			map[string]any{"failed_step_id": failedStepID, "compensated": rep.Compensated})
	}); err != nil {
		return rep, err
	}
	rep.Complete = true
	return rep, nil
}

// repairOwner is the holder of the repair lease, or "" when none.
func (s *Saga) repairOwner() string {
	if s.Repair == nil {
		return ""
	}
	return s.Repair.Owner
}

var errStopRetry = errors.New("stop retry")

// reverseTopo orders the selected steps so that every step comes before the
// steps it depends on (dependents are undone first). Ties are broken by
// reverse commit sequence, then by ID, so the order is deterministic.
func reverseTopo(s *Saga, include func(*Step) bool) ([]string, error) {
	sel := map[string]*Step{}
	for id, st := range s.Steps {
		if include(st) {
			sel[id] = st
		}
	}
	if len(sel) == 0 {
		return nil, nil
	}
	inDegree := map[string]int{}
	revAdj := map[string][]string{}
	for id := range sel {
		inDegree[id] += 0
	}
	// Dependencies through unselected steps (for example a retained step)
	// still order the selected ones.
	var reach func(id string, seen map[string]bool) []string
	reach = func(id string, seen map[string]bool) []string {
		var out []string
		for _, dep := range s.Steps[id].DependsOn {
			if seen[dep] {
				continue
			}
			seen[dep] = true
			if _, ok := sel[dep]; ok {
				out = append(out, dep)
			} else {
				out = append(out, reach(dep, seen)...)
			}
		}
		return out
	}
	ids := make([]string, 0, len(sel))
	for id := range sel {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, dep := range reach(id, map[string]bool{}) {
			revAdj[id] = append(revAdj[id], dep)
			inDegree[dep]++
		}
	}
	less := func(a, b string) bool {
		ca, cb := sel[a].CommitSeq, sel[b].CommitSeq
		if ca != cb {
			return ca > cb
		}
		return a > b
	}
	var ready []string
	for _, id := range ids {
		if inDegree[id] == 0 {
			ready = append(ready, id)
		}
	}
	var order []string
	for len(ready) > 0 {
		sort.Slice(ready, func(i, j int) bool { return less(ready[i], ready[j]) })
		cur := ready[0]
		ready = ready[1:]
		order = append(order, cur)
		for _, dep := range revAdj[cur] {
			inDegree[dep]--
			if inDegree[dep] == 0 {
				ready = append(ready, dep)
			}
		}
	}
	if len(order) != len(sel) {
		return nil, ErrCycleDetected
	}
	return order, nil
}
