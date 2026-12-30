package tx_test

// Minimal-region saga repair (v0.8 Phase B item 4).
//
// Evidence class: implementation (the real Coordinator with file
// persistence and Ed25519-signed events; the compensating and retried
// actions are test callbacks that record what ran).

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/tx"
)

type execLog struct {
	mu    sync.Mutex
	steps []string
}

func (l *execLog) comp(fail map[string]error) tx.CompensateFunc {
	return func(ctx context.Context, st tx.Step) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		if err := fail[st.ID]; err != nil {
			delete(fail, st.ID) // fails once
			return err
		}
		l.steps = append(l.steps, st.ID)
		return nil
	}
}

func newRepairCoord(t *testing.T, dir string) *tx.Coordinator {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tx.NewCoordinator(id, dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// dag builds:   a -> b -> d          f (independent)
//
//	a -> c -> e
//
// (x -> y means y depends on x). a, b, c, d and f are committed; e is
// pending. The policy map overrides step policies.
func dag(t *testing.T, c *tx.Coordinator, txID string, policy map[string]*tx.StepPolicy) {
	t.Helper()
	if _, err := c.Begin(t.Context(), txID); err != nil {
		t.Fatal(err)
	}
	steps := []tx.Step{
		{ID: "a", Action: "a"},
		{ID: "b", Action: "b", DependsOn: []string{"a"}},
		{ID: "c", Action: "c", DependsOn: []string{"a"}},
		{ID: "d", Action: "d", DependsOn: []string{"b"}},
		{ID: "e", Action: "e", DependsOn: []string{"c"}},
		{ID: "f", Action: "f"},
	}
	for _, st := range steps {
		st.CompensateAction = "undo-" + st.ID
		st.Policy = policy[st.ID]
		if err := c.AddStep(t.Context(), txID, st); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b", "c", "d", "f"} {
		if err := c.CommitStep(t.Context(), txID, id, "run-"+id); err != nil {
			t.Fatal(err)
		}
	}
}

func states(t *testing.T, c *tx.Coordinator, txID string) map[string]string {
	t.Helper()
	s, err := c.Get(t.Context(), txID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for id, st := range s.Steps {
		out[id] = st.State
	}
	return out
}

// Post-commit failure of b: only b and its dependent d are compensated
// (d first); a, c, e and f keep their state and the saga can still commit.
// Negative control: whole-saga compensation undoes every committed step.
func TestRepairCompensatesOnlyTheMinimalRegion(t *testing.T) {
	c := newRepairCoord(t, t.TempDir())
	dag(t, c, "tx1", nil)
	var log execLog
	rep, err := c.RepairStep(context.Background(), "tx1", "b", "verification failed", tx.RepairOptions{Compensate: log.comp(nil)})
	if err != nil || !rep.Complete {
		t.Fatalf("repair: %v %+v", err, rep)
	}
	if !reflect.DeepEqual(log.steps, []string{"d", "b"}) {
		t.Fatalf("compensated %v, want [d b]", log.steps)
	}
	if !reflect.DeepEqual(rep.Plan.Region, []string{"b", "d"}) || !reflect.DeepEqual(rep.Plan.Untouched, []string{"a", "c", "e", "f"}) {
		t.Fatalf("plan %+v", rep.Plan)
	}
	want := map[string]string{"a": tx.StepCommitted, "b": tx.StepCompensated, "c": tx.StepCommitted, "d": tx.StepCompensated, "e": tx.StepPending, "f": tx.StepCommitted}
	if got := states(t, c, "tx1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("states %v", got)
	}
	// The rest of the saga continues forward.
	if err := c.CommitStep(t.Context(), "tx1", "e", "run-e"); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitTx(t.Context(), "tx1"); err != nil {
		t.Fatalf("commit after repair: %v", err)
	}
	if v, err := c.VerifyProof(t.Context(), "tx1"); err != nil || !v.Valid {
		t.Fatalf("proof: %v %+v", err, v)
	}

	// Negative control: full backward recovery.
	c2 := newRepairCoord(t, t.TempDir())
	dag(t, c2, "tx2", nil)
	var full execLog
	if _, err := c2.FailStepAndCompensate(context.Background(), "tx2", "b", "x", full.comp(nil)); err != nil {
		t.Fatal(err)
	}
	if len(full.steps) != 5 {
		t.Fatalf("control: full compensation undid %v", full.steps)
	}
}

// A failed pending step is retried forward under its policy before any
// region repair; attempts are persisted and signed.
func TestRepairRetriesForwardFirst(t *testing.T) {
	c := newRepairCoord(t, t.TempDir())
	dag(t, c, "tx", map[string]*tx.StepPolicy{"e": {Retry: 3}})
	calls := 0
	retry := func(ctx context.Context, st tx.Step, attempt int) (string, error) {
		calls++
		if attempt < 2 {
			return "", errors.New("transient")
		}
		return "run-e-retry", nil
	}
	var log execLog
	rep, err := c.RepairStep(context.Background(), "tx", "e", "timeout", tx.RepairOptions{Retry: retry, Compensate: log.comp(nil)})
	if err != nil || !rep.Recovered || rep.Retries != 2 || calls != 2 || len(log.steps) != 0 {
		t.Fatalf("rep %+v err %v calls %d comp %v", rep, err, calls, log.steps)
	}
	s, _ := c.Get(t.Context(), "tx")
	if s.Steps["e"].State != tx.StepCommitted || s.Steps["e"].Attempts != 2 || s.Steps["e"].RunID != "run-e-retry" {
		t.Fatalf("step e %+v", s.Steps["e"])
	}
	retries := 0
	for _, ev := range s.Events {
		if ev.EventType == "saga_step_retry" {
			retries++
		}
	}
	if retries != 2 {
		t.Fatalf("signed retry events %d", retries)
	}
}

// Retries exhausted (each bounded by the step timeout): the failed step is
// closed and nothing outside its region changes.
func TestRepairAfterRetriesExhaustedClosesRegion(t *testing.T) {
	c := newRepairCoord(t, t.TempDir())
	if _, err := c.Begin(t.Context(), "tx"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []tx.Step{
		{ID: "a", Action: "a", CompensateAction: "undo-a"},
		{ID: "b", Action: "b", DependsOn: []string{"a"}, CompensateAction: "undo-b", Policy: &tx.StepPolicy{Retry: 2, TimeoutMS: 20}},
		{ID: "c", Action: "c", DependsOn: []string{"b"}, CompensateAction: "undo-c"},
		{ID: "s", Action: "s", DependsOn: []string{"a"}, CompensateAction: "undo-s"},
	} {
		if err := c.AddStep(t.Context(), "tx", st); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "s"} {
		if err := c.CommitStep(t.Context(), "tx", id, "run-"+id); err != nil {
			t.Fatal(err)
		}
	}
	hang := func(ctx context.Context, st tx.Step, attempt int) (string, error) {
		<-ctx.Done() // the step timeout bounds each attempt
		return "", ctx.Err()
	}
	var log execLog
	rep, err := c.RepairStep(context.Background(), "tx", "b", "upstream 503", tx.RepairOptions{Retry: hang, Compensate: log.comp(nil)})
	if err != nil || rep.Recovered || rep.Retries != 2 || !rep.Complete || len(log.steps) != 0 {
		t.Fatalf("rep %+v err %v comp %v", rep, err, log.steps)
	}
	want := map[string]string{"a": tx.StepCommitted, "b": tx.StepFailed, "c": tx.StepFailed, "s": tx.StepCommitted}
	if got := states(t, c, "tx"); !reflect.DeepEqual(got, want) {
		t.Fatalf("states %v", got)
	}
	if err := c.CommitTx(t.Context(), "tx"); err != nil {
		t.Fatalf("commit after closing the region: %v", err)
	}
}

// A retained step keeps its effect; ordering still flows through it.
func TestRepairRetainPolicy(t *testing.T) {
	c := newRepairCoord(t, t.TempDir())
	if _, err := c.Begin(t.Context(), "tx"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []tx.Step{
		{ID: "f", Action: "f", CompensateAction: "undo-f"},
		{ID: "r", Action: "r", DependsOn: []string{"f"}, Policy: &tx.StepPolicy{Compensate: tx.CompensateRetain}},
		{ID: "x", Action: "x", DependsOn: []string{"r"}, CompensateAction: "undo-x"},
	} {
		if err := c.AddStep(t.Context(), "tx", st); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"f", "r", "x"} {
		if err := c.CommitStep(t.Context(), "tx", id, "run-"+id); err != nil {
			t.Fatal(err)
		}
	}
	var log execLog
	rep, err := c.RepairStep(context.Background(), "tx", "f", "bad", tx.RepairOptions{Compensate: log.comp(nil)})
	if s, _ := c.Get(t.Context(), "tx"); !errors.Is(err, tx.ErrRetainedDependent) || len(log.steps) != 0 || s.Repair != nil {
		t.Fatalf("r would lose f: %v, ran %v", err, log.steps)
	}
	rep, err = c.RepairStep(context.Background(), "tx", "f", "bad", tx.RepairOptions{Compensate: log.comp(nil), AcceptOrphans: true})
	if err != nil || !reflect.DeepEqual(rep.Plan.Orphans, []string{"r"}) || !reflect.DeepEqual(log.steps, []string{"x", "f"}) || !reflect.DeepEqual(rep.Plan.Retain, []string{"r"}) {
		t.Fatalf("rep %+v err %v comp %v", rep, err, log.steps)
	}
	if got := states(t, c, "tx")["r"]; got != tx.StepCommitted {
		t.Fatalf("retained step %s", got)
	}
}

// Fail closed before any inverse runs: a committed pivot in the region, a
// region step without a compensate action, or an invalid policy.
func TestRepairFailsClosed(t *testing.T) {
	c := newRepairCoord(t, t.TempDir())
	if _, err := c.Begin(t.Context(), "tx"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddStep(t.Context(), "tx", tx.Step{ID: "p", Action: "p", Policy: &tx.StepPolicy{Retry: 11}}); !errors.Is(err, tx.ErrInvalidPolicy) {
		t.Fatalf("invalid policy accepted: %v", err)
	}
	for _, st := range []tx.Step{
		{ID: "a", Action: "a", CompensateAction: "undo-a"},
		{ID: "n", Action: "n", DependsOn: []string{"a"}}, // no compensate action
	} {
		if err := c.AddStep(t.Context(), "tx", st); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "n"} {
		if err := c.CommitStep(t.Context(), "tx", id, "run-"+id); err != nil {
			t.Fatal(err)
		}
	}
	var log execLog
	if _, err := c.RepairStep(context.Background(), "tx", "a", "x", tx.RepairOptions{Compensate: log.comp(nil)}); !errors.Is(err, tx.ErrMissingCompensateAction) || len(log.steps) != 0 {
		t.Fatalf("missing compensate action: %v %v", err, log.steps)
	}
	if _, err := c.RepairStep(context.Background(), "tx", "a", "x", tx.RepairOptions{}); !errors.Is(err, tx.ErrNilCompensateExecutor) {
		t.Fatalf("nil executor: %v", err)
	}

	cp := newRepairCoord(t, t.TempDir())
	if _, err := cp.Begin(t.Context(), "tx"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []tx.Step{{ID: "a", Action: "a", CompensateAction: "undo-a"}, {ID: "p", Action: "p", Effect: "pivot", DependsOn: []string{"a"}}} {
		if err := cp.AddStep(t.Context(), "tx", st); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "p"} {
		if err := cp.CommitStep(t.Context(), "tx", id, "run-"+id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cp.RepairStep(context.Background(), "tx", "a", "x", tx.RepairOptions{Compensate: log.comp(nil)}); !errors.Is(err, tx.ErrPivotCommitted) || len(log.steps) != 0 {
		t.Fatalf("pivot in region: %v %v", err, log.steps)
	}
}

// Deterministic replay: the plan is a pure function of the DAG and states.
// The same DAG registered in 40 random (valid) orders yields one plan, and
// the plan recorded in the signed event equals PlanRepair of the snapshot.
func TestRepairPlanIsDeterministic(t *testing.T) {
	type spec struct {
		id   string
		deps []string
	}
	specs := []spec{{"a", nil}, {"b", []string{"a"}}, {"c", []string{"a"}}, {"d", []string{"b", "c"}}, {"e", []string{"d"}}, {"g", []string{"c"}}, {"h", nil}}
	var first *tx.RepairPlan
	for trial := 0; trial < 40; trial++ {
		rng := rand.New(rand.NewSource(int64(trial)))
		// a random topological registration order
		var order []spec
		placed := map[string]bool{}
		rest := append([]spec(nil), specs...)
		for len(rest) > 0 {
			var ready []int
			for i, s := range rest {
				ok := true
				for _, d := range s.deps {
					ok = ok && placed[d]
				}
				if ok {
					ready = append(ready, i)
				}
			}
			i := ready[rng.Intn(len(ready))]
			order = append(order, rest[i])
			placed[rest[i].id] = true
			rest = append(rest[:i], rest[i+1:]...)
		}
		c := newRepairCoord(t, t.TempDir())
		txID := fmt.Sprintf("tx-%d", trial)
		if _, err := c.Begin(t.Context(), txID); err != nil {
			t.Fatal(err)
		}
		for _, s := range order {
			if err := c.AddStep(t.Context(), txID, tx.Step{ID: s.id, Action: s.id, DependsOn: s.deps, CompensateAction: "undo-" + s.id}); err != nil {
				t.Fatal(err)
			}
		}
		// Commit everything except e, in a fixed order, so commit sequences
		// (the deterministic tie-break) are equal across trials.
		for _, id := range []string{"a", "b", "c", "d", "g", "h"} {
			if err := c.CommitStep(t.Context(), txID, id, "run-"+id); err != nil {
				t.Fatal(err)
			}
		}
		snap, _ := c.Get(t.Context(), txID)
		want, err := tx.PlanRepair(snap, "c", nil)
		if err != nil {
			t.Fatal(err)
		}
		var log execLog
		rep, err := c.RepairStep(context.Background(), txID, "c", "bad", tx.RepairOptions{Compensate: log.comp(nil), Owner: "o"})
		if err != nil || !rep.Complete || !reflect.DeepEqual(log.steps, want.Compensate) {
			t.Fatalf("trial %d: %v %v vs %v", trial, err, log.steps, want.Compensate)
		}
		after, _ := c.Get(t.Context(), txID)
		var recorded []string
		for _, ev := range after.Events {
			if ev.EventType == "saga_repair_planned" {
				for _, x := range ev.Details["compensate"].([]any) {
					recorded = append(recorded, x.(string))
				}
			}
		}
		if !reflect.DeepEqual(recorded, want.Compensate) {
			t.Fatalf("signed plan %v != %v", recorded, want.Compensate)
		}
		w := want
		w.Owner, w.LeaseExpiresAt = "", ""
		if first == nil {
			first = &w
		} else if !reflect.DeepEqual(*first, w) {
			t.Fatalf("trial %d plan differs:\n%+v\n%+v", trial, *first, w)
		}
	}
	// Region c = {c, d, e, g}; e never committed; undo order e/d/g first.
	if !reflect.DeepEqual(first.Region, []string{"c", "d", "e", "g"}) || !reflect.DeepEqual(first.Close, []string{"e"}) {
		t.Fatalf("plan %+v", *first)
	}
	pos := map[string]int{}
	for i, id := range first.Compensate {
		pos[id] = i
	}
	if !(pos["d"] < pos["c"] && pos["g"] < pos["c"]) || len(first.Compensate) != 3 {
		t.Fatalf("not reverse topological: %v", first.Compensate)
	}
}

// Crash recovery. (1) An inverse action is interrupted (uncertain): the
// repair halts with its plan persisted; a restarted coordinator resumes the
// same plan and finishes. (2) The process dies inside an inverse action
// (panic): the lease keeps another owner out; the same owner resumes after
// restart and re-runs only the interrupted step. No step is undone twice. In
// both cases a resume whose executor is not declared idempotent never calls
// it for the interrupted step: the step stays COMPENSATION_UNCERTAIN.
func TestRepairCrashRecovery(t *testing.T) {
	t.Run("interrupted inverse", func(t *testing.T) {
		dir := t.TempDir()
		c := newRepairCoord(t, dir)
		dag(t, c, "tx", nil)
		var log execLog
		rep, err := c.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: log.comp(map[string]error{"b": context.Canceled}), Owner: "node-1"})
		if err != nil || rep.Complete || !reflect.DeepEqual(rep.Uncertain, []string{"b"}) {
			t.Fatalf("first pass: %v %+v", err, rep)
		}
		planned := append([]string(nil), rep.Plan.Compensate...)
		if s, _ := c.Get(t.Context(), "tx"); s.Repair == nil {
			t.Fatal("plan not persisted")
		}
		if err := c.CommitTx(t.Context(), "tx"); !errors.Is(err, tx.ErrRepairInProgress) {
			t.Fatalf("commit during repair: %v", err)
		}

		restarted := newRepairCoord(t, dir) // a new process on the same state
		assertHeld(t, restarted, "node-2", "b", &log)
		rep2, err := restarted.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: log.comp(nil), Owner: "node-2", IdempotentCompensate: true})
		if err != nil || !rep2.Complete || !rep2.Resumed || !reflect.DeepEqual(rep2.Plan.Compensate, planned) {
			t.Fatalf("resume: %v %+v", err, rep2)
		}
		assertOncePerStep(t, log.steps, planned)
	})
	t.Run("process dies mid-inverse", func(t *testing.T) {
		dir := t.TempDir()
		c := newRepairCoord(t, dir)
		dag(t, c, "tx", nil)
		var log execLog
		crash := func(ctx context.Context, st tx.Step) error {
			if st.ID == "e" || st.ID == "c" {
				panic("SIGKILL")
			}
			return log.comp(nil)(ctx, st)
		}
		func() {
			defer func() { _ = recover() }()
			_, _ = c.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: crash, Owner: "node-1"})
		}()
		s, _ := c.Get(t.Context(), "tx")
		if s.Repair == nil || s.Repair.Owner != "node-1" {
			t.Fatalf("crash left no held plan: %+v", s.Repair)
		}
		var interrupted string
		for id, st := range s.Steps {
			if st.State == tx.StepCompensating {
				interrupted = id
			}
		}
		if interrupted == "" {
			t.Fatal("no step left COMPENSATING")
		}
		restarted := newRepairCoord(t, dir)
		if _, err := restarted.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: log.comp(nil), Owner: "node-2"}); !errors.Is(err, tx.ErrRepairInProgress) {
			t.Fatalf("other owner took a live lease: %v", err)
		}
		assertHeld(t, restarted, "node-1", interrupted, &log)
		rep, err := restarted.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: log.comp(nil), Owner: "node-1", IdempotentCompensate: true})
		if err != nil || !rep.Complete || !rep.Resumed {
			t.Fatalf("resume: %v %+v", err, rep)
		}
		after, _ := restarted.Get(t.Context(), "tx")
		if after.Steps[interrupted].CompAttempt != 2 {
			t.Fatalf("interrupted step attempts %d", after.Steps[interrupted].CompAttempt)
		}
		assertOncePerStep(t, log.steps, rep.Plan.Compensate)
		if v, err := restarted.VerifyProof(t.Context(), "tx"); err != nil || !v.Valid {
			t.Fatalf("proof after crash recovery: %v", err)
		}
	})
}

// assertHeld resumes with a non-idempotent executor and checks that nothing
// ran and step stayed uncertain.
func assertHeld(t *testing.T, c *tx.Coordinator, owner, step string, log *execLog) {
	t.Helper()
	before := len(log.steps)
	rep, err := c.RepairStep(context.Background(), "tx", "a", "bad", tx.RepairOptions{Compensate: log.comp(nil), Owner: owner})
	if err != nil || rep.Complete || !reflect.DeepEqual(rep.Uncertain, []string{step}) {
		t.Fatalf("non-idempotent resume: %v %+v", err, rep)
	}
	if len(log.steps) != before || states(t, c, "tx")[step] != tx.StepCompensationUncertain {
		t.Fatalf("inverse of %s repeated: ran %v, state %s", step, log.steps[before:], states(t, c, "tx")[step])
	}
}

func assertOncePerStep(t *testing.T, ran, planned []string) {
	t.Helper()
	seen := map[string]int{}
	for _, id := range ran {
		seen[id]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("step %s undone %d times (%v)", id, n, ran)
		}
	}
	got := append([]string(nil), ran...)
	want := append([]string(nil), planned...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("undone %v, planned %v", ran, planned)
	}
	// Order of successful inverses follows the plan.
	idx := map[string]int{}
	for i, id := range planned {
		idx[id] = i
	}
	for i := 1; i < len(ran); i++ {
		if idx[ran[i-1]] > idx[ran[i]] {
			t.Fatalf("order %v not the planned %v", ran, planned)
		}
	}
}
