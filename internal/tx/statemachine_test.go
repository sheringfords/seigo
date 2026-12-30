package tx

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var tlaPair = regexp.MustCompile(`<<"([A-Z_]+)",\s*"([A-Z_]+)">>`)

// TestCompTransitionsMatchTLASpec checks the step compensation sub-lifecycle
// against CompTransitions in spec/SeigoKernel.tla (step COMMITTED ~ TLA "NONE").
// The model has no COMPENSATION_FAILED: it is the uncertain state with the
// knowledge that the attempt was not applied, so it maps there, and learning
// that is a step in which the model does not move. Only the steps that are not
// about compensation are outside of the model.
func TestCompTransitionsMatchTLASpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "spec", "SeigoKernel.tla"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	b, e := strings.Index(text, `\* BEGIN-COMP-TRANSITIONS`), strings.Index(text, `\* END-COMP-TRANSITIONS`)
	if b < 0 || e < b {
		t.Fatal("COMP-TRANSITIONS markers not found")
	}
	toStep := map[string]string{
		"NONE":                   StepCommitted,
		"COMPENSATING":           StepCompensating,
		"COMPENSATION_UNCERTAIN": StepCompensationUncertain,
		"COMPENSATED":            StepCompensated,
	}
	spec := map[[2]string]bool{}
	for _, m := range tlaPair.FindAllStringSubmatch(text[b:e], -1) {
		from, to := toStep[m[1]], toStep[m[2]]
		if from == "" || to == "" {
			t.Fatalf("unmapped TLA comp state in %v", m)
		}
		spec[[2]string{from, to}] = true
		if err := ValidateStepTransition(from, to); err != nil {
			t.Errorf("TLA+ CompTransitions %s->%s not legal in Go: %v", m[1], m[2], err)
		}
	}
	abstract := map[string]string{StepCompensationFailed: StepCompensationUncertain}
	for _, s := range toStep {
		abstract[s] = s
	}
	outside := map[[2]string]bool{{"", StepPending}: true, {StepPending, StepCommitted}: true, {StepPending, StepFailed}: true}
	reached := map[[2]string]bool{}
	for from, tos := range StepTransitions {
		for _, to := range tos {
			if outside[[2]string{from, to}] {
				continue
			}
			edge := [2]string{abstract[from], abstract[to]}
			if edge[0] == "" || edge[1] == "" || edge[0] != edge[1] && !spec[edge] {
				t.Errorf("Go step transition %s->%s is not in TLA+ CompTransitions", from, to)
			}
			reached[edge] = true
		}
	}
	for edge := range spec {
		if !reached[edge] {
			t.Errorf("TLA+ CompTransitions %v has no Go step transition", edge)
		}
	}
}

// TestSagaTablesMatchTLASpec compares the two tables with spec/SeigoSaga.tla,
// edge by edge. What was not created yet ("") is not in the model.
func TestSagaTablesMatchTLASpec(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "spec", "SeigoSaga.tla"))
	if err != nil {
		t.Fatal(err)
	}
	for name, table := range map[string]map[string][]string{"SAGA": SagaTransitions, "STEP": StepTransitions} {
		_, rest, ok := strings.Cut(string(data), `\* BEGIN-`+name+`-TRANSITIONS`)
		block, _, end := strings.Cut(rest, `\* END-`+name+`-TRANSITIONS`)
		if !ok || !end {
			t.Fatalf("%s-TRANSITIONS markers not found", name)
		}
		spec := map[[2]string]bool{}
		for _, m := range tlaPair.FindAllStringSubmatch(block, -1) {
			spec[[2]string{m[1], m[2]}] = true
		}
		code := map[[2]string]bool{}
		for from, tos := range table {
			for _, to := range tos {
				if from != "" {
					code[[2]string{from, to}] = true
				}
			}
		}
		if !maps.Equal(spec, code) {
			t.Errorf("%s transitions differ:\nspec %v\ncode %v", name, spec, code)
		}
	}
}

func TestSagaAndStepTransitionsFailClosed(t *testing.T) {
	if err := ValidateSagaTransition(StateCompensated, StateOpen); !errors.Is(err, ErrIllegalSagaTransition) {
		t.Fatalf("COMPENSATED -> OPEN must be illegal: %v", err)
	}
	if err := ValidateSagaTransition(StateCommitted, StateCompensating); !errors.Is(err, ErrIllegalSagaTransition) {
		t.Fatalf("COMMITTED saga must be immutable: %v", err)
	}
	if err := ValidateStepTransition(StepCompensationUncertain, StepFailed); !errors.Is(err, ErrIllegalSagaTransition) {
		t.Fatalf("COMPENSATION_UNCERTAIN must never be overwritten by FAILED: %v", err)
	}
	if err := ValidateStepTransition(StepCompensated, StepCompensating); !errors.Is(err, ErrIllegalSagaTransition) {
		t.Fatalf("COMPENSATED step must be terminal: %v", err)
	}
	if err := ValidateStepTransition(StepCompensating, StepCompensating); err != nil {
		t.Fatalf("resumed attempt (field-only update) must be allowed: %v", err)
	}
}

func newTestCoordinators(t *testing.T) map[string]*Coordinator {
	t.Helper()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	mem, err := NewCoordinator(id, filepath.Join(dir, "mem"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return map[string]*Coordinator{"file": mem, "backend": NewCoordinatorWithBackend(id, st)}
}

func TestMutateSagaRejectsIllegalMutations(t *testing.T) {
	for name, c := range newTestCoordinators(t) {
		t.Run(name, func(t *testing.T) {
			if _, err := c.Begin(t.Context(), "tx1"); err != nil {
				t.Fatal(err)
			}
			if err := c.AddStep(t.Context(), "tx1", Step{ID: "a", Action: "x", CompensateAction: "y"}); err != nil {
				t.Fatal(err)
			}
			// Illegal: jump a PENDING step straight to COMPENSATED.
			_, err := c.mutateSaga(t.Context(), "tx1", false, func(s *Saga) error {
				s.Steps["a"].State = StepCompensated
				return nil
			})
			if !errors.Is(err, ErrIllegalSagaTransition) {
				t.Fatalf("expected ErrIllegalSagaTransition, got %v", err)
			}
			// Illegal: removing a registered step.
			_, err = c.mutateSaga(t.Context(), "tx1", false, func(s *Saga) error {
				delete(s.Steps, "a")
				return nil
			})
			if !errors.Is(err, ErrIllegalSagaTransition) {
				t.Fatalf("expected step removal to fail closed, got %v", err)
			}
			got, err := c.Get(t.Context(), "tx1")
			if err != nil {
				t.Fatal(err)
			}
			if got.Steps["a"] == nil || got.Steps["a"].State != StepPending {
				t.Fatalf("illegal mutation leaked into persisted saga: %+v", got.Steps["a"])
			}
			// Legal: commit and finalize; then COMMITTED saga is immutable.
			if err := c.CommitStep(t.Context(), "tx1", "a", ""); err != nil && name == "file" {
				t.Fatal(err)
			}
			if name == "file" {
				if err := c.CommitTx(t.Context(), "tx1"); err != nil {
					t.Fatal(err)
				}
				_, err = c.mutateSaga(t.Context(), "tx1", false, func(s *Saga) error {
					s.State = StateOpen
					return nil
				})
				if !errors.Is(err, ErrIllegalSagaTransition) {
					t.Fatalf("COMMITTED -> OPEN must fail closed, got %v", err)
				}
			}
		})
	}
}

// TestFailedStepMarkingPreservesCompensationState: FailStepAndCompensate must not
// overwrite a COMMITTED step with FAILED (it must be compensated instead).
func TestFailedStepMarkingPreservesCommittedStep(t *testing.T) {
	c := newTestCoordinators(t)["file"]
	if _, err := c.Begin(t.Context(), "tx2"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddStep(t.Context(), "tx2", Step{ID: "a", Action: "x", CompensateAction: "undo-x"}); err != nil {
		t.Fatal(err)
	}
	if err := c.CommitStep(t.Context(), "tx2", "a", "run_a"); err != nil {
		t.Fatal(err)
	}
	var executed []string
	rep, err := c.FailStepAndCompensate(context.Background(), "tx2", "a", "late failure", func(_ context.Context, st Step) error {
		executed = append(executed, st.ID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FinalState != StateCompensated || len(executed) != 1 {
		t.Fatalf("committed failed step must be compensated exactly once: %+v executed=%v", rep, executed)
	}
	got, _ := c.Get(t.Context(), "tx2")
	if got.Steps["a"].State != StepCompensated {
		t.Fatalf("step state = %s, want COMPENSATED", got.Steps["a"].State)
	}
}
