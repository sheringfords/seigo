package linearize

// Checker self-tests on hand-built histories, including negative controls.
// Evidence class: implementation (checker logic only; no Seigo store).

import (
	"math"
	"runtime"
	"sync"
	"testing"
)

func h[I, O any](ops ...Operation[I, O]) []Operation[I, O] { return ops }

func budgetOp(c int, kind, lease, result string, call, ret int64) Operation[BudgetInput, BudgetOutput] {
	return Operation[BudgetInput, BudgetOutput]{Client: c, Input: BudgetInput{kind, lease}, Output: BudgetOutput{Result: result}, Call: call, Return: ret}
}

var tree = BudgetTree{
	Max:       map[string]int{"P": 1, "A": 1, "B": 1},
	Ancestors: map[string][]string{"A": {"P"}, "B": {"P"}},
}

func mustCheck[S, I, O any](t *testing.T, m Model[S, I, O], hist []Operation[I, O]) Result {
	t.Helper()
	r, err := Check(m, hist, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Conclusive {
		t.Fatal("search inconclusive")
	}
	return r
}

// I4 negative control: two children each spend the parent's last call. Each
// child's own history is linearizable; the coupled history is not.
func TestCoupledBudgetRejectsDoubleSpendThatPerKeyAccepts(t *testing.T) {
	coupled := h(
		budgetOp(1, BudgetConsume, "A", BudgetOK, 1, 3),
		budgetOp(2, BudgetConsume, "B", BudgetOK, 2, 4),
	)
	if r := mustCheck(t, BudgetModel(tree), coupled); r.Linearizable {
		t.Fatal("coupled checker accepted a double spend of the parent budget")
	}
	perKey := BudgetTree{Max: tree.Max, Ancestors: map[string][]string{}} // parent dropped
	for _, op := range coupled {
		if r := mustCheck(t, BudgetModel(perKey), h(op)); !r.Linearizable {
			t.Fatal("per-key projection should pass; the point is that it is insufficient")
		}
	}
	// Positive control: one of them exhausted is fine in either order.
	ok := h(
		budgetOp(1, BudgetConsume, "A", BudgetOK, 1, 3),
		budgetOp(2, BudgetConsume, "B", BudgetExhausted, 2, 4),
	)
	if r := mustCheck(t, BudgetModel(tree), ok); !r.Linearizable {
		t.Fatal("valid coupled history rejected")
	}
}

// Real-time order: an operation that returned before another was invoked
// must precede it.
func TestRealTimeOrderEnforced(t *testing.T) {
	m := AdmissionModel()
	seq := h(
		Operation[AdmitInput, AdmitOutput]{Client: 1, Input: AdmitInput{"k", "r1"}, Output: AdmitOutput{"r1", true}, Call: 1, Return: 2},
		Operation[AdmitInput, AdmitOutput]{Client: 2, Input: AdmitInput{"k", "r2"}, Output: AdmitOutput{"r2", true}, Call: 3, Return: 4},
	)
	if mustCheck(t, m, seq).Linearizable {
		t.Fatal("two creations of one key accepted")
	}
	// Overlapping: second sees the first's run -> fine in either real-time arrangement.
	overlap := h(
		Operation[AdmitInput, AdmitOutput]{Client: 1, Input: AdmitInput{"k", "r1"}, Output: AdmitOutput{"r1", true}, Call: 1, Return: 4},
		Operation[AdmitInput, AdmitOutput]{Client: 2, Input: AdmitInput{"k", "r2"}, Output: AdmitOutput{"r1", false}, Call: 2, Return: 3},
	)
	if !mustCheck(t, m, overlap).Linearizable {
		t.Fatal("overlapping admission rejected")
	}
	// Sequential but the later caller sees the earlier run: fine. Reverse
	// visibility (earlier call sees a run created strictly later) is not.
	reverse := h(
		Operation[AdmitInput, AdmitOutput]{Client: 1, Input: AdmitInput{"k", "r1"}, Output: AdmitOutput{"r2", false}, Call: 1, Return: 2},
		Operation[AdmitInput, AdmitOutput]{Client: 2, Input: AdmitInput{"k", "r2"}, Output: AdmitOutput{"r2", true}, Call: 3, Return: 4},
	)
	if mustCheck(t, m, reverse).Linearizable {
		t.Fatal("read from the future accepted")
	}
}

// Incomplete operations may have taken effect or not, but nothing else.
func TestPendingOperations(t *testing.T) {
	big := BudgetTree{Max: map[string]int{"P": 5, "A": 5}, Ancestors: map[string][]string{"A": {"P"}}}
	m := BudgetModel(big)
	pending := Operation[BudgetInput, BudgetOutput]{Client: 1, Input: BudgetInput{BudgetConsume, "A"}, Call: 1, Return: math.MaxInt64, Pending: true}
	read := func(used int) Operation[BudgetInput, BudgetOutput] {
		return Operation[BudgetInput, BudgetOutput]{Client: 2, Input: BudgetInput{BudgetRead, "P"}, Output: BudgetOutput{Result: BudgetOK, Used: used}, Call: 5, Return: 6}
	}
	for used, want := range map[int]bool{0: true, 1: true, 2: false} {
		if got := mustCheck(t, m, h(pending, read(used))).Linearizable; got != want {
			t.Fatalf("pending consume then read(P)=%d: linearizable=%v want %v", used, got, want)
		}
	}
	// A pending op cannot take effect before it was invoked.
	early := h(read(1), Operation[BudgetInput, BudgetOutput]{Client: 1, Input: BudgetInput{BudgetConsume, "A"}, Call: 10, Return: math.MaxInt64, Pending: true})
	early[0].Call, early[0].Return = 1, 2
	if mustCheck(t, m, early).Linearizable {
		t.Fatal("pending op took effect before invocation")
	}
}

func TestInvalidAndInconclusive(t *testing.T) {
	bad := h(budgetOp(1, BudgetConsume, "A", BudgetOK, 5, 4))
	if _, err := Check(BudgetModel(tree), bad, 0); err == nil {
		t.Fatal("return before call accepted")
	}
	big := BudgetTree{Max: map[string]int{"P": 100, "A": 100}, Ancestors: map[string][]string{"A": {"P"}}}
	var hist []Operation[BudgetInput, BudgetOutput]
	for i := 0; i < 40; i++ { // all concurrent: large search space
		hist = append(hist, budgetOp(i, BudgetConsume, "A", BudgetOK, int64(i+1), 1000+int64(i)))
	}
	hist = append(hist, Operation[BudgetInput, BudgetOutput]{Client: 99, Input: BudgetInput{BudgetRead, "P"}, Output: BudgetOutput{Result: BudgetOK, Used: 41}, Call: 2000, Return: 2001})
	r, err := Check(BudgetModel(big), hist, 50)
	if err != nil || r.Linearizable || r.Conclusive {
		t.Fatalf("budget-limited search must be inconclusive, got %+v %v", r, err)
	}
}

// naiveBudget is a deliberately broken implementation of the budget object:
// it checks the chain, yields, then charges, with no atomicity. It is the
// implementation-level negative control for the checker.
type naiveBudget struct {
	mu   sync.Mutex
	used map[string]int
}

func (n *naiveBudget) consume(tree BudgetTree, lease string, gate *sync.WaitGroup) string {
	chain := append(append([]string(nil), tree.Ancestors[lease]...), lease)
	n.mu.Lock()
	for _, id := range chain {
		if n.used[id] >= tree.Max[id] {
			n.mu.Unlock()
			return BudgetExhausted
		}
	}
	n.mu.Unlock()
	gate.Done()
	gate.Wait() // force both clients past the check before either charges
	runtime.Gosched()
	n.mu.Lock()
	for _, id := range chain {
		n.used[id]++
	}
	n.mu.Unlock()
	return BudgetOK
}

func TestNegativeControlNonAtomicBudgetIsCaught(t *testing.T) {
	impl := &naiveBudget{used: map[string]int{}}
	var rec Recorder[BudgetInput, BudgetOutput]
	var gate, wg sync.WaitGroup
	gate.Add(2)
	for c, lease := range []string{"A", "B"} {
		wg.Add(1)
		go func(c int, lease string) {
			defer wg.Done()
			id := rec.Invoke(c, BudgetInput{BudgetConsume, lease})
			rec.Return(id, BudgetOutput{Result: impl.consume(tree, lease, &gate)})
		}(c, lease)
	}
	wg.Wait()
	id := rec.Invoke(9, BudgetInput{BudgetRead, "P"})
	impl.mu.Lock()
	used := impl.used["P"]
	impl.mu.Unlock()
	rec.Return(id, BudgetOutput{Result: BudgetOK, Used: used})
	r := mustCheck(t, BudgetModel(tree), rec.History())
	if r.Linearizable {
		t.Fatalf("checker accepted a non-atomic budget (parent used=%d)", used)
	}
	t.Logf("negative control rejected as expected; longest prefix:\n%s", Explain(BudgetModel(tree), rec.History(), r.Longest))
}
