// Package linearize is an in-repo Wing–Gong–Lowe style linearizability
// checker for arbitrary sequential models (Stage 5, T15 / v1.0 conformance).
//
// A history is a set of operations, each with a logical invocation time and,
// if it completed, a logical return time and an observed output. An
// operation that never returned (client crashed, context cancelled, lost
// acknowledgement) is Pending: it may have taken effect at any point after
// its invocation, or not at all, and its output is unknown.
//
// The checker searches for a total order of operations that (a) respects
// real time — if A returned before B was invoked, A precedes B — and (b)
// replays through the deterministic sequential model producing every
// observed output. Pending operations may be placed anywhere after their
// invocation or omitted. The search is memoized on (set of linearized
// operations, model state), as in Lowe's refinement of Wing & Gong.
//
// The model holds the whole coupled state (for example a parent budget
// shared by several child capabilities), so invariants that span keys are
// checked together. Per-key checking is not sufficient for such objects;
// see the tests for a history that passes per key and fails coupled.
//
// Scope: this checks the database-level admission object. It is not evidence
// that external business effects are linearizable.
package linearize

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
)

// Model is a deterministic sequential specification.
type Model[S, I, O any] struct {
	Init func() S
	// Apply runs one input on a state and returns its output and the new
	// state. It must not mutate s.
	Apply func(s S, in I) (O, S)
	// Equal compares an observed output with the model's.
	Equal func(a, b O) bool
	// Key encodes a state canonically for memoization.
	Key func(s S) string
	// Describe renders an input and output for diagnostics (optional).
	Describe func(in I, out O) string
}

// Operation is one invocation in a history.
type Operation[I, O any] struct {
	Client  int
	Input   I
	Output  O
	Call    int64
	Return  int64 // math.MaxInt64 when Pending
	Pending bool
}

// Result is a checker verdict.
type Result struct {
	Linearizable bool
	// Conclusive is false when the search exceeded its state budget; then
	// Linearizable is false and the history is unproven either way.
	Conclusive bool
	// Order is a witness linearization (operation indices) when
	// Linearizable; pending operations that were omitted are absent.
	Order []int
	// Longest is the longest linearizable prefix found when the history is
	// not linearizable, for diagnostics.
	Longest  []int
	Explored int
}

// ErrInvalidHistory reports malformed histories (return before call).
type ErrInvalidHistory struct{ Index int }

func (e ErrInvalidHistory) Error() string {
	return fmt.Sprintf("linearize: operation %d returns before it is invoked", e.Index)
}

type bitset []uint64

func newBitset(n int) bitset    { return make(bitset, (n+63)/64) }
func (b bitset) has(i int) bool { return b[i/64]&(1<<(uint(i)%64)) != 0 }
func (b bitset) with(i int) bitset {
	c := append(bitset(nil), b...)
	c[i/64] |= 1 << (uint(i) % 64)
	return c
}
func (b bitset) key(state string) string {
	var sb strings.Builder
	for _, w := range b {
		fmt.Fprintf(&sb, "%016x", w)
	}
	sb.WriteByte('|')
	sb.WriteString(state)
	return sb.String()
}

// Check searches for a linearization. maxStates <= 0 means 1e6.
func Check[S, I, O any](m Model[S, I, O], history []Operation[I, O], maxStates int) (Result, error) {
	if maxStates <= 0 {
		maxStates = 1_000_000
	}
	n := len(history)
	ops := make([]Operation[I, O], n)
	copy(ops, history)
	for i := range ops {
		if ops[i].Pending {
			ops[i].Return = math.MaxInt64
		}
		if ops[i].Return < ops[i].Call {
			return Result{}, ErrInvalidHistory{i}
		}
	}
	completed := 0
	for _, op := range ops {
		if !op.Pending {
			completed++
		}
	}
	// Candidate order: by invocation time, so the search tries the most
	// natural linearization first.
	byCall := make([]int, n)
	for i := range byCall {
		byCall[i] = i
	}
	sort.SliceStable(byCall, func(a, b int) bool { return ops[byCall[a]].Call < ops[byCall[b]].Call })

	seen := map[string]bool{}
	res := Result{Conclusive: true}
	var order, longest []int
	var search func(lin bitset, done int, s S) bool
	search = func(lin bitset, done int, s S) bool {
		if done == completed {
			return true
		}
		if res.Explored >= maxStates {
			res.Conclusive = false
			return false
		}
		res.Explored++
		// minRet: earliest return among operations not yet linearized. Any
		// operation invoked after it cannot be linearized next.
		minRet := int64(math.MaxInt64)
		for i := range ops {
			if !lin.has(i) && ops[i].Return < minRet {
				minRet = ops[i].Return
			}
		}
		for _, i := range byCall {
			if lin.has(i) {
				continue
			}
			op := ops[i]
			if op.Call > minRet {
				break // byCall is sorted: later ones are invoked even later
			}
			out, next := m.Apply(s, op.Input)
			if !op.Pending && !m.Equal(out, op.Output) {
				continue
			}
			nl := lin.with(i)
			k := nl.key(m.Key(next))
			if seen[k] {
				continue
			}
			seen[k] = true
			order = append(order, i)
			if len(order) > len(longest) {
				longest = append(longest[:0], order...)
			}
			d := done
			if !op.Pending {
				d++
			}
			if search(nl, d, next) {
				return true
			}
			order = order[:len(order)-1]
			if !res.Conclusive {
				return false
			}
		}
		return false
	}
	ok := search(newBitset(n), 0, m.Init())
	res.Linearizable = ok
	if ok {
		res.Order = append([]int(nil), order...)
		res.Conclusive = true
	} else {
		res.Longest = longest
	}
	return res, nil
}

// Recorder collects a concurrent history with a logical clock. It is safe
// for concurrent use; every Invoke and Return takes a distinct timestamp.
type Recorder[I, O any] struct {
	mu    sync.Mutex
	clock int64
	ops   []Operation[I, O]
	done  []bool
}

// Invoke records an invocation and returns its handle.
func (r *Recorder[I, O]) Invoke(client int, in I) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock++
	r.ops = append(r.ops, Operation[I, O]{Client: client, Input: in, Call: r.clock})
	r.done = append(r.done, false)
	return len(r.ops) - 1
}

// Return records a completed operation's output.
func (r *Recorder[I, O]) Return(id int, out O) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock++
	r.ops[id].Output = out
	r.ops[id].Return = r.clock
	r.done[id] = true
}

// History returns the recorded operations; ones that never returned are
// Pending.
func (r *Recorder[I, O]) History() []Operation[I, O] {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Operation[I, O], len(r.ops))
	copy(out, r.ops)
	for i := range out {
		if !r.done[i] {
			out[i].Pending = true
		}
	}
	return out
}

// Explain renders a history and an order for failure messages.
func Explain[S, I, O any](m Model[S, I, O], history []Operation[I, O], order []int) string {
	var sb strings.Builder
	for _, i := range order {
		op := history[i]
		d := fmt.Sprintf("%v -> %v", op.Input, op.Output)
		if m.Describe != nil {
			d = m.Describe(op.Input, op.Output)
		}
		pend := ""
		if op.Pending {
			pend = " (pending)"
		}
		fmt.Fprintf(&sb, "  #%d c%d [%d,%d] %s%s\n", i, op.Client, op.Call, op.Return, d, pend)
	}
	return sb.String()
}
