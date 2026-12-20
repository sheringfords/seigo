package dst

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

// ViolationKind classifies an oracle finding.
type ViolationKind string

const (
	ViolationDuplicateEffect     ViolationKind = "duplicate_effect"
	ViolationMissingEffect       ViolationKind = "missing_effect"
	ViolationUnexpectedEffect    ViolationKind = "unexpected_effect"
	ViolationStaleLeaseCommit    ViolationKind = "stale_lease_commit"
	ViolationUnfencedCommit      ViolationKind = "unfenced_commit"
	ViolationUnknownFenceToken   ViolationKind = "unknown_fence_token"
	ViolationNonMonotonicLease   ViolationKind = "non_monotonic_lease"
	ViolationNotLinearizable     ViolationKind = "not_linearizable"
	ViolationLinearizabilityHalt ViolationKind = "linearizability_inconclusive"
)

// ErrOracleViolation wraps every failed Report.Err.
var ErrOracleViolation = errors.New("dst: oracle violation")

// Violation is one oracle finding.
type Violation struct {
	Kind   ViolationKind `json:"kind"`
	Key    string        `json:"key"`
	Detail string        `json:"detail"`
}

// Effect is one externally visible side effect observed at a simulated
// target (a row written, an email sent, a payment captured).
type Effect struct {
	IdempotencyKey string `json:"idempotency_key"`
	ResourceKey    string `json:"resource_key,omitempty"`
	RunID          string `json:"run_id,omitempty"`
	// FenceToken is the lease generation the writer held (0 = none).
	FenceToken int64  `json:"fence_token,omitempty"`
	Value      string `json:"value,omitempty"`
}

// OpKind is a register operation for linearizability checking.
type OpKind string

const (
	OpRead  OpKind = "read"
	OpWrite OpKind = "write"
	OpCAS   OpKind = "cas"
)

type opStatus uint8

const (
	opPending opStatus = iota // invoked, outcome unknown (may or may not have taken effect)
	opOK                      // completed with a known result
	opFailed                  // definitely did not take effect
)

// Operation is one client operation in a history.
type Operation struct {
	ID       int
	Client   string
	Kind     OpKind
	Key      string
	Value    string // value written (write) or new value (cas)
	Expected string // expected value (cas)
	Call     int64
	Return   int64 // valid when status == opOK

	status opStatus
	// Results of a completed op.
	ReadValue string // read: observed value
	ReadFound bool   // read: whether the key existed
	CASOK     bool   // cas: whether the swap happened
}

// EffectOracle accumulates a simulated history and checks it.
//
// Effects: every RecordEffect is counted per idempotency key. More than one
// effect for a key is a duplicate write. Keys registered with
// ExpectExactlyOnce must have exactly one effect; keys registered with
// ExpectAtMostOnce at most one. Effects for unregistered keys are violations
// unless AllowUnexpected is set.
//
// Leases: GrantLease records fence tokens per resource, which must strictly
// increase. An effect on a resource that has ever been leased must carry the
// newest token granted at the moment the effect lands; an older token is a
// stale-lease commit, a missing token an unfenced commit and a never-granted
// token an unknown (forged) token.
//
// Registers: Invoke / Complete / Fail build a concurrent history of reads,
// writes and compare-and-swaps per key that Check verifies is linearizable
// (Wing & Gong search with memoization; keys are checked independently,
// which is sound because linearizability is a local property).
type EffectOracle struct {
	// AllowUnexpected tolerates effects for keys with no expectation.
	AllowUnexpected bool
	// MaxSearchStates bounds the linearizability search per key (default 1e6).
	MaxSearchStates int

	mu      sync.Mutex
	expect  map[string]int // registered keys (value: max allowed effects)
	exact   map[string]bool
	effects []Effect
	leases  map[string]int64
	granted map[string]map[int64]bool
	vios    []Violation
	ops     []*Operation
	logical int64
}

// NewEffectOracle returns an empty, strict oracle.
func NewEffectOracle() *EffectOracle {
	return &EffectOracle{
		expect:  make(map[string]int),
		exact:   make(map[string]bool),
		leases:  make(map[string]int64),
		granted: make(map[string]map[int64]bool),
	}
}

// ExpectExactlyOnce registers keys whose effect must occur exactly once.
func (o *EffectOracle) ExpectExactlyOnce(keys ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, k := range keys {
		o.expect[k] = 1
		o.exact[k] = true
	}
}

// ExpectAtMostOnce registers keys whose effect may occur zero or one times
// (for example operations abandoned as UNCERTAIN).
func (o *EffectOracle) ExpectAtMostOnce(keys ...string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, k := range keys {
		if !o.exact[k] {
			o.expect[k] = 1
		}
	}
}

// GrantLease records that resource was leased with fence token.
func (o *EffectOracle) GrantLease(resource string, token int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if cur, ok := o.leases[resource]; ok && token <= cur {
		o.vios = append(o.vios, Violation{ViolationNonMonotonicLease, resource, fmt.Sprintf("granted token %d after %d", token, cur)})
	}
	o.leases[resource] = max(o.leases[resource], token)
	if o.granted[resource] == nil {
		o.granted[resource] = make(map[int64]bool)
	}
	o.granted[resource][token] = true
}

// RecordEffect records a side effect at the moment it becomes visible.
func (o *EffectOracle) RecordEffect(e Effect) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.effects = append(o.effects, e)
	if e.ResourceKey == "" {
		return
	}
	newest, leased := o.leases[e.ResourceKey]
	switch {
	case !leased:
		return
	case e.FenceToken == 0:
		o.vios = append(o.vios, Violation{ViolationUnfencedCommit, e.ResourceKey, fmt.Sprintf("effect %q committed without a fence token (newest %d)", e.IdempotencyKey, newest)})
	case !o.granted[e.ResourceKey][e.FenceToken]:
		o.vios = append(o.vios, Violation{ViolationUnknownFenceToken, e.ResourceKey, fmt.Sprintf("effect %q used never-granted token %d", e.IdempotencyKey, e.FenceToken)})
	case e.FenceToken < newest:
		o.vios = append(o.vios, Violation{ViolationStaleLeaseCommit, e.ResourceKey, fmt.Sprintf("effect %q committed with stale token %d < newest %d", e.IdempotencyKey, e.FenceToken, newest)})
	}
}

// Invoke records the start of a register operation and returns its id.
func (o *EffectOracle) Invoke(client string, kind OpKind, key, value, expected string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.logical++
	op := &Operation{ID: len(o.ops), Client: client, Kind: kind, Key: key, Value: value, Expected: expected, Call: o.logical}
	o.ops = append(o.ops, op)
	return op.ID
}

// CompleteWrite marks a write as acknowledged.
func (o *EffectOracle) CompleteWrite(id int) { o.complete(id, func(*Operation) {}) }

// CompleteRead marks a read as returning value (found=false: key absent).
func (o *EffectOracle) CompleteRead(id int, value string, found bool) {
	o.complete(id, func(op *Operation) { op.ReadValue, op.ReadFound = value, found })
}

// CompleteCAS marks a compare-and-swap as returning swapped.
func (o *EffectOracle) CompleteCAS(id int, swapped bool) {
	o.complete(id, func(op *Operation) { op.CASOK = swapped })
}

func (o *EffectOracle) complete(id int, set func(*Operation)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id < 0 || id >= len(o.ops) || o.ops[id].status != opPending {
		return
	}
	o.logical++
	op := o.ops[id]
	set(op)
	op.Return = o.logical
	op.status = opOK
}

// Fail marks an operation as definitely not having taken effect (for example
// rejected before dispatch). Ops never completed stay pending: they may or
// may not have taken effect, as after a timeout.
func (o *EffectOracle) Fail(id int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id >= 0 && id < len(o.ops) && o.ops[id].status == opPending {
		o.ops[id].status = opFailed
	}
}

// Report is the result of Check.
type Report struct {
	Violations   []Violation    `json:"violations"`
	EffectCounts map[string]int `json:"effect_counts"`
	OpsChecked   int            `json:"ops_checked"`
	Linearizable bool           `json:"linearizable"`
}

// OK reports whether no violation was found.
func (r *Report) OK() bool { return len(r.Violations) == 0 }

// Err returns nil when OK, or an error wrapping ErrOracleViolation.
func (r *Report) Err() error {
	if r.OK() {
		return nil
	}
	parts := make([]string, len(r.Violations))
	for i, v := range r.Violations {
		parts[i] = fmt.Sprintf("%s[%s]: %s", v.Kind, v.Key, v.Detail)
	}
	return fmt.Errorf("%w: %s", ErrOracleViolation, strings.Join(parts, "; "))
}

// Check evaluates every property over the history recorded so far. Violations
// are reported in a deterministic order.
func (o *EffectOracle) Check() *Report {
	o.mu.Lock()
	defer o.mu.Unlock()
	rep := &Report{EffectCounts: make(map[string]int), Linearizable: true}
	rep.Violations = append(rep.Violations, o.vios...)
	for _, e := range o.effects {
		rep.EffectCounts[e.IdempotencyKey]++
	}
	keys := make([]string, 0, len(rep.EffectCounts)+len(o.expect))
	for k := range rep.EffectCounts {
		keys = append(keys, k)
	}
	for k := range o.expect {
		if _, seen := rep.EffectCounts[k]; !seen {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := rep.EffectCounts[k]
		_, expected := o.expect[k]
		switch {
		case n > 1:
			rep.Violations = append(rep.Violations, Violation{ViolationDuplicateEffect, k, fmt.Sprintf("%d effects observed, want at most 1", n)})
		case n == 0 && o.exact[k]:
			rep.Violations = append(rep.Violations, Violation{ViolationMissingEffect, k, "expected exactly one effect, observed none"})
		}
		if n > 0 && !expected && !o.AllowUnexpected {
			rep.Violations = append(rep.Violations, Violation{ViolationUnexpectedEffect, k, fmt.Sprintf("%d effects for a key nobody requested", n)})
		}
	}

	byKey := make(map[string][]*Operation)
	for _, op := range o.ops {
		if op.status == opFailed {
			continue
		}
		byKey[op.Key] = append(byKey[op.Key], op)
		rep.OpsChecked++
	}
	regKeys := make([]string, 0, len(byKey))
	for k := range byKey {
		regKeys = append(regKeys, k)
	}
	sort.Strings(regKeys)
	limit := o.MaxSearchStates
	if limit <= 0 {
		limit = 1_000_000
	}
	for _, k := range regKeys {
		ok, conclusive := checkRegister(byKey[k], limit)
		switch {
		case !conclusive:
			rep.Linearizable = false
			rep.Violations = append(rep.Violations, Violation{ViolationLinearizabilityHalt, k, fmt.Sprintf("search exceeded %d states", limit)})
		case !ok:
			rep.Linearizable = false
			rep.Violations = append(rep.Violations, Violation{ViolationNotLinearizable, k, fmt.Sprintf("no linearization of %d ops matches a sequential register", len(byKey[k]))})
		}
	}
	return rep
}

type regState struct {
	value string
	set   bool
}

// step applies op to state under the sequential register specification.
func step(s regState, op *Operation) (regState, bool) {
	known := op.status == opOK
	switch op.Kind {
	case OpWrite:
		return regState{value: op.Value, set: true}, true
	case OpRead:
		if !known {
			return s, true
		}
		return s, op.ReadFound == s.set && (!s.set || op.ReadValue == s.value)
	case OpCAS:
		matches := s.set && s.value == op.Expected
		if known && op.CASOK != matches {
			return s, false
		}
		if matches {
			return regState{value: op.Value, set: true}, true
		}
		return s, true
	}
	return s, false
}

// checkRegister runs a memoized Wing & Gong search for a linearization of ops.
func checkRegister(ops []*Operation, limit int) (ok, conclusive bool) {
	n := len(ops)
	words := (n + 63) / 64
	visited := make(map[string]struct{})
	states := 0
	key := func(done []uint64, s regState) string {
		var sb strings.Builder
		for _, w := range done {
			fmt.Fprintf(&sb, "%016x", w)
		}
		if s.set {
			sb.WriteString("|1|")
		} else {
			sb.WriteString("|0|")
		}
		sb.WriteString(s.value)
		return sb.String()
	}
	var search func(done []uint64, s regState) (bool, bool)
	search = func(done []uint64, s regState) (bool, bool) {
		states++
		if states > limit {
			return false, false
		}
		// Earliest return among remaining completed ops: any candidate must
		// have been invoked before it.
		minRet := int64(1<<62 - 1)
		remainingKnown := false
		for i, op := range ops {
			if done[i/64]&(1<<(i%64)) != 0 || op.status != opOK {
				continue
			}
			remainingKnown = true
			minRet = min(minRet, op.Return)
		}
		if !remainingKnown {
			return true, true // only pending ops left; they may never have happened
		}
		for i, op := range ops {
			if done[i/64]&(1<<(i%64)) != 0 || op.Call >= minRet {
				continue
			}
			ns, valid := step(s, op)
			if !valid {
				continue
			}
			next := slices.Clone(done)
			next[i/64] |= 1 << (i % 64)
			k := key(next, ns)
			if _, seen := visited[k]; seen {
				continue
			}
			visited[k] = struct{}{}
			found, concl := search(next, ns)
			if !concl {
				return false, false
			}
			if found {
				return true, true
			}
		}
		return false, true
	}
	return search(make([]uint64, words), regState{})
}
