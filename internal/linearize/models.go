package linearize

import (
	"fmt"
	"sort"
	"strings"
)

// Budget outcomes, mirroring the store's capability lease errors.
const (
	BudgetOK        = "ok"
	BudgetExhausted = "exhausted"
	BudgetRevoked   = "revoked"
)

// BudgetOp kinds.
const (
	BudgetConsume = "consume"
	BudgetRevoke  = "revoke"
	BudgetRead    = "read"
)

// BudgetInput is one operation on a capability delegation tree.
type BudgetInput struct {
	Kind  string
	Lease string
}

// BudgetOutput is its observed result.
type BudgetOutput struct {
	Result  string
	Used    int  // read only
	Revoked bool // read only
}

// BudgetState is the coupled state of every lease in one tree.
type BudgetState struct {
	Used    map[string]int
	Revoked map[string]bool
}

// BudgetTree describes leases, their caps and each lease's ancestor chain
// (root first), matching store.ConsumeLeaseCall(lease, ancestors).
type BudgetTree struct {
	Max       map[string]int
	Ancestors map[string][]string
}

// BudgetModel is the sequential spec of capability consumption with a
// shared ancestor budget (invariant I4): a consume of a leaf checks every
// lease in [ancestors..., leaf] in that order — revoked first, then
// exhausted — and on success charges all of them atomically.
func BudgetModel(tree BudgetTree) Model[BudgetState, BudgetInput, BudgetOutput] {
	return Model[BudgetState, BudgetInput, BudgetOutput]{
		Init: func() BudgetState { return BudgetState{Used: map[string]int{}, Revoked: map[string]bool{}} },
		Apply: func(s BudgetState, in BudgetInput) (BudgetOutput, BudgetState) {
			switch in.Kind {
			case BudgetRead:
				return BudgetOutput{Result: BudgetOK, Used: s.Used[in.Lease], Revoked: s.Revoked[in.Lease]}, s
			case BudgetRevoke:
				n := s.clone()
				n.Revoked[in.Lease] = true
				return BudgetOutput{Result: BudgetOK}, n
			}
			chain := append(append([]string(nil), tree.Ancestors[in.Lease]...), in.Lease)
			for _, id := range chain {
				if s.Revoked[id] {
					return BudgetOutput{Result: BudgetRevoked}, s
				}
				if s.Used[id] >= tree.Max[id] {
					return BudgetOutput{Result: BudgetExhausted}, s
				}
			}
			n := s.clone()
			for _, id := range chain {
				n.Used[id]++
			}
			return BudgetOutput{Result: BudgetOK}, n
		},
		Equal: func(a, b BudgetOutput) bool { return a == b },
		Key: func(s BudgetState) string {
			keys := make([]string, 0, len(s.Used)+len(s.Revoked))
			for k := range s.Used {
				keys = append(keys, k)
			}
			for k := range s.Revoked {
				if _, ok := s.Used[k]; !ok {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var sb strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&sb, "%s=%d/%t;", k, s.Used[k], s.Revoked[k])
			}
			return sb.String()
		},
		Describe: func(in BudgetInput, out BudgetOutput) string {
			if in.Kind == BudgetRead {
				return fmt.Sprintf("read(%s) -> used=%d revoked=%t", in.Lease, out.Used, out.Revoked)
			}
			return fmt.Sprintf("%s(%s) -> %s", in.Kind, in.Lease, out.Result)
		},
	}
}

func (s BudgetState) clone() BudgetState {
	n := BudgetState{Used: make(map[string]int, len(s.Used)), Revoked: make(map[string]bool, len(s.Revoked))}
	for k, v := range s.Used {
		n.Used[k] = v
	}
	for k, v := range s.Revoked {
		n.Revoked[k] = v
	}
	return n
}

// AdmitInput is one durable-identity admission (invariant I1): create a run
// for an operation key unless one exists.
type AdmitInput struct {
	Key   string
	RunID string
}

// AdmitOutput is the admitted run and whether this call created it.
type AdmitOutput struct {
	RunID   string
	Created bool
}

// AdmissionModel is the sequential spec of store.CreateRunIfNotExists: the
// first call for a key creates its run; every later call returns that run.
func AdmissionModel() Model[map[string]string, AdmitInput, AdmitOutput] {
	return Model[map[string]string, AdmitInput, AdmitOutput]{
		Init: func() map[string]string { return map[string]string{} },
		Apply: func(s map[string]string, in AdmitInput) (AdmitOutput, map[string]string) {
			if id, ok := s[in.Key]; ok {
				return AdmitOutput{RunID: id}, s
			}
			n := make(map[string]string, len(s)+1)
			for k, v := range s {
				n[k] = v
			}
			n[in.Key] = in.RunID
			return AdmitOutput{RunID: in.RunID, Created: true}, n
		},
		Equal: func(a, b AdmitOutput) bool { return a == b },
		Key: func(s map[string]string) string {
			keys := make([]string, 0, len(s))
			for k := range s {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var sb strings.Builder
			for _, k := range keys {
				fmt.Fprintf(&sb, "%s=%s;", k, s[k])
			}
			return sb.String()
		},
		Describe: func(in AdmitInput, out AdmitOutput) string {
			return fmt.Sprintf("admit(%s,%s) -> %s created=%t", in.Key, in.RunID, out.RunID, out.Created)
		},
	}
}
