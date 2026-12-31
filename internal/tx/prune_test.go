package tx

import (
	"encoding/json"
	"slices"
	"testing"
)

// A saga that is not finished needs the runs of its steps, by ID and by key, and those of
// every attempt to undo them. One that cannot be read stops the prune.
func TestPruneHold(t *testing.T) {
	hold := PruneHold()
	if hold.Namespace != kvNamespace {
		t.Fatal(hold.Namespace)
	}
	for state, needed := range map[string]bool{StateOpen: true, StateCompensating: true, StateAborted: true, "NEW": true, StateCommitted: false, StateCompensated: false} {
		raw, err := json.Marshal(Saga{TxID: "t1", State: state, Steps: map[string]*Step{"a": {ID: "a", RunID: "run-a", OperationKey: "op-a"}}})
		if err != nil {
			t.Fatal(err)
		}
		refs, err := hold.Needs("t1", raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range []string{"run-a", "op-a", compensationKey("t1", "a", 1), compensationKey("t1", "a", maxCompensationAttempts)} {
			if slices.Contains(refs, ref) != needed {
				t.Errorf("%s: %s in %v", state, ref, refs)
			}
		}
	}
	if _, err := hold.Needs("t1", []byte("{")); err == nil {
		t.Error("an unreadable saga needs nothing")
	}
}
