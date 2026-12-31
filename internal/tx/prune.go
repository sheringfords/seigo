package tx

import (
	"encoding/json"

	"github.com/sheringfords/seigo/internal/store"
)

// PruneHold keeps the runs of sagas that are not finished: whoever undoes one reads the
// runs of its steps and of its compensations.
func PruneHold() store.PruneHold {
	return store.PruneHold{Namespace: kvNamespace, Needs: func(txID string, raw []byte) ([]string, error) {
		var s Saga
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		if s.State == StateCommitted || s.State == StateCompensated {
			return nil, nil
		}
		var refs []string
		for id, st := range s.Steps {
			refs = append(refs, st.RunID, st.OperationKey)
			for n := range maxCompensationAttempts {
				refs = append(refs, compensationKey(txID, id, n+1))
			}
		}
		return refs, nil
	}}
}
