package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// IntentScopes is the kv_state namespace of the scopes in force (admission.ResolveIntent).
// A name without an entry is in its first scope.
const IntentScopes = "intent_scopes"

// IntentScope is the scope that a derived key was made for. A run that has one is
// created only while that scope is in force: the look and the creation are two steps, and
// another caller can begin the next scope between them. The run would then be under a
// key that nobody finds again.
type IntentScope struct {
	Name  string `json:"-"`
	V     int    `json:"v"`
	Scope int    `json:"scope"`
}

// ErrIntentScopeEnded refuses a run whose scope ended before it was created. Nothing was
// stored.
var ErrIntentScopeEnded = errors.New("store: the scope of the intent ended before the run was created")

// ReadIntentScope reads an entry of IntentScopes. raw is empty if there is none.
func ReadIntentScope(raw []byte) (int, error) {
	if len(raw) == 0 {
		return 1, nil
	}
	var at IntentScope
	if err := json.Unmarshal(raw, &at); err != nil || at.V != 1 || at.Scope < 1 {
		return 0, errors.New("the scope of the intent cannot be read")
	}
	return at.Scope, nil
}

// checkIntentScope runs in the transaction that creates r, which holds the lock that
// UpdateKV takes for the entry.
func checkIntentScope(ctx context.Context, tx shadowTx, r RunRecord) error {
	if r.Scope == nil {
		return nil
	}
	var raw string
	if err := tx.query(ctx, `SELECT value_json FROM kv_state WHERE namespace = $1 AND key = $2`, func(scan func(...any) error) error { return scan(&raw) },
		IntentScopes, r.Scope.Name); err != nil {
		return err
	}
	now, err := ReadIntentScope([]byte(raw))
	if err == nil && now != r.Scope.Scope {
		err = fmt.Errorf("%w: it was scope %d, and scope %d is in force", ErrIntentScopeEnded, r.Scope.Scope, now)
	}
	return err
}
