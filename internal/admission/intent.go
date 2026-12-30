package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Which intent a write belongs to (RFC-006).
//
// Two equal calls are one intent that was sent twice, or two intents. The call itself
// does not say which, so the caller has to: with a key of its own. Where the operator
// declares an effect_identity, Seigo derives the key from the call instead. Such a key
// holds for a time only. It has a scope, a number that begins at 1. A scope ends when
// every run in it has been over for the effect_identity_window, and the next equal call
// is a new intent, in the next scope. While a run is open its scope does not end, so
// nothing that may still take effect is forgotten.

// ErrIntentKeyRequired refuses a write that names no intent.
var ErrIntentKeyRequired = errors.New("the write has no intent key, and no effect_identity is declared for it")

// scopeNamespace is the kv_state namespace of the scopes in force. A name without an
// entry is in its first scope, whose key is the one that has no scope at all: runs of
// earlier versions are in it.
const scopeNamespace = "intent_scopes"

type intentScope struct {
	V     int `json:"v"`
	Scope int `json:"scope"`
}

// DerivedCall is a call without a key of its own.
type DerivedCall struct {
	// Name is the key of the first occurrence in the first scope, with its tenant.
	Name string
	// Keys returns the key of an occurrence in a scope, and after it the keys that
	// earlier versions gave to it.
	Keys func(scope, occurrence int) ([]string, error)
	// Occurrence is from 1.
	Occurrence int
	// Identity is the declared one. Without fields the call needs a key of its own.
	Identity config.EffectIdentity
	// ReadOnly says that the call changes nothing, so that it needs no declaration.
	ReadOnly bool
	// Mine reports whether a run under the key of an earlier version is the caller's.
	Mine func(store.RunRecord) bool
}

// Intent is what ResolveIntent found.
type Intent struct {
	Key string
	// Run is the run that has the key already, or nil.
	Run *store.RunRecord
	// Legacy says that an earlier version made the key.
	Legacy bool
	// Previous is the run of the occurrence before this one, or nil.
	Previous *store.RunRecord
}

// ResolveIntent finds the key of a call that came without one.
func ResolveIntent(ctx context.Context, be store.Backend, now time.Time, call DerivedCall) (Intent, error) {
	find := func(scope, occurrence int) (Intent, error) {
		keys, err := call.Keys(scope, occurrence)
		if err != nil {
			return Intent{}, err
		}
		for i, key := range keys {
			run, err := be.GetRunByIdempotencyKey(ctx, key)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return Intent{}, fmt.Errorf("look up the operation key: %w", err)
			}
			if i == 0 || call.Mine == nil || call.Mine(*run) {
				return Intent{Key: key, Run: run, Legacy: i > 0}, nil
			}
		}
		return Intent{Key: keys[0]}, nil
	}
	occurrence := max(call.Occurrence, 1)
	window := call.Identity.Window
	if window <= 0 {
		window = config.DefaultIdentityWindow
	}
	if len(call.Identity.Fields) == 0 && !call.ReadOnly {
		// An earlier version may have sent this very call, and its outcome may be open.
		found, err := find(1, occurrence)
		if err == nil && (found.Run == nil || overFor(*found.Run, now, window)) {
			err = ErrIntentKeyRequired
		}
		return found, err
	}
	scope, err := currentScope(ctx, be, call.Name)
	if err != nil {
		return Intent{}, err
	}
	// Only a first occurrence can begin a scope. A later one belongs to the scope of
	// the one before it.
	if occurrence == 1 {
		ended, last := false, ""
		for n := 1; ; n++ {
			found, err := find(scope, n)
			if err != nil {
				return Intent{}, err
			}
			if found.Run == nil || found.Key == last {
				break // the call has no such occurrence
			}
			last = found.Key
			if ended = overFor(*found.Run, now, window); !ended {
				break
			}
		}
		if ended {
			if scope, err = nextScope(ctx, be, call.Name, scope); err != nil {
				return Intent{}, err
			}
		}
	}
	found, err := find(scope, occurrence)
	if err != nil || occurrence == 1 {
		return found, err
	}
	previous, err := find(scope, occurrence-1)
	found.Previous = previous.Run
	return found, err
}

// overFor reports whether run has been over for longer than window. A clock that went
// back does not say so.
func overFor(run store.RunRecord, now time.Time, window time.Duration) bool {
	switch run.State {
	case store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled:
	default:
		return false
	}
	ended, err := time.Parse(time.RFC3339Nano, run.UpdatedAt)
	return err == nil && now.Sub(ended) > window
}

func readScope(raw []byte) (int, error) {
	var at intentScope
	if err := json.Unmarshal(raw, &at); err != nil || at.V != 1 || at.Scope < 1 {
		return 0, errors.New("the scope of the intent cannot be read")
	}
	return at.Scope, nil
}

func currentScope(ctx context.Context, be store.Backend, name string) (int, error) {
	raw, ok, err := be.GetKV(ctx, scopeNamespace, name)
	if err != nil {
		return 0, fmt.Errorf("read the scope of the intent: %w", err)
	}
	if !ok || len(raw) == 0 {
		return 1, nil
	}
	return readScope(raw)
}

// nextScope ends the scope that was seen. Of callers that do so at once the first one
// decides, and all get the same new scope.
func nextScope(ctx context.Context, be store.Backend, name string, seen int) (scope int, err error) {
	err = be.UpdateKV(ctx, scopeNamespace, name, func(cur []byte, exists bool) ([]byte, error) {
		scope = 1
		if exists && len(cur) > 0 {
			var err error
			if scope, err = readScope(cur); err != nil {
				return nil, err
			}
		}
		if scope == seen {
			scope++
		}
		return json.Marshal(intentScope{V: 1, Scope: scope})
	})
	if err != nil {
		return 0, fmt.Errorf("begin a new scope of the intent: %w", err)
	}
	return scope, nil
}

// ToldToAskAgain reports whether a caller of run was ever answered with something else
// than its outcome, because it waited for a person or its outcome was open. Whoever
// sends such a call again asks for the answer, and does not repeat the effect.
func ToldToAskAgain(ctx context.Context, be store.Backend, run store.RunRecord) (bool, error) {
	events, err := be.ListEvents(ctx, run.ID)
	if err != nil {
		return false, err
	}
	for _, ev := range events {
		if ev.EventType == proof.EventApprovalRequested || ev.EventType == proof.EventUncertain {
			return true, nil
		}
	}
	return false, nil
}
