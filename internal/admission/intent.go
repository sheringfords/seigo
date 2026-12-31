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
//
// A caller looks first and creates its run later. The store creates the run only while
// its scope is in force, and nextScope looks at the runs again under the same lock, so a
// run is never under a key of a scope that is over.

// ErrIntentKeyRequired refuses a write that names no intent.
var ErrIntentKeyRequired = errors.New("the write has no intent key, and no effect_identity is declared for it")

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
	// Scope is the condition under which a run may be created with Key.
	Scope *store.IntentScope
	// Legacy says that an earlier version made the key.
	Legacy bool
	// Previous is the run of the occurrence before this one, or nil.
	Previous *store.RunRecord

	// pruned is the store.PrunedError of Run, which then has nothing but its state.
	pruned error
}

// ResolveIntent finds the key of a call that came without one.
func ResolveIntent(ctx context.Context, be store.Backend, now time.Time, call DerivedCall) (Intent, error) {
	look := func(key string) (*store.RunRecord, error) { return be.GetRunByIdempotencyKey(ctx, key) }
	occurrence := max(call.Occurrence, 1)
	window := call.Identity.Window
	if window <= 0 {
		window = config.DefaultIdentityWindow
	}
	scope, err := currentScope(ctx, be, call.Name)
	if err != nil {
		return Intent{}, err
	}
	if len(call.Identity.Fields) == 0 && !call.ReadOnly {
		// This very call may have been sent before, by an earlier version or while an
		// identity was declared, and its outcome may be open.
		found, err := call.find(look, scope, occurrence)
		if err == nil && found.Run == nil && scope > 1 {
			found, err = call.find(look, 1, occurrence)
		}
		if err == nil && (found.Run == nil || overFor(*found.Run, now, window)) {
			err = ErrIntentKeyRequired
		}
		if err == nil {
			err = found.pruned
		}
		return found, err
	}
	// Only a first occurrence can begin a scope. A later one belongs to the scope of
	// the one before it.
	if occurrence == 1 {
		ended, err := call.ended(look, scope, now, window)
		if err != nil {
			return Intent{}, err
		}
		if ended {
			if scope, err = nextScope(ctx, be, call, scope, now, window); err != nil {
				return Intent{}, err
			}
		}
	}
	found, err := call.find(look, scope, occurrence)
	if err == nil {
		err = found.pruned
	}
	if err != nil || occurrence == 1 {
		return found, err
	}
	previous, err := call.find(look, scope, occurrence-1)
	if err == nil {
		err = previous.pruned
	}
	found.Previous = previous.Run
	return found, err
}

// lookup finds the run that has a key.
type lookup func(key string) (*store.RunRecord, error)

func (call DerivedCall) find(look lookup, scope, occurrence int) (Intent, error) {
	keys, err := call.Keys(scope, occurrence)
	if err != nil {
		return Intent{}, err
	}
	found := Intent{Key: keys[0], Scope: &store.IntentScope{Name: call.Name, V: 1, Scope: scope}}
	for i, key := range keys {
		run, err := look(key)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		// A pruned run is over, so it can end its scope. It answers no call.
		var pruned error
		if left := store.PrunedRun(err); left != nil {
			run, pruned, err = left, err, nil
		}
		if err != nil {
			return Intent{}, fmt.Errorf("look up the operation key: %w", err)
		}
		if i == 0 || pruned != nil || call.Mine == nil || call.Mine(*run) {
			found.Key, found.Run, found.Legacy, found.pruned = key, run, i > 0, pruned
			break
		}
	}
	return found, nil
}

// ended reports whether the scope has runs and all of them have been over for the window.
func (call DerivedCall) ended(look lookup, scope int, now time.Time, window time.Duration) (ended bool, err error) {
	for n, last := 1, ""; ; n++ {
		found, err := call.find(look, scope, n)
		if err != nil {
			return false, err
		}
		if found.Run == nil || found.Key == last {
			return ended, nil // the call has no such occurrence
		}
		last = found.Key
		if ended = overFor(*found.Run, now, window); !ended {
			return false, nil
		}
	}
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

func currentScope(ctx context.Context, be store.Backend, name string) (int, error) {
	raw, _, err := be.GetKV(ctx, store.IntentScopes, name)
	if err != nil {
		return 0, fmt.Errorf("read the scope of the intent: %w", err)
	}
	return store.ReadIntentScope(raw)
}

// nextScope ends the scope that was seen, unless it has got a run since then that is not
// over. Of callers that do so at once the first one decides, and all get the same new
// scope.
func nextScope(ctx context.Context, be store.Backend, call DerivedCall, seen int, now time.Time, window time.Duration) (scope int, err error) {
	err = be.UpdateKVWithRuns(ctx, store.IntentScopes, call.Name, func(runs store.RunView, cur []byte, _ bool) (_ []byte, err error) {
		if scope, err = store.ReadIntentScope(cur); err != nil {
			return nil, err
		}
		if scope == seen {
			ended, err := call.ended(func(key string) (*store.RunRecord, error) { return runs.RunByKey(ctx, key) }, seen, now, window)
			if err != nil {
				return nil, err
			}
			if ended {
				scope++
			}
		}
		return json.Marshal(store.IntentScope{V: 1, Scope: scope})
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
