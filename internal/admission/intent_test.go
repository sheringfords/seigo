package admission_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/store"
)

// intents makes calls whose equal ones have one name, as the routes do.
type intents struct {
	t   *testing.T
	be  store.Backend
	now time.Time
	id  config.EffectIdentity
}

func (w *intents) call(name string, occurrence int) admission.DerivedCall {
	return admission.DerivedCall{Name: name, Occurrence: occurrence, Identity: w.id, Keys: func(scope, occurrence int) ([]string, error) {
		keys := []string{fmt.Sprintf("%s/%d/%d", name, scope, occurrence)}
		if scope == 1 && occurrence == 1 {
			keys = append(keys, "old:"+name)
		}
		return keys, nil
	}}
}

func (w *intents) resolve(name string, occurrence int) (admission.Intent, error) {
	return admission.ResolveIntent(w.t.Context(), w.be, w.now, w.call(name, occurrence))
}

// is checks the key that a call gets, and the run that has it.
func (w *intents) is(what, name string, occurrence int, key, run string) admission.Intent {
	w.t.Helper()
	got, err := w.resolve(name, occurrence)
	id := ""
	if got.Run != nil {
		id = got.Run.ID
	}
	if err != nil || got.Key != key || id != run {
		w.t.Errorf("%s: key %q of run %q, want %q of %q: %v", what, got.Key, id, key, run, err)
	}
	return got
}

func (w *intents) run(id, key, state string, ended time.Time) {
	w.t.Helper()
	at := ended.UTC().Format(time.RFC3339Nano)
	if err := w.be.CreateRun(w.t.Context(), store.RunRecord{ID: id, ActionName: "pay", IdempotencyKey: key, InputHash: "h", State: state, CreatedAt: at, UpdatedAt: at}); err != nil {
		w.t.Fatal(err)
	}
}

func onEach(t *testing.T, test func(w *intents)) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		test(&intents{t: t, be: open(), now: time.Now(), id: config.EffectIdentity{Fields: []string{"order"}, Window: time.Hour}})
	})
}

// A derived key holds while its run is open, and for the window after that. Then an
// equal call is a new intent.
func TestDerivedKeyHasATimeScope(t *testing.T) {
	onEach(t, func(w *intents) {
		w.is("a first call", "a", 1, "a/1/1", "")
		for i, state := range []string{store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled} {
			name, run := fmt.Sprint("over", i), "run-"+state
			w.run(run, name+"/1/1", state, w.now.Add(-59*time.Minute))
			w.is(state+" within the window", name, 1, name+"/1/1", run)
			w.now = w.now.Add(2 * time.Minute)
			w.is(state+" after the window", name, 1, name+"/2/1", "")
			w.is(state+", asked again", name, 1, name+"/2/1", "")
			w.now = w.now.Add(-2 * time.Minute)
		}
		for i, state := range []string{store.StatePending, store.StateAwaitingApproval, store.StateDispatched, store.StateUncertain} {
			name, run := fmt.Sprint("open", i), "run-"+state
			w.run(run, name+"/1/1", state, w.now.Add(-1000*time.Hour))
			w.is(state+" for a long time", name, 1, name+"/1/1", run)
		}
		w.run("ahead", "ahead/1/1", store.StateReported, w.now.Add(1000*time.Hour))
		w.is("a clock that went back", "ahead", 1, "ahead/1/1", "ahead")

		// The next scope has a window of its own.
		w.run("second", "over0/2/1", store.StateReported, w.now)
		w.is("in the second scope", "over0", 1, "over0/2/1", "second")
		w.now = w.now.Add(2 * time.Hour)
		w.is("in the third scope", "over0", 1, "over0/3/1", "")
	})
}

// An occurrence belongs to the scope of the one before it, and the scope ends when all
// of them have been over for long enough.
func TestOccurrencesShareAScope(t *testing.T) {
	onEach(t, func(w *intents) {
		long := w.now.Add(-5 * time.Hour)
		w.run("one", "a/1/1", store.StateReported, long)
		if got := w.is("the second one", "a", 2, "a/1/2", ""); got.Previous == nil || got.Previous.ID != "one" {
			t.Errorf("the one before the second is %+v", got.Previous)
		}
		w.run("two", "a/1/2", store.StateUncertain, long)
		w.is("the first one, while the second is open", "a", 1, "a/1/1", "one")
		if got := w.is("one that skips", "a", 4, "a/1/4", ""); got.Previous != nil {
			t.Errorf("the one before the fourth is %+v", got.Previous)
		}

		w.run("b-one", "b/1/1", store.StateReported, long)
		w.run("b-two", "b/1/2", store.StateReported, w.now)
		w.is("the first one, while the second is recent", "b", 1, "b/1/1", "b-one")
		w.now = w.now.Add(2 * time.Hour)
		w.is("the first one, when both are over", "b", 1, "b/2/1", "")
		if got := w.is("the second one of the new scope", "b", 2, "b/2/2", ""); got.Previous != nil {
			t.Errorf("the one before it is %+v, of the scope before", got.Previous)
		}
	})
}

// Without a declared identity only the caller can say which intent a call is.
func TestCallWithoutIdentityNeedsAKey(t *testing.T) {
	onEach(t, func(w *intents) {
		w.id = config.EffectIdentity{}
		if _, err := w.resolve("a", 1); !errors.Is(err, admission.ErrIntentKeyRequired) {
			t.Errorf("a new call: %v", err)
		}
		// What an earlier version sent is found, and not sent again under another key.
		w.run("old", "old:b", store.StateUncertain, w.now.Add(-1000*time.Hour))
		if got := w.is("an open run of an earlier version", "b", 1, "old:b", "old"); !got.Legacy {
			t.Error("it is not said to be of an earlier version")
		}
		w.run("done", "c/1/1", store.StateReported, w.now.Add(-time.Hour))
		w.is("a recent one", "c", 1, "c/1/1", "done")
		w.now = w.now.Add(24 * time.Hour)
		if _, err := w.resolve("c", 1); !errors.Is(err, admission.ErrIntentKeyRequired) {
			t.Errorf("one that is long over: %v", err)
		}
		call := w.call("d", 1)
		call.ReadOnly = true
		if got, err := admission.ResolveIntent(t.Context(), w.be, w.now, call); err != nil || got.Key != "d/1/1" {
			t.Errorf("a read: %+v, %v", got, err)
		}
	})
}

// A run under the key of an earlier version may be of another caller.
func TestLegacyRunOfAnotherCallerIsPassedOver(t *testing.T) {
	onEach(t, func(w *intents) {
		w.run("theirs", "old:a", store.StateUncertain, w.now)
		call := w.call("a", 1)
		call.Mine = func(run store.RunRecord) bool { return run.ID != "theirs" }
		if got, err := admission.ResolveIntent(t.Context(), w.be, w.now, call); err != nil || got.Key != "a/1/1" || got.Run != nil {
			t.Errorf("%+v, %v", got, err)
		}
	})
}

// Of callers that come at once after the window, all are in the same new scope.
func TestCallersBeginOneScope(t *testing.T) {
	onEach(t, func(w *intents) {
		w.run("one", "a/1/1", store.StateReported, w.now.Add(-2*time.Hour))
		var wg sync.WaitGroup
		keys := make([]string, 8)
		for i := range keys {
			wg.Go(func() {
				got, err := w.resolve("a", 1)
				if err != nil {
					t.Error(err)
				}
				keys[i] = got.Key
			})
		}
		wg.Wait()
		for _, key := range keys {
			if key != "a/2/1" {
				t.Fatalf("keys %q", keys)
			}
		}
	})
}

// An action has no occurrences: every number has the same key.
func TestScopeOfACallWithoutOccurrences(t *testing.T) {
	onEach(t, func(w *intents) {
		w.run("one", "a/1/1", store.StateReported, w.now.Add(-2*time.Hour))
		call := w.call("a", 1)
		call.Keys = func(scope, _ int) ([]string, error) { return []string{fmt.Sprintf("a/%d/1", scope)}, nil }
		if got, err := admission.ResolveIntent(t.Context(), w.be, w.now, call); err != nil || got.Key != "a/2/1" || got.Run != nil {
			t.Errorf("%+v, %v", got, err)
		}
	})
}

// A scope that cannot be read says nothing about the calls that were made in it.
func TestUnreadableScopeIsAnError(t *testing.T) {
	onEach(t, func(w *intents) {
		for i, raw := range []string{`{`, `{"v":2,"scope":3}`, `{"v":1,"scope":0}`, `7`} {
			name := fmt.Sprint("n", i)
			if err := w.be.UpdateKV(context.Background(), "intent_scopes", name, func([]byte, bool) ([]byte, error) { return []byte(raw), nil }); err != nil {
				t.Fatal(err)
			}
			if got, err := w.resolve(name, 1); err == nil {
				t.Errorf("%s: %+v", raw, got)
			}
		}
	})
}
