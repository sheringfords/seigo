package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func scopeIs(raw string) func([]byte, bool) ([]byte, error) {
	return func([]byte, bool) ([]byte, error) { return []byte(raw), nil }
}

// creations are the ways in which a run is made.
func creations(be store.Backend, id *proof.Identity) map[string]func(store.RunRecord) (bool, error) {
	ctx := context.Background()
	return map[string]func(store.RunRecord) (bool, error){
		"CreateRun": func(r store.RunRecord) (bool, error) { err := be.CreateRun(ctx, r); return err == nil, err },
		"CreateRunIfNotExists": func(r store.RunRecord) (bool, error) {
			_, created, err := be.CreateRunIfNotExists(ctx, r)
			return created, err
		},
		"CreateRunWithEventIfNotExists": func(r store.RunRecord) (bool, error) {
			_, created, err := be.CreateRunWithEventIfNotExists(ctx, id, r, store.AdmittedEvent(r, "test"))
			return created, err
		},
	}
}

func inScope(id, name string, scope int) store.RunRecord {
	at := time.Now().UTC().Format(time.RFC3339Nano)
	return store.RunRecord{ID: id, ActionName: "pay", IdempotencyKey: "key-" + id, InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at,
		Scope: &store.IntentScope{Name: name, Scope: scope}}
}

// A run is created in the scope that is in force, or not at all.
func TestRunIsCreatedInItsScopeOnly(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be := context.Background(), open()
		for how, create := range creations(be, signer(t)) {
			if ok, err := create(inScope(how+"-a", how, 1)); err != nil || !ok {
				t.Fatalf("%s in the first scope: %v %v", how, ok, err)
			}
			if err := be.UpdateKV(ctx, store.IntentScopes, how, scopeIs(`{"v":1,"scope":2}`)); err != nil {
				t.Fatal(err)
			}
			if ok, err := create(inScope(how+"-b", how, 1)); ok || !errors.Is(err, store.ErrIntentScopeEnded) {
				t.Errorf("%s in a scope that is over: %v %v", how, ok, err)
			}
			if _, err := be.GetRunByID(ctx, how+"-b"); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s left a run: %v", how, err)
			}
			if ok, err := create(inScope(how+"-c", how, 2)); err != nil || !ok {
				t.Errorf("%s in the second scope: %v %v", how, ok, err)
			}
			if how != "CreateRun" {
				// Its run is there already, so nothing is created.
				if ok, err := create(inScope(how+"-a", how, 1)); err != nil || ok {
					t.Errorf("%s of a run that exists: %v %v", how, ok, err)
				}
			}
			if err := be.UpdateKV(ctx, store.IntentScopes, how, scopeIs(`{`)); err != nil {
				t.Fatal(err)
			}
			if ok, err := create(inScope(how+"-d", how, 2)); ok || err == nil {
				t.Errorf("%s in a scope that cannot be read: %v %v", how, ok, err)
			}
		}
	})
}

// While somebody changes the scope, a run waits for what comes of it.
func TestRunWaitsForItsScope(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be := context.Background(), open()
		for how, create := range creations(be, signer(t)) {
			type result struct {
				ok  bool
				err error
			}
			done := make(chan result, 1)
			err := be.UpdateKV(ctx, store.IntentScopes, how, func([]byte, bool) ([]byte, error) {
				go func() {
					ok, err := create(inScope(how, how, 1))
					done <- result{ok, err}
				}()
				select {
				case got := <-done:
					t.Errorf("%s did not wait: %v %v", how, got.ok, got.err)
					done <- got
				case <-time.After(300 * time.Millisecond):
				}
				return []byte(`{"v":1,"scope":2}`), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := <-done; got.ok || !errors.Is(got.err, store.ErrIntentScopeEnded) {
				t.Errorf("%s after the scope ended: %v %v", how, got.ok, got.err)
			}
		}
	})
}
