package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// lost makes an UNCERTAIN run that was sent once, a second ago.
func lost(t *testing.T, be store.Backend, name string) store.RunRecord {
	t.Helper()
	run := limited(t, be, name, time.Now().Add(-time.Second), 0, 30*time.Second)
	at := time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano)
	if ok, err := be.TransitionRunState(context.Background(), name, run.State, store.StateUncertain, "no answer", at); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	return stored(t, be, name)
}

// sentAgain sends run a second time, and loses the answer again.
func sentAgain(t *testing.T, be store.Backend, id *proof.Identity, name string, maxRetries int) bool {
	t.Helper()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	ok, err := be.ClaimAbsentRetry(context.Background(), id, name, 1, at, maxRetries, event(name, proof.EventProbeConfirmedAbsent, "absent"))
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return false
	}
	if ok, err := be.TransitionRunState(context.Background(), name, store.StateDispatched, store.StateUncertain, "no answer", at); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	return true
}

func decided(run store.RunRecord, disposition string) store.RunRecord {
	run.State, run.ReconciliationDisposition, run.ReconciliationReason, run.ReconciliationActor = store.StateReconciled, disposition, "looked", "op"
	run.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	run.ReconciledAt = run.UpdatedAt
	return run
}

// What an operator or a probe found is about the attempt that they looked at. A run
// that was sent again since then keeps its unknown outcome, and nothing is recorded.
func TestReconcileIsFencedOnWhatWasSeen(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), signer(t)
		for name, c := range map[string]struct {
			generation int64 // how far the generation that was seen is from the stored one
			seenAt     string
			settled    bool
		}{
			"as it is":         {settled: true},
			"older generation": {generation: -1},
			"newer generation": {generation: 1},
			"changed since":    {seenAt: "2026-01-01T00:00:00Z"},
		} {
			run := lost(t, be, name)
			if !sentAgain(t, be, id, name, 1) {
				t.Fatalf("%s: not sent again", name)
			}
			run = stored(t, be, name)
			seenAt := run.UpdatedAt
			if c.seenAt != "" {
				seenAt = c.seenAt
			}
			before, err := be.ListEvents(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			done := decided(run, store.DispositionFailed)
			done.DispatchGeneration += c.generation
			err = be.Reconcile(ctx, id, done, seenAt, event(name, proof.EventReconciled, "by hand"))
			after, listErr := be.ListEvents(ctx, name)
			if listErr != nil {
				t.Fatal(listErr)
			}
			got := stored(t, be, name)
			if c.settled {
				if err != nil || got.State != store.StateReconciled || len(after) != len(before)+1 {
					t.Errorf("%s: %s, %d events, %v", name, got.State, len(after)-len(before), err)
				}
				continue
			}
			if !errors.Is(err, store.ErrRunChanged) || got.State != store.StateUncertain || got.UpdatedAt != run.UpdatedAt || len(after) != len(before) {
				t.Errorf("%s: %s, %d events, %v", name, got.State, len(after)-len(before), err)
			}
			if c.generation == 0 {
				continue
			}
			// The probe has the same fence.
			ok, err := be.AutoReconcile(ctx, id, done, event(name, proof.EventProbeConfirmedAbsent, "absent"), event(name, proof.EventReconciled, "by probe"))
			if err != nil || ok || stored(t, be, name).State != store.StateUncertain {
				t.Errorf("%s: a probe of another attempt settled the run: %v %v", name, ok, err)
			}
		}
	})
}

// A run is sent again only as often as the caller of the store allows, however many
// ask at the same time.
func TestRetryCapHoldsInTheStore(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be, id := open(), signer(t)
		lost(t, be, "capped")
		if !sentAgain(t, be, id, "capped", store.MaxAbsentRetries) {
			t.Fatal("the first retry was refused")
		}
		if sentAgain(t, be, id, "capped", store.MaxAbsentRetries) {
			t.Error("the run was sent more often than allowed")
		}
		if run := stored(t, be, "capped"); run.RetryCount != store.MaxAbsentRetries || run.DispatchGeneration != 2 || run.State != store.StateUncertain {
			t.Errorf("%+v", run)
		}
	})
}
