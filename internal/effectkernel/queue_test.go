package effectkernel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

// A call that waits for its lock has no run until it has the lock. If it is refused
// afterwards, the lock is free again.
func TestQueuedCallHasNoRun(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id, to := context.Background(), open(), testIdentity(t), &target{}
		k := process(be, id, "one", 0)
		QueueLocks(k.Guards, &config.Config{ConcurrencyMode: config.ModeFIFO, ConcurrencyQueue: &config.QueueConfig{QueueTimeout: "50ms"}})
		submit := func(k *Kernel, key string, call *testCall) Outcome {
			call.target = to
			p := propose(k, key, call)
			p.Guard.ResourceKey = "account"
			guard.PersistToInputs(p.Run.Inputs, p.Guard)
			return k.Submit(ctx, p)
		}
		lock := func() func() {
			tok, err := k.Guards.Concurrency.Acquire(guard.LockKey("", "account"), "other-run", "other", 0, time.Minute)
			if err != nil {
				t.Fatalf("the lock is not free: %v", err)
			}
			return func() { _ = k.Guards.Concurrency.Abort(tok) }
		}

		unlock := lock()
		out := submit(k, "late", &testCall{})
		if out.Kind != GuardRefused || !errors.Is(out.Err, guard.ErrQueueShed) || out.Run.ID != "" {
			t.Fatalf("%+v", out)
		}
		if _, err := be.GetRunByIdempotencyKey(ctx, "late"); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("it left a run: %v", err)
		}
		// Without a queue the same key gets a run, which keeps its state when a later
		// attempt waits in vain.
		if out = submit(process(be, id, "two", 0), "late", &testCall{}); out.Kind != GuardRefused || errors.Is(out.Err, guard.ErrQueueShed) {
			t.Fatalf("%+v", out)
		}
		before := runOf(t, be, "late")
		out = submit(k, "late", &testCall{})
		if after := runOf(t, be, "late"); !errors.Is(out.Err, guard.ErrQueueShed) || after.State != before.State || after.State != store.StateRetryableConflict {
			t.Fatalf("%+v; the run was %s and is %s", out, before.State, after.State)
		}
		unlock()

		// Refused with the lock in hand.
		no := func() *admission.Refusal { return &admission.Refusal{Code: "no", Detail: "no"} }
		if out = submit(k, "refused", &testCall{gate: no}); out.Kind == Sent {
			t.Fatalf("%+v", out)
		}
		lock()()
		// The run cannot be created.
		p := propose(k, "no-run", &testCall{target: to})
		p.Guard.ResourceKey, p.Run.ID = "account", runOf(t, be, "refused").ID
		if out = k.Submit(ctx, p); out.Err == nil || out.Kind == Sent {
			t.Fatalf("%+v", out)
		}
		lock()()
		// To be approved first: nobody waits for the lock, and nobody has it.
		unlock = lock()
		if out = submit(k, "held", &testCall{terms: Terms{RequireApproval: true}}); out.Err != nil || runOf(t, be, "held").State != store.StateAwaitingApproval {
			t.Fatalf("%+v", out)
		}
		unlock()
		if out = submit(k, "late", &testCall{}); out.Kind != Sent || to.calls() != 1 {
			t.Fatalf("again: %+v", out)
		}
		lock()()
	})
}
