package guard_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// A pivot has the lock of its operation beside the one that the caller named. The
// target gets the token of the operation, whichever of the two sorts first, and the
// version that the caller expects is that of its own key.
func TestLocksOfAPivot(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k := guard.New(st, id)
	k.Concurrency.UseQueue(concurrency.QueueOptions{Depth: 4, PerTenant: 4, Timeout: 20 * time.Millisecond})
	gp := config.GuardPolicy{DefaultResourceFence: true}
	pivot := guard.LockKey("", guard.PivotLockKey("pay"))
	for _, key := range []string{"a", "z"} { // "effect:" is between them
		req := guard.Request{AgentID: "agent", ActionName: "pay", DefaultResource: "pay", ResourceKey: key, ExpectedVersion: 7}
		if _, err := k.WaitForLocks(req, gp); !errors.Is(err, concurrency.ErrStaleVersion) {
			t.Fatalf("%s: a version that nobody wrote: %v", key, err)
		}
		req.ExpectedVersion = 0
		locks, err := k.WaitForLocks(req, gp)
		if err != nil || locks == nil {
			t.Fatal(locks, err)
		}
		other := guard.Request{AgentID: "other", ActionName: "pay", DefaultResource: "pay"}
		if _, err := k.WaitForLocks(other, gp); !errors.Is(err, guard.ErrQueueShed) || !errors.Is(err, guard.ErrResourceConflict) {
			t.Fatalf("%s: beside another pivot of the operation: %v", key, err)
		}
		req.Locks = locks
		tok, err := k.CheckExecutionAndAcquire(req, gp, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tok.ResourceKey != pivot || tok.Narrower == nil || tok.Narrower.ResourceKey != guard.LockKey("", key) {
			t.Errorf("%s: %+v", key, tok)
		}
		locks.Release(t.Context()) // they belong to the dispatch now
		if err := k.Concurrency.ValidateFence(t.Context(), *tok); err != nil {
			t.Errorf("%s: %v", key, err)
		}
		if err := k.AbortFence(t.Context(), tok); err != nil {
			t.Fatal(err)
		}
		// Nobody took these, so they are free after Release.
		req.Locks = nil
		if locks, err = k.WaitForLocks(req, gp); err != nil {
			t.Fatal(err)
		}
		locks.Release(t.Context())
		locks.Release(t.Context())
		if locks, err = k.WaitForLocks(req, gp); err != nil {
			t.Fatalf("%s: after Release: %v", key, err)
		}
		locks.Release(t.Context())
	}
}
