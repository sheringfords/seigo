package effectkernel

import (
	"context"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/store"
)

// Budget is what one dispatch holds: the locks of its resources and one call of its
// capability lease.
type Budget struct {
	fence *concurrency.FenceToken
	lease func(ctx context.Context, spent bool) error // nil when it was settled
}

// Fate is what became of the dispatch that a Budget was reserved for.
type Fate int

const (
	// GivenUp: this process did not get the run. The locks are free again, and the
	// lease gets its call back unless somebody else sends it.
	GivenUp Fate = iota
	// Claimed: the call of the lease is spent, whatever comes next.
	Claimed
	// NotApplied: the target has not changed. The locks are free again.
	NotApplied
	// Applied: the locks are committed, so the next holder gets a higher version.
	Applied
	// Unknown: the write may still arrive. The locks stay until they expire.
	Unknown
)

// ReserveBudget takes the locks and charges the lease for the next dispatch of run.
// The charge belongs to that dispatch: to reserve it again, after a crash or in a
// race with another process, costs nothing.
func (k *Kernel) ReserveBudget(ctx context.Context, run store.RunRecord, req guard.Request, t Terms) (*Budget, error) {
	req.Context = ctx
	req.Budget = fmt.Sprintf("%s/%d", run.ID, run.DispatchGeneration+1)
	req.MinLockTTL = t.Timeout + leaseSlack
	fence, lease, err := k.Guards.CheckExecutionWithRefund(req, t.Guard, t.Params)
	if err != nil {
		return nil, err
	}
	return &Budget{fence: fence, lease: lease}, nil
}

// SettleBudget says what became of the dispatch. Each part is settled once: what
// comes later changes nothing. It belongs to the caller of ctx, and is tried also when that
// one has gone, for a limited time.
func (k *Kernel) SettleBudget(ctx context.Context, b *Budget, f Fate) error {
	ctx, cancel := store.Detached(ctx)
	defer cancel()
	if f == GivenUp || f == Claimed {
		if settle := b.lease; settle != nil {
			b.lease = nil
			if err := settle(ctx, f == Claimed); err != nil {
				return errors.Join(fmt.Errorf("the lease stays charged for this call: %w", err), k.releaseFence(ctx, b, f))
			}
		}
	}
	return k.releaseFence(ctx, b, f)
}

// settleBudget is SettleBudget where the answer to the caller is the same either way.
// What could not be written errs on the safe side: a lock stays until it expires, and
// a lease keeps its charge. The operator is told, because both hold up later calls.
func (k *Kernel) settleBudget(ctx context.Context, run store.RunRecord, b *Budget, f Fate) {
	if err := k.SettleBudget(ctx, b, f); err != nil {
		k.notSettled(run, err)
	}
}

func (k *Kernel) notSettled(run store.RunRecord, err error) {
	logging.Or(k.Log).Warn("the lock or the lease of a run could not be settled", "run_id", run.ID, "error", err)
}

func (k *Kernel) releaseFence(ctx context.Context, b *Budget, f Fate) error {
	fence := b.fence
	switch f {
	case GivenUp, NotApplied:
		b.fence = nil
		return k.Guards.AbortFence(ctx, fence)
	case Applied:
		b.fence = nil
		return k.Guards.CommitFence(ctx, fence)
	}
	return nil
}
