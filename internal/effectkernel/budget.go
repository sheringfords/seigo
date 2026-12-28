package effectkernel

import (
	"context"
	"fmt"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

// Budget is what one dispatch holds: the locks of its resources and one call of its
// capability lease.
type Budget struct {
	fence *concurrency.FenceToken
	lease func(spent bool) error // nil when it was settled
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
// comes later changes nothing.
func (k *Kernel) SettleBudget(b *Budget, f Fate) error {
	if f == GivenUp || f == Claimed {
		if settle := b.lease; settle != nil {
			b.lease = nil
			if err := settle(f == Claimed); err != nil {
				_ = k.releaseFence(b, f)
				return fmt.Errorf("the lease stays charged for this call: %w", err)
			}
		}
	}
	return k.releaseFence(b, f)
}

func (k *Kernel) releaseFence(b *Budget, f Fate) error {
	fence := b.fence
	switch f {
	case GivenUp, NotApplied:
		b.fence = nil
		return k.Guards.AbortFence(fence)
	case Applied:
		b.fence = nil
		return k.Guards.CommitFence(fence)
	}
	return nil
}
