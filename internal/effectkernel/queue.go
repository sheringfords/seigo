package effectkernel

import (
	"context"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
)

// QueueLocks lets the calls of a process wait in line for a lock that is held, if the
// configuration says concurrency_mode: fifo.
func QueueLocks(g *guard.Kernel, cfg *config.Config) {
	q, err := cfg.LockQueue()
	if err != nil || !q.FIFO { // Validate refuses a bad one
		return
	}
	g.Concurrency.UseQueue(concurrency.QueueOptions{Depth: q.Depth, PerTenant: q.PerTenant, Timeout: q.Timeout,
		Shedder: func() concurrency.Shedder { return admission.NewCoDel(q.Target, q.Interval) }})
}

// waitForLocks waits in line before there is a run, so that a call which is turned
// away has left nothing behind. A call that will not be sent now does not wait: its
// key has a run that is over or under way, or a person has to approve it. Whatever
// this misjudges waits where the locks are taken otherwise, and then has a run.
func (k *Kernel) waitForLocks(ctx context.Context, p *Proposal) (*guard.Locks, error) {
	if !k.Guards.Concurrency.Queues() {
		return nil, nil
	}
	t := p.Call.Terms(p.Run)
	if t.PrepareOnly { // the claim waits
		return nil, nil
	}
	if p.Inline == nil {
		res, err := policy.Decide(t.Policy, t.Params, t.RequireApproval)
		if err != nil || res.Decision != policy.DecisionAllow || config.RulesFor(t.Effect).ForceApproval {
			return nil, nil
		}
	}
	if _, err := k.Store.GetRunByIdempotencyKey(ctx, p.Run.IdempotencyKey); err == nil {
		return nil, nil
	}
	req := p.Guard
	req.Context, req.MinLockTTL = ctx, t.Timeout+leaseSlack
	return k.Guards.WaitForLocks(req, t.Guard)
}
