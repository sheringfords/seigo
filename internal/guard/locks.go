package guard

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/tenancy"
)

// Locks are the locks of a request that has no run yet. They belong to the first
// dispatch that takes them, or are given back by Release.
type Locks struct {
	k     *Kernel
	mu    sync.Mutex
	fence *concurrency.FenceToken
	gone  bool
}

// take hands the locks over. held is false if there are none to hand over.
func (l *Locks) take() (fence *concurrency.FenceToken, held bool) {
	if l == nil {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gone {
		return nil, false
	}
	l.gone = true
	return l.fence, true
}

// Release gives the locks back if no dispatch took them.
func (l *Locks) Release(ctx context.Context) {
	if fence, held := l.take(); held {
		l.k.dropFence(ctx, fence)
	}
}

// WaitForLocks takes the locks of a request before it has a run, so that a call that
// is turned away leaves nothing behind. It returns nil without an error when nobody
// waits here: locks are not queued, the request needs none, or it names them wrongly,
// which CheckExecutionWithRefund says.
func (k *Kernel) WaitForLocks(req Request, gp config.GuardPolicy) (*Locks, error) {
	if !k.Concurrency.Queues() {
		return nil, nil
	}
	if keys, err := lockRequests(req, gp); err != nil || len(keys) == 0 {
		return nil, nil
	}
	fence, err := k.acquireLocks(req, gp)
	if err != nil {
		return nil, err
	}
	return &Locks{k: k, fence: fence}, nil
}

// lockRequests names the locks of a request: that of the operation of a pivot, and
// then the one that the caller named.
func lockRequests(req Request, gp config.GuardPolicy) ([]concurrency.LockRequest, error) {
	callerKey, base := strings.TrimSpace(req.ResourceKey), ""
	if gp.DefaultResourceFence {
		// RFC-002: a pivot is serialized per operation, whatever key the caller
		// names. Its key is a second lock beside this one, never a replacement:
		// two keys would otherwise be two independent fences for one effect.
		if base = PivotLockKey(req.DefaultResource); base == "" {
			return nil, fmt.Errorf("%w: a pivot needs the resource of its operation", ErrResourceConflict)
		}
	}
	if callerKey == base {
		callerKey = ""
	}
	if ReservedLockKey(callerKey) {
		return nil, fmt.Errorf("%w: the resource key is reserved for the server's own locks", ErrInvalidGuardInput)
	}
	var out []concurrency.LockRequest
	if base != "" {
		out = append(out, concurrency.LockRequest{ResourceKey: LockKey(req.Tenant, base)})
	}
	if callerKey != "" {
		// The expected version is that of the key the caller named.
		out = append(out, concurrency.LockRequest{ResourceKey: LockKey(req.Tenant, callerKey), ExpectedVersion: req.ExpectedVersion})
	} else if base != "" {
		out[0].ExpectedVersion = req.ExpectedVersion
	}
	if len(out) == 0 && gp.RequireFencing {
		return nil, fmt.Errorf("%w: resource_key fencing required by policy", ErrResourceConflict)
	}
	return out, nil
}

// acquireLocks takes the locks of a request, or none of them. AcquireAll sorts them,
// so that no two requests wait for each other. The first token, which the target
// gets to see, is that of the pivot if there is one.
func (k *Kernel) acquireLocks(req Request, gp config.GuardPolicy) (*concurrency.FenceToken, error) {
	keys, err := lockRequests(req, gp)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	ttl := req.LockTTL
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	ttl = min(max(ttl, req.MinLockTTL), concurrency.MaxLockTTL)
	who := concurrency.Claimant{RunID: randomID("fence_"), AgentID: req.AgentID, Tenant: req.Tenant}
	if who.AgentID == "" {
		who.AgentID = req.OwnerID
	}
	if who.Tenant == tenancy.Default {
		who.Tenant = ""
	}
	tokens, err := k.Concurrency.AcquireAll(req.context(), who, keys, ttl)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResourceConflict, err)
	}
	if len(tokens) > 1 {
		tokens[0].Narrower = &tokens[1]
	}
	return &tokens[0], nil
}
