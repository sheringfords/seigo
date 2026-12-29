package concurrency

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrResourceConflict = errors.New("resource conflict: another mutation holds an active lock on this resource_key")
	ErrStaleVersion     = errors.New("stale version: resource_key was modified by another agent")
	ErrInvalidFence     = errors.New("invalid or expired fencing token")
)

const (
	kvNamespace = "resource_locks"
	MaxLockTTL  = 5 * time.Minute
)

// FenceToken proves exclusive serializable ownership of a resource_key at a monotonic epoch.
type FenceToken struct {
	ResourceKey string    `json:"resource_key"`
	HolderRunID string    `json:"holder_run_id"`
	AgentID     string    `json:"agent_id,omitempty"`
	Version     uint64    `json:"version"`
	FenceEpoch  uint64    `json:"fence_epoch"`
	ExpiresAt   time.Time `json:"expires_at"`
	// TTL is how long the lock was good for when it was taken. The holder measures
	// it on its own clock: ExpiresAt is in the time of the store.
	TTL time.Duration `json:"-"`
	// Narrower is a lock taken together with this one, on a key that the caller
	// chose. The two are committed, aborted and renewed together.
	Narrower *FenceToken `json:"-"`
}

type resourceSlot struct {
	Version    uint64    `json:"version"`
	FenceEpoch uint64    `json:"fence_epoch"`
	HolderRun  string    `json:"holder_run,omitempty"`
	HolderAgt  string    `json:"holder_agt,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
}

// Controller enforces multi-agent resource-keyed concurrency control using
// exclusive per-resource locks, monotonic fencing epochs, and optimistic version checks.
// When backed by store.Backend, lock state is persisted transactionally in SQLite/PostgreSQL.
type Controller struct {
	mu    sync.Mutex
	be    store.Backend
	slots map[string]*resourceSlot
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
	queue *lockQueue // nil: a lock that is held is a conflict at once
}

// UseClock sets the clock, for simulations. after is what time.After is for it.
func (c *Controller) UseClock(now func() time.Time, after func(time.Duration) <-chan time.Time) {
	c.now, c.after = now, after
}

// clock returns the time that everybody who uses these locks agrees on. For locks
// in memory that is the monotonic clock of this process, and for others the clock
// of the store.
func (c *Controller) clock(ctx context.Context) (time.Time, error) {
	if c.be == nil {
		return c.now(), nil
	}
	return c.be.Clock(ctx, c.now())
}

// NewController constructs an in-memory resource-keyed concurrency controller.
func NewController() *Controller {
	return &Controller{
		slots: make(map[string]*resourceSlot),
		now:   time.Now,
		after: time.After,
	}
}

// NewControllerWithBackend constructs a durable resource-keyed concurrency controller
// persisted transactionally in store.Backend (SQLite WAL or PostgreSQL).
func NewControllerWithBackend(be store.Backend) *Controller {
	return &Controller{
		be:    be,
		slots: make(map[string]*resourceSlot),
		now:   time.Now,
		after: time.After,
	}
}

// Acquire claims exclusive serializable access to resourceKey for holderRunID.
// Its errors reach the caller, so they do not say who holds the resource or how
// often it was written.
func (c *Controller) Acquire(resourceKey, holderRunID, agentID string, expectedVersion uint64, ttl time.Duration) (FenceToken, error) {
	return c.AcquireContext(context.Background(), resourceKey, holderRunID, agentID, expectedVersion, ttl)
}

// AcquireContext is Acquire for work that ctx bounds.
func (c *Controller) AcquireContext(ctx context.Context, resourceKey, holderRunID, agentID string, expectedVersion uint64, ttl time.Duration) (FenceToken, error) {
	rk := strings.TrimSpace(resourceKey)
	if rk == "" {
		return FenceToken{}, errors.New("resource_key is required")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	} else if ttl > MaxLockTTL {
		ttl = MaxLockTTL
	}
	now, err := c.clock(ctx)
	if err != nil {
		return FenceToken{}, err
	}

	var tok FenceToken
	apply := func(slot *resourceSlot) error {
		if slot.HolderRun != "" && slot.HolderRun != holderRunID && now.Before(slot.ExpiresAt) {
			return fmt.Errorf("%w: resource=%s", ErrResourceConflict, rk)
		}
		if expectedVersion > 0 && slot.Version != expectedVersion {
			return fmt.Errorf("%w: resource=%s expected_v=%d", ErrStaleVersion, rk, expectedVersion)
		}
		slot.FenceEpoch++
		slot.HolderRun = holderRunID
		slot.HolderAgt = agentID
		slot.ExpiresAt = now.Add(ttl)
		tok = FenceToken{
			ResourceKey: rk,
			HolderRunID: holderRunID,
			AgentID:     agentID,
			Version:     slot.Version,
			FenceEpoch:  slot.FenceEpoch,
			ExpiresAt:   slot.ExpiresAt.UTC(),
			TTL:         ttl,
		}
		return nil
	}

	if c.be != nil {
		err := c.be.UpdateKV(ctx, kvNamespace, rk, func(cur []byte, exists bool) ([]byte, error) {
			slot := &resourceSlot{}
			if exists && len(cur) > 0 {
				if err := json.Unmarshal(cur, slot); err != nil {
					return nil, err
				}
			}
			if err := apply(slot); err != nil {
				return nil, err
			}
			return json.Marshal(slot)
		})
		return tok, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[rk]
	if !ok {
		slot = &resourceSlot{}
		c.slots[rk] = slot
	}
	if err := apply(slot); err != nil {
		return FenceToken{}, err
	}
	return tok, nil
}

// Commit validates the fencing token (including expiration!), advances the
// committed resource version, and releases the exclusive lock atomically.
func (c *Controller) Commit(tok FenceToken) (uint64, error) {
	defer c.released(tok.ResourceKey)
	now, err := c.clock(context.Background())
	if err != nil {
		return 0, err
	}
	var newVersion uint64

	apply := func(slot *resourceSlot, exists bool) error {
		if !exists || slot.HolderRun != tok.HolderRunID || slot.FenceEpoch != tok.FenceEpoch || now.After(slot.ExpiresAt) {
			return fmt.Errorf("%w: resource=%s", ErrInvalidFence, tok.ResourceKey)
		}
		slot.Version++
		slot.HolderRun = ""
		slot.HolderAgt = ""
		slot.ExpiresAt = time.Time{}
		newVersion = slot.Version
		return nil
	}

	if c.be != nil {
		err := c.be.UpdateKV(context.Background(), kvNamespace, tok.ResourceKey, func(cur []byte, exists bool) ([]byte, error) {
			slot := &resourceSlot{}
			if exists && len(cur) > 0 {
				if err := json.Unmarshal(cur, slot); err != nil {
					return nil, err
				}
			}
			if err := apply(slot, exists); err != nil {
				return nil, err
			}
			return json.Marshal(slot)
		})
		return newVersion, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[tok.ResourceKey]
	if err := apply(slot, ok); err != nil {
		return 0, err
	}
	return newVersion, nil
}

// Renew extends the exclusive lock's expiration iff tok still matches the active holder and fence epoch.
func (c *Controller) Renew(tok FenceToken, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 30 * time.Second
	} else if ttl > MaxLockTTL {
		ttl = MaxLockTTL
	}
	now, err := c.clock(context.Background())
	if err != nil {
		return err
	}
	apply := func(slot *resourceSlot) error {
		if slot.HolderRun != tok.HolderRunID || slot.FenceEpoch != tok.FenceEpoch {
			return fmt.Errorf("%w: resource=%s", ErrInvalidFence, tok.ResourceKey)
		}
		if now.After(slot.ExpiresAt) {
			return fmt.Errorf("%w: resource=%s expired", ErrInvalidFence, tok.ResourceKey)
		}
		slot.ExpiresAt = now.Add(ttl)
		return nil
	}
	if c.be != nil {
		return c.be.UpdateKV(context.Background(), kvNamespace, tok.ResourceKey, func(cur []byte, exists bool) ([]byte, error) {
			if !exists || len(cur) == 0 {
				return nil, fmt.Errorf("%w: resource=%s", ErrInvalidFence, tok.ResourceKey)
			}
			slot := &resourceSlot{}
			if err := json.Unmarshal(cur, slot); err != nil {
				return nil, err
			}
			if err := apply(slot); err != nil {
				return nil, err
			}
			return json.Marshal(slot)
		})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[tok.ResourceKey]
	if !ok {
		return fmt.Errorf("%w: resource=%s", ErrInvalidFence, tok.ResourceKey)
	}
	return apply(slot)
}

// Abort releases the exclusive lock without advancing the committed version.
func (c *Controller) Abort(tok FenceToken) error {
	defer c.released(tok.ResourceKey)
	if c.be != nil {
		return c.be.UpdateKV(context.Background(), kvNamespace, tok.ResourceKey, func(cur []byte, exists bool) ([]byte, error) {
			if !exists || len(cur) == 0 {
				return cur, nil
			}
			slot := &resourceSlot{}
			if err := json.Unmarshal(cur, slot); err != nil {
				return nil, err
			}
			if slot.HolderRun == tok.HolderRunID && slot.FenceEpoch == tok.FenceEpoch {
				slot.HolderRun = ""
				slot.HolderAgt = ""
				slot.ExpiresAt = time.Time{}
			}
			return json.Marshal(slot)
		})
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[tok.ResourceKey]
	if ok && slot.HolderRun == tok.HolderRunID && slot.FenceEpoch == tok.FenceEpoch {
		slot.HolderRun = ""
		slot.HolderAgt = ""
		slot.ExpiresAt = time.Time{}
	}
	return nil
}

// read returns what is stored about a lock. One that nobody ever took is empty.
func (c *Controller) read(ctx context.Context, resourceKey string) (resourceSlot, error) {
	var slot resourceSlot
	if c.be != nil {
		cur, exists, err := c.be.GetKV(ctx, kvNamespace, resourceKey)
		if err != nil || !exists {
			return slot, err
		}
		return slot, json.Unmarshal(cur, &slot)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if held := c.slots[resourceKey]; held != nil {
		slot = *held
	}
	return slot, nil
}

// ValidateFence verifies that tok is still the active, un-expired owner of its resource_key.
func (c *Controller) ValidateFence(tok FenceToken) error {
	now, err := c.clock(context.Background())
	if err != nil {
		return err
	}
	slot, err := c.read(context.Background(), tok.ResourceKey)
	if err != nil {
		return err
	}
	if slot.HolderRun != tok.HolderRunID || slot.FenceEpoch != tok.FenceEpoch || now.After(slot.ExpiresAt) {
		return fmt.Errorf("%w: resource=%s", ErrInvalidFence, tok.ResourceKey)
	}
	return nil
}

// Version returns the latest committed version for resourceKey.
func (c *Controller) Version(resourceKey string) uint64 {
	slot, err := c.read(context.Background(), resourceKey)
	if err != nil {
		return 0
	}
	return slot.Version
}
