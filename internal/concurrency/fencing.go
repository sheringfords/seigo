package concurrency

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrResourceConflict = errors.New("resource conflict: another mutation holds an active lock on this resource_key")
	ErrStaleVersion     = errors.New("stale version: resource_key was modified by another agent")
	ErrInvalidFence     = errors.New("invalid or expired fencing token")
)

// FenceToken proves exclusive serializable ownership of a resource_key at a monotonic epoch.
type FenceToken struct {
	ResourceKey string    `json:"resource_key"`
	HolderRunID string    `json:"holder_run_id"`
	AgentID     string    `json:"agent_id,omitempty"`
	Version     uint64    `json:"version"`
	FenceEpoch  uint64    `json:"fence_epoch"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type resourceSlot struct {
	version    uint64
	fenceEpoch uint64
	holderRun  string
	holderAgt  string
	expiresAt  time.Time
}

// Controller enforces multi-agent resource-keyed concurrency control using
// exclusive per-resource locks, monotonic fencing epochs, and optimistic version checks.
type Controller struct {
	mu    sync.Mutex
	slots map[string]*resourceSlot
	now   func() time.Time
}

// NewController constructs a resource-keyed concurrency controller.
func NewController() *Controller {
	return &Controller{
		slots: make(map[string]*resourceSlot),
		now:   func() time.Time { return time.Now().UTC() },
	}
}

// Acquire claims exclusive serializable access to resourceKey for holderRunID.
// If expectedVersion > 0, it also enforces optimistic version fencing against
// the last committed version.
func (c *Controller) Acquire(resourceKey, holderRunID, agentID string, expectedVersion uint64, ttl time.Duration) (FenceToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	rk := strings.TrimSpace(resourceKey)
	if rk == "" {
		return FenceToken{}, errors.New("resource_key is required")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	now := c.now()

	slot, ok := c.slots[rk]
	if !ok {
		slot = &resourceSlot{}
		c.slots[rk] = slot
	}

	// Reject concurrent conflicting mutation if another live holder owns this resource_key.
	if slot.holderRun != "" && slot.holderRun != holderRunID && now.Before(slot.expiresAt) {
		return FenceToken{}, fmt.Errorf("%w: resource=%s held_by=%s (epoch=%d)", ErrResourceConflict, rk, slot.holderRun, slot.fenceEpoch)
	}

	// Enforce optimistic version check when caller specifies expectedVersion.
	if expectedVersion > 0 && slot.version != expectedVersion {
		return FenceToken{}, fmt.Errorf("%w: resource=%s expected_v=%d actual_v=%d", ErrStaleVersion, rk, expectedVersion, slot.version)
	}

	slot.fenceEpoch++
	slot.holderRun = holderRunID
	slot.holderAgt = agentID
	slot.expiresAt = now.Add(ttl)

	return FenceToken{
		ResourceKey: rk,
		HolderRunID: holderRunID,
		AgentID:     agentID,
		Version:     slot.version,
		FenceEpoch:  slot.fenceEpoch,
		ExpiresAt:   slot.expiresAt,
	}, nil
}

// Commit validates the fencing token, advances the committed resource version,
// and releases the exclusive lock.
func (c *Controller) Commit(tok FenceToken) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	slot, ok := c.slots[tok.ResourceKey]
	if !ok || slot.holderRun != tok.HolderRunID || slot.fenceEpoch != tok.FenceEpoch {
		return 0, fmt.Errorf("%w: resource=%s epoch=%d", ErrInvalidFence, tok.ResourceKey, tok.FenceEpoch)
	}
	slot.version++
	slot.holderRun = ""
	slot.holderAgt = ""
	slot.expiresAt = time.Time{}
	return slot.version, nil
}

// Abort releases the exclusive lock without advancing the committed version.
func (c *Controller) Abort(tok FenceToken) {
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[tok.ResourceKey]
	if ok && slot.holderRun == tok.HolderRunID && slot.fenceEpoch == tok.FenceEpoch {
		slot.holderRun = ""
		slot.holderAgt = ""
		slot.expiresAt = time.Time{}
	}
}

// ValidateFence verifies that tok is still the active, un-fenced owner of its resource_key.
func (c *Controller) ValidateFence(tok FenceToken) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, ok := c.slots[tok.ResourceKey]
	if !ok || slot.holderRun != tok.HolderRunID || slot.fenceEpoch != tok.FenceEpoch || c.now().After(slot.expiresAt) {
		return fmt.Errorf("%w: resource=%s epoch=%d", ErrInvalidFence, tok.ResourceKey, tok.FenceEpoch)
	}
	return nil
}

// Version returns the latest committed version for resourceKey.
func (c *Controller) Version(resourceKey string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slot, ok := c.slots[resourceKey]; ok {
		return slot.version
	}
	return 0
}
