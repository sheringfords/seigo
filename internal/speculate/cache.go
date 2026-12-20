// Package speculate provides bounded, process-local inference optimizations.
// Durable execution and authorization remain the responsibility of the host.
package speculate

import (
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/protocol"
)

var (
	ErrMutationNotCacheable = errors.New("speculate: only read_only effects are cacheable")
	ErrInvalidKey           = errors.New("speculate: principal, descriptor hash, session and positive epoch required")
	ErrInvalidated          = errors.New("speculate: session or epoch invalidated")
	ErrValueTooLarge        = errors.New("speculate: cached value exceeds size limit")
)

type CacheKey struct {
	Principal      string
	DescriptorHash string
	SessionID      string
	Epoch          uint64
}

func validHash(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func (k CacheKey) valid() bool {
	return strings.TrimSpace(k.Principal) != "" && len(k.Principal) <= 256 && k.SessionID != "" && len(k.SessionID) <= 256 && k.Epoch > 0 && validHash(k.DescriptorHash)
}

type CacheOptions struct {
	TTL           time.Duration
	MaxEntries    int
	MaxValueBytes int
	// Now is an optional trusted clock for deterministic tests.
	Now func() time.Time
}

type cached struct {
	value   []byte
	expires time.Time
	order   uint64
}

type Cache struct {
	mu              sync.Mutex
	opts            CacheOptions
	entries         map[CacheKey]cached
	order           uint64
	invalidThrough  map[string]uint64
	invalidSessions map[string]bool
}

func NewCache(opts CacheOptions) *Cache {
	if opts.TTL <= 0 {
		opts.TTL = 30 * time.Second
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 256
	}
	if opts.MaxValueBytes <= 0 {
		opts.MaxValueBytes = 1 << 20
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Cache{opts: opts, entries: map[CacheKey]cached{}, invalidThrough: map[string]uint64{}, invalidSessions: map[string]bool{}}
}

func (c *Cache) invalid(k CacheKey) bool {
	return c.invalidSessions[k.SessionID] || k.Epoch <= c.invalidThrough[k.SessionID]
}

// Put requires the server-resolved effect class, not a caller's claimed class.
// Values are copied on insertion and lookup to isolate speculative branches.
func (c *Cache) Put(k CacheKey, effect protocol.EffectClass, value []byte) error {
	if effect != protocol.EffectReadOnly {
		return ErrMutationNotCacheable
	}
	if !k.valid() {
		return ErrInvalidKey
	}
	if len(value) > c.opts.MaxValueBytes {
		return ErrValueTooLarge
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.invalid(k) {
		return ErrInvalidated
	}
	now := c.opts.Now()
	for key, v := range c.entries {
		if !now.Before(v.expires) {
			delete(c.entries, key)
		}
	}
	if _, exists := c.entries[k]; !exists && len(c.entries) >= c.opts.MaxEntries {
		var oldest CacheKey
		var order uint64
		first := true
		for key, v := range c.entries {
			if first || v.order < order {
				first, oldest, order = false, key, v.order
			}
		}
		delete(c.entries, oldest)
	}
	c.order++
	c.entries[k] = cached{append([]byte(nil), value...), now.Add(c.opts.TTL), c.order}
	return nil
}

func (c *Cache) Get(k CacheKey) ([]byte, bool) {
	if !k.valid() {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.invalid(k) {
		return nil, false
	}
	v, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	if !c.opts.Now().Before(v.expires) {
		delete(c.entries, k)
		return nil, false
	}
	return append([]byte(nil), v.value...), true
}

// InvalidateEpoch fences this epoch and all earlier epochs of a session. The
// fence also rejects late cache fills that began before rollback/advance.
func (c *Cache) InvalidateEpoch(sessionID string, epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch > c.invalidThrough[sessionID] {
		c.invalidThrough[sessionID] = epoch
	}
	for key := range c.entries {
		if key.SessionID == sessionID && key.Epoch <= epoch {
			delete(c.entries, key)
		}
	}
}

// InvalidateSession permanently retires the session ID for this cache lifetime.
// A restarted or forked session must receive a fresh ID or a new cache instance.
func (c *Cache) InvalidateSession(sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidSessions[sessionID] = true
	for key := range c.entries {
		if key.SessionID == sessionID {
			delete(c.entries, key)
		}
	}
}
