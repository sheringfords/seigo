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
	ErrInvalidKey           = errors.New("speculate: tenant, principal, tool version, descriptor hash, session and positive epoch required")
	ErrInvalidated          = errors.New("speculate: session or epoch invalidated")
	ErrValueTooLarge        = errors.New("speculate: cached value exceeds size limit")
)

// CacheKey scopes one observational result (T13, invariant I9). Equal keys
// are necessary, never sufficient, for reuse: the host must still recheck
// current authorization at consumption.
type CacheKey struct {
	Principal      string
	DescriptorHash string // canonical tool + arguments (+ request headers)
	SessionID      string
	Epoch          uint64
	// Tenant and ToolVersion are required. ReaderScope partitions results by
	// who may read them (defaults to Principal). ObservationVersion pins the
	// data snapshot or ETag the caller asked for; different versions never
	// share an entry.
	Tenant             string
	ReaderScope        string
	ToolVersion        string
	ObservationVersion string
}

func validHash(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

func (k CacheKey) valid() bool {
	return strings.TrimSpace(k.Principal) != "" && len(k.Principal) <= 256 && k.SessionID != "" && len(k.SessionID) <= 256 && k.Epoch > 0 && validHash(k.DescriptorHash) &&
		strings.TrimSpace(k.Tenant) != "" && len(k.Tenant) <= 256 && strings.TrimSpace(k.ToolVersion) != "" && len(k.ToolVersion) <= 256 &&
		len(k.ReaderScope) <= 256 && len(k.ObservationVersion) <= 256
}

func (k CacheKey) normalized() CacheKey {
	if k.ReaderScope == "" {
		k.ReaderScope = k.Principal
	}
	return k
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

type cacheScope struct {
	principal string
	sessionID string
}

type Cache struct {
	mu              sync.Mutex
	opts            CacheOptions
	entries         map[CacheKey]cached
	order           uint64
	invalidThrough  map[cacheScope]uint64
	invalidSessions map[cacheScope]bool
	revoked         map[string]bool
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
	return &Cache{opts: opts, entries: map[CacheKey]cached{}, invalidThrough: map[cacheScope]uint64{}, invalidSessions: map[cacheScope]bool{}, revoked: map[string]bool{}}
}

func (c *Cache) invalid(k CacheKey) bool {
	if c.revoked[k.Principal] || c.revoked[k.ReaderScope] {
		return true
	}
	scope := cacheScope{k.Principal, k.SessionID}
	global := cacheScope{"", k.SessionID}
	return c.invalidSessions[scope] || c.invalidSessions[global] || k.Epoch <= c.invalidThrough[scope] || k.Epoch <= c.invalidThrough[global]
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
	k = k.normalized()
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
	k = k.normalized()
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
// InvalidateEpoch is a trusted operator operation spanning all principals.
// Principal-owned operations must use InvalidatePrincipalEpoch.
func (c *Cache) InvalidateEpoch(sessionID string, epoch uint64) {
	c.invalidateEpoch("", sessionID, epoch)
}

// InvalidatePrincipalEpoch fences only the authenticated principal's session.
// An empty principal has no authority; use the operator API for global invalidation.
func (c *Cache) InvalidatePrincipalEpoch(principal, sessionID string, epoch uint64) {
	if strings.TrimSpace(principal) == "" {
		return
	}
	c.invalidateEpoch(principal, sessionID, epoch)
}

func (c *Cache) invalidateEpoch(principal, sessionID string, epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch > c.invalidThrough[cacheScope{principal, sessionID}] {
		c.invalidThrough[cacheScope{principal, sessionID}] = epoch
	}
	for key := range c.entries {
		if (principal == "" || key.Principal == principal) && key.SessionID == sessionID && key.Epoch <= epoch {
			delete(c.entries, key)
		}
	}
}

// InvalidateSession permanently retires the session ID for this cache lifetime.
// A restarted or forked session must receive a fresh ID or a new cache instance.
// InvalidateSession is a trusted operator operation spanning all principals.
// Principal-owned operations must use InvalidatePrincipalSession.
func (c *Cache) InvalidateSession(sessionID string) {
	c.invalidateSession("", sessionID)
}

// InvalidatePrincipalSession retires only the authenticated principal's session.
func (c *Cache) InvalidatePrincipalSession(principal, sessionID string) {
	if strings.TrimSpace(principal) == "" {
		return
	}
	c.invalidateSession(principal, sessionID)
}

func (c *Cache) invalidateSession(principal, sessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidSessions[cacheScope{principal, sessionID}] = true
	for key := range c.entries {
		if (principal == "" || key.Principal == principal) && key.SessionID == sessionID {
			delete(c.entries, key)
		}
	}
}

// InvalidatePrincipal retires every entry readable by or cached for a revoked
// principal, and refuses new ones for the cache's lifetime (T13).
func (c *Cache) InvalidatePrincipal(principal string) {
	if strings.TrimSpace(principal) == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked[principal] = true
	for key := range c.entries {
		if key.Principal == principal || key.ReaderScope == principal {
			delete(c.entries, key)
		}
	}
}

// Len reports the number of live entries (for tests and metrics).
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
