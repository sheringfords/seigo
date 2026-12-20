// Package gitfence coordinates semantic edit intents. Every cooperating editor
// must use the same controller, or controllers backed by the same backend.
package gitfence

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/store"
)

var ErrOverlap = errors.New("gitfence: overlapping edit intent")
var name = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var symbol = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// Scope is a validated, canonical repo[/pkg[/sym]] intent.
type Scope struct {
	value     string
	ancestors []string
}

func (s Scope) String() string      { return s.value }
func (s Scope) Ancestors() []string { return slices.Clone(s.ancestors) }

func Parse(raw string) (Scope, error) {
	bad := func() (Scope, error) { return Scope{}, errors.New("gitfence: invalid intent scope") }
	if len(raw) > 1024 || !strings.HasPrefix(raw, "repo:") {
		return bad()
	}
	repo, rest, hasPkg := strings.Cut(strings.TrimPrefix(raw, "repo:"), "/pkg:")
	if !name.MatchString(repo) || repo == "." || repo == ".." {
		return bad()
	}
	s := Scope{value: raw, ancestors: []string{"repo:" + repo}}
	if !hasPkg {
		if strings.Contains(repo, "/") {
			return bad()
		}
		return s, nil
	}
	pkg, sym, hasSym := strings.Cut(rest, "/sym:")
	if pkg == "" || path.Clean(pkg) != pkg || strings.HasPrefix(pkg, "/") {
		return bad()
	}
	components := strings.Split(pkg, "/")
	for i, c := range components {
		if !name.MatchString(c) || c == "." || c == ".." {
			return bad()
		}
		s.ancestors = append(s.ancestors, "repo:"+repo+"/pkg:"+strings.Join(components[:i+1], "/"))
	}
	if hasSym {
		if !symbol.MatchString(sym) {
			return bad()
		}
		s.ancestors = append(s.ancestors, raw)
	}
	return s, nil
}
func overlaps(a, b Scope) bool {
	return slices.Contains(a.ancestors, b.value) || slices.Contains(b.ancestors, a.value)
}

type entry struct {
	ID      string    `json:"id"`
	Scopes  []string  `json:"scopes"`
	Expires time.Time `json:"expires"`
}
type registry struct {
	mu      sync.Mutex
	entries []entry
}

var registries sync.Map // shared by wrappers of the same in-memory controller

// Controller adds hierarchical admission to the existing exact-key controller.
type Controller struct {
	exact   *concurrency.Controller
	backend store.Backend
	memory  *registry
}

func New(c *concurrency.Controller) *Controller {
	if c == nil {
		c = concurrency.NewController()
	}
	r, _ := registries.LoadOrStore(c, &registry{})
	return &Controller{exact: c, memory: r.(*registry)}
}

// NewWithBackend coordinates separate processes through atomic backend UpdateKV.
func NewWithBackend(be store.Backend) *Controller {
	if be == nil {
		return New(nil)
	}
	return &Controller{exact: concurrency.NewControllerWithBackend(be), backend: be}
}
func (c *Controller) update(ctx context.Context, fn func([]entry) ([]entry, error)) error {
	if c.backend != nil {
		return c.backend.UpdateKV(ctx, "gitfence.v1", "intents", func(raw []byte, exists bool) ([]byte, error) {
			var entries []entry
			if exists {
				if err := json.Unmarshal(raw, &entries); err != nil {
					return nil, err
				}
			}
			next, err := fn(entries)
			if err != nil {
				return nil, err
			}
			return json.Marshal(next)
		})
	}
	c.memory.mu.Lock()
	defer c.memory.mu.Unlock()
	next, err := fn(slices.Clone(c.memory.entries))
	if err == nil {
		c.memory.entries = next
	}
	return err
}

// Lease owns exact intent locks until expiration or Release. It is immutable.
type Lease struct {
	ID      string
	RunID   string
	AgentID string
	Scopes  []string
	Tokens  []concurrency.FenceToken
}

// Acquire atomically admits all scopes or none. Admission locks include every
// ancestor and exact scope, sorted globally; they are released before returning.
// Only overlapping active edits conflict; siblings may execute concurrently.
func (c *Controller) Acquire(ctx context.Context, raw []string, runID, agentID string, ttl time.Duration) (*Lease, error) {
	if runID == "" || len(raw) == 0 || len(raw) > 256 {
		return nil, errors.New("gitfence: run and 1..256 intents required")
	}
	scopes := make([]Scope, 0, len(raw))
	var keys []string
	for _, r := range raw {
		s, err := Parse(r)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, s)
		keys = append(keys, s.ancestors...)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for i, a := range scopes {
		for _, b := range scopes[:i] {
			if overlaps(a, b) {
				return nil, ErrOverlap
			}
		}
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if ttl > concurrency.MaxLockTTL {
		ttl = concurrency.MaxLockTTL
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(random[:])
	var gates []concurrency.FenceToken
	release := func(tokens []concurrency.FenceToken) error {
		var errs []error
		for i := len(tokens) - 1; i >= 0; i-- {
			errs = append(errs, c.exact.Abort(tokens[i]))
		}
		return errors.Join(errs...)
	}
	// Never wait while holding a partial set, even with differently ordered inputs.
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var acquireErr error
		for _, k := range keys {
			tok, err := c.exact.Acquire("gitfence/admit/"+k, id, agentID, 0, concurrency.MaxLockTTL)
			if err != nil {
				acquireErr = err
				break
			}
			gates = append(gates, tok)
		}
		if acquireErr == nil {
			break
		}
		if err := release(gates); err != nil {
			return nil, err
		}
		gates = nil
		if !errors.Is(acquireErr, concurrency.ErrResourceConflict) {
			return nil, acquireErr
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	defer func() { _ = release(gates) }()
	lease := &Lease{ID: id, RunID: runID, AgentID: agentID, Scopes: slices.Clone(raw)}
	slices.Sort(lease.Scopes)
	for _, s := range lease.Scopes {
		tok, err := c.exact.Acquire("gitfence/edit/"+s, id, agentID, 0, ttl)
		if err != nil {
			return nil, errors.Join(err, release(lease.Tokens))
		}
		lease.Tokens = append(lease.Tokens, tok)
	}
	// The registry is the atomic hierarchy decision, including across processes.
	err := c.update(ctx, func(entries []entry) ([]entry, error) {
		now := time.Now()
		next := make([]entry, 0, len(entries)+1)
		for _, e := range entries {
			if !now.Before(e.Expires) {
				continue
			}
			for _, r := range e.Scopes {
				old, err := Parse(r)
				if err != nil {
					return nil, err
				}
				for _, s := range scopes {
					if overlaps(s, old) {
						return nil, ErrOverlap
					}
				}
			}
			next = append(next, e)
		}
		expires := now.Add(ttl)
		for _, tok := range lease.Tokens {
			if tok.ExpiresAt.Before(expires) {
				expires = tok.ExpiresAt
			}
		}
		return append(next, entry{ID: id, Scopes: lease.Scopes, Expires: expires}), nil
	})
	if err != nil {
		return nil, errors.Join(err, release(lease.Tokens))
	}
	return lease, nil
}

func (c *Controller) Validate(l *Lease) error {
	if l == nil || len(l.Tokens) == 0 {
		return concurrency.ErrInvalidFence
	}
	for _, tok := range l.Tokens {
		if err := c.exact.ValidateFence(tok); err != nil {
			return err
		}
	}
	return nil
}

// Release is idempotent. An old lease cannot release a replacement's locks.
func (c *Controller) Release(ctx context.Context, l *Lease) error {
	if l == nil {
		return fmt.Errorf("gitfence: nil lease")
	}
	// Release exact tokens first; keeping the registry until afterwards is safe
	// if an abort fails, and prevents a parent from entering during release.
	for _, tok := range l.Tokens {
		if err := c.exact.Abort(tok); err != nil {
			return err
		}
	}
	return c.update(ctx, func(entries []entry) ([]entry, error) {
		return slices.DeleteFunc(entries, func(e entry) bool { return e.ID == l.ID }), nil
	})
}
