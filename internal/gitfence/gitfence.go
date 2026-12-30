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
	"github.com/sheringfords/seigo/internal/tenancy"
)

var ErrOverlap = errors.New("gitfence: overlapping edit intent")
var name = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var symbol = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// IntentMode distinguishes exclusive write intents from shared read dependencies.
type IntentMode string

const (
	ModeWrite IntentMode = "write"
	ModeRead  IntentMode = "read"
)

// IntentSpec binds a hierarchical scope to an access mode plus optional
// (Generation, ContentHash) freshness metadata.
type IntentSpec struct {
	Scope       string     `json:"scope"`
	Mode        IntentMode `json:"mode,omitempty"` // defaults to ModeWrite
	Generation  uint64     `json:"generation,omitempty"`
	ContentHash string     `json:"content_hash,omitempty"`
}

// Scope is a validated, canonical repo[/pkg[/file[/sym]]] intent.
type Scope struct {
	value     string
	ancestors []string
	// pkgSym identifies a symbol independently of the optional file segment
	// (Go symbol names are unique per package), so repo:r/pkg:p/sym:X and
	// repo:r/pkg:p/file:f/sym:X name the same symbol and must overlap.
	pkgSym string
	// Parsed segments; empty when absent.
	repo, pkg, file, sym string
}

func (s Scope) String() string      { return s.value }
func (s Scope) Ancestors() []string { return slices.Clone(s.ancestors) }

// Segments returns the parsed repo, pkg, file and sym segments (empty when absent).
func (s Scope) Segments() (repo, pkg, file, sym string) { return s.repo, s.pkg, s.file, s.sym }

// Parse validates and parses a hierarchical scope using strict segment
// boundaries (never raw string-prefix matching):
//   - repo:<r>
//   - repo:<r>/pkg:<p>
//   - repo:<r>/pkg:<p>/sym:<s>
//   - repo:<r>/pkg:<p>/file:<f>
//   - repo:<r>/pkg:<p>/file:<f>/sym:<s>
func Parse(raw string) (Scope, error) {
	bad := func() (Scope, error) { return Scope{}, errors.New("gitfence: invalid intent scope") }
	if len(raw) > 1024 || !strings.HasPrefix(raw, "repo:") {
		return bad()
	}
	repo, rest, hasPkg := strings.Cut(strings.TrimPrefix(raw, "repo:"), "/pkg:")
	if !name.MatchString(repo) || repo == "." || repo == ".." {
		return bad()
	}
	s := Scope{value: raw, ancestors: []string{"repo:" + repo}, repo: repo}
	if !hasPkg {
		if strings.Contains(repo, "/") {
			return bad()
		}
		return s, nil
	}
	// Support optional /file:<f> segment between /pkg:<p> and /sym:<s>.
	pkgPart := rest
	filePart := ""
	symPart := ""
	hasFile := false
	hasSym := false
	if beforeFile, afterFile, ok := strings.Cut(rest, "/file:"); ok {
		pkgPart = beforeFile
		hasFile = true
		if beforeSym, afterSym, okSym := strings.Cut(afterFile, "/sym:"); okSym {
			filePart = beforeSym
			symPart = afterSym
			hasSym = true
		} else {
			filePart = afterFile
		}
	} else if beforeSym, afterSym, okSym := strings.Cut(rest, "/sym:"); okSym {
		pkgPart = beforeSym
		symPart = afterSym
		hasSym = true
	}

	if pkgPart == "" || path.Clean(pkgPart) != pkgPart || strings.HasPrefix(pkgPart, "/") {
		return bad()
	}
	components := strings.Split(pkgPart, "/")
	for i, c := range components {
		if !name.MatchString(c) || c == "." || c == ".." {
			return bad()
		}
		s.ancestors = append(s.ancestors, "repo:"+repo+"/pkg:"+strings.Join(components[:i+1], "/"))
	}
	pkgBase := "repo:" + repo + "/pkg:" + pkgPart
	s.pkg = pkgPart
	if hasFile {
		if !name.MatchString(filePart) || filePart == "." || filePart == ".." {
			return bad()
		}
		s.ancestors = append(s.ancestors, pkgBase+"/file:"+filePart)
		s.file = filePart
	}
	if hasSym {
		if !symbol.MatchString(symPart) {
			return bad()
		}
		s.ancestors = append(s.ancestors, raw)
		s.pkgSym = pkgBase + "#sym:" + symPart
		s.sym = symPart
	}
	return s, nil
}

// Covers reports whether d equals or is a hierarchical ancestor of t, treating
// a symbol named with or without its file segment as the same symbol.
func (d Scope) Covers(t Scope) bool {
	return slices.Contains(t.ancestors, d.value) || (d.pkgSym != "" && d.pkgSym == t.pkgSym)
}

func overlaps(a, b Scope) bool {
	return a.Covers(b) || b.Covers(a)
}

func conflicts(a Scope, aMode IntentMode, b Scope, bMode IntentMode) bool {
	if !overlaps(a, b) {
		return false
	}
	// Shared reads coexist; any write overlapping a read or write conflicts.
	return aMode != ModeRead || bMode != ModeRead
}

type entry struct {
	ID      string       `json:"id"`
	Scopes  []string     `json:"scopes,omitempty"`
	Intents []IntentSpec `json:"intents,omitempty"`
	Expires time.Time    `json:"expires"`
}
type registry struct {
	mu      sync.Mutex
	entries []entry
}

var registries sync.Map // shared by wrappers of the same in-memory controller

// LockPrefix starts every resource lock this package takes.
const LockPrefix = "gitfence/"

type memoryKey struct {
	exact  *concurrency.Controller
	tenant string
}

// Controller adds hierarchical admission to the existing exact-key controller.
type Controller struct {
	exact   *concurrency.Controller
	backend store.Backend
	memory  *registry
	tenant  string
}

// ForTenant returns the controller of one tenant's intents. Intents of
// different tenants never overlap, whatever their scopes; the default tenant
// uses the names of an unscoped controller.
func (c *Controller) ForTenant(tenant string) *Controller {
	if tenant == tenancy.Default {
		tenant = ""
	}
	if tenant == c.tenant {
		return c
	}
	out := &Controller{exact: c.exact, backend: c.backend, tenant: tenant}
	if c.backend == nil {
		r, _ := registries.LoadOrStore(memoryKey{c.exact, tenant}, &registry{})
		out.memory = r.(*registry)
	}
	return out
}

func New(c *concurrency.Controller) *Controller {
	if c == nil {
		c = concurrency.NewController()
	}
	r, _ := registries.LoadOrStore(memoryKey{exact: c}, &registry{})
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
		return c.backend.UpdateKV(ctx, "gitfence.v1", tenancy.Scope(c.tenant, "intents"), func(raw []byte, exists bool) ([]byte, error) {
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
	Intents []IntentSpec
	Tokens  []concurrency.FenceToken
	// Tenant owns the lease; empty for the default tenant.
	Tenant string `json:",omitempty"`
}

// Acquire atomically admits all write scopes or none. Admission locks include every
// ancestor and exact scope, sorted globally; they are released before returning.
// Only overlapping active edits conflict; siblings may execute concurrently.
func (c *Controller) Acquire(ctx context.Context, raw []string, runID, agentID string, ttl time.Duration) (*Lease, error) {
	specs := make([]IntentSpec, 0, len(raw))
	for _, r := range raw {
		specs = append(specs, IntentSpec{Scope: r, Mode: ModeWrite})
	}
	return c.AcquireIntents(ctx, specs, runID, agentID, ttl)
}

// AcquireIntents atomically acquires read and write semantic intents bound to
// (Generation, ContentHash) in deterministic global lock order. Shared reads
// coexist; any write overlapping an active read or write fails with ErrOverlap.
func (c *Controller) AcquireIntents(ctx context.Context, specs []IntentSpec, runID, agentID string, ttl time.Duration) (*Lease, error) {
	if runID == "" || len(specs) == 0 || len(specs) > 256 {
		return nil, errors.New("gitfence: run and 1..256 intents required")
	}
	type parsedIntent struct {
		scope Scope
		spec  IntentSpec
	}
	parsed := make([]parsedIntent, 0, len(specs))
	var keys []string
	for _, sp := range specs {
		if sp.Mode == "" {
			sp.Mode = ModeWrite
		}
		if sp.Mode != ModeWrite && sp.Mode != ModeRead {
			return nil, errors.New("gitfence: invalid intent mode")
		}
		s, err := Parse(sp.Scope)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, parsedIntent{scope: s, spec: sp})
		keys = append(keys, s.ancestors...)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for i, a := range parsed {
		for _, b := range parsed[:i] {
			if conflicts(a.scope, a.spec.Mode, b.scope, b.spec.Mode) {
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
		ctx, cancel := store.Detached(ctx)
		defer cancel()
		var errs []error
		for i := len(tokens) - 1; i >= 0; i-- {
			errs = append(errs, c.exact.Abort(ctx, tokens[i]))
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
			tok, err := c.exact.Acquire(ctx, tenancy.Scope(c.tenant, LockPrefix+"admit/"+k), id, agentID, 0, concurrency.MaxLockTTL)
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
	normSpecs := make([]IntentSpec, 0, len(parsed))
	rawScopes := make([]string, 0, len(parsed))
	for _, p := range parsed {
		normSpecs = append(normSpecs, p.spec)
		rawScopes = append(rawScopes, p.spec.Scope)
	}
	slices.Sort(rawScopes)
	lease := &Lease{Tenant: c.tenant, ID: id, RunID: runID, AgentID: agentID, Scopes: rawScopes, Intents: normSpecs}
	// Acquire exact per-scope tokens for write intents (and unique read lock keys for read intents).
	for _, p := range parsed {
		lockKey := LockPrefix + "edit/" + p.spec.Scope
		if p.spec.Mode == ModeRead {
			lockKey = LockPrefix + "read/" + p.spec.Scope + "/" + id
		}
		tok, err := c.exact.Acquire(ctx, tenancy.Scope(c.tenant, lockKey), id, agentID, 0, ttl)
		if err != nil {
			return nil, errors.Join(err, release(lease.Tokens))
		}
		lease.Tokens = append(lease.Tokens, tok)
	}
	now := time.Now()
	if c.backend != nil {
		var err error
		if now, err = c.backend.Clock(ctx, now); err != nil {
			return nil, errors.Join(err, release(lease.Tokens))
		}
	}
	// The registry is the atomic hierarchy decision, including across processes.
	err := c.update(ctx, func(entries []entry) ([]entry, error) {
		next := make([]entry, 0, len(entries)+1)
		for _, e := range entries {
			if !now.Before(e.Expires) {
				continue
			}
			existingIntents := e.Intents
			if len(existingIntents) == 0 {
				for _, sc := range e.Scopes {
					existingIntents = append(existingIntents, IntentSpec{Scope: sc, Mode: ModeWrite})
				}
			}
			for _, oldSp := range existingIntents {
				oldMode := oldSp.Mode
				if oldMode == "" {
					oldMode = ModeWrite
				}
				old, err := Parse(oldSp.Scope)
				if err != nil {
					return nil, err
				}
				for _, p := range parsed {
					if conflicts(p.scope, p.spec.Mode, old, oldMode) {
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
		return append(next, entry{ID: id, Scopes: lease.Scopes, Intents: normSpecs, Expires: expires}), nil
	})
	if err != nil {
		return nil, errors.Join(err, release(lease.Tokens))
	}
	return lease, nil
}

func (c *Controller) Validate(ctx context.Context, l *Lease) error {
	if l == nil || len(l.Tokens) == 0 {
		return concurrency.ErrInvalidFence
	}
	for _, tok := range l.Tokens {
		if err := c.exact.ValidateFence(ctx, tok); err != nil {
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
		if err := c.exact.Abort(ctx, tok); err != nil {
			return err
		}
	}
	return c.ForTenant(l.Tenant).update(ctx, func(entries []entry) ([]entry, error) {
		return slices.DeleteFunc(entries, func(e entry) bool { return e.ID == l.ID }), nil
	})
}
