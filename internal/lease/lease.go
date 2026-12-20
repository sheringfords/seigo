package lease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrPrivilegeEscalation = errors.New("monotonic attenuation violated: child lease cannot widen parent permissions")
	ErrLeaseInvalid        = errors.New("invalid lease signature or key")
	ErrLeaseExpired        = errors.New("capability lease has expired")
	ErrLeaseConsumed       = errors.New("capability lease call budget exhausted")
	ErrLeaseRevoked        = errors.New("capability lease has been revoked")
	ErrLeaseScopeDenied    = errors.New("operation outside capability lease scope")
	ErrDelegationDepth     = errors.New("capability lease delegation depth or cycle limit exceeded")
)

const (
	kvNamespace        = "capability_leases"
	kvStateKey         = "registry"
	maxDelegationDepth = 16
)

// Lease is an Ed25519-signed, short-lived, call-bounded capability token.
type Lease struct {
	ID             string   `json:"id"`
	ParentLeaseID  string   `json:"parent_lease_id,omitempty"`
	AllowedActions []string `json:"allowed_actions"`
	MaxCalls       int      `json:"max_calls"`
	ResourcePrefix string   `json:"resource_prefix,omitempty"`
	MaxAmount      float64  `json:"max_amount,omitempty"`
	ExpiresAt      string   `json:"expires_at"`
	KeyID          string   `json:"key_id"`
	Signature      string   `json:"signature"`
}

type leaseRecord struct {
	Lease   Lease `json:"lease"`
	Used    int   `json:"used"`
	Revoked bool  `json:"revoked"`
}

type leaseRegistry struct {
	Records map[string]*leaseRecord `json:"records"`
}

// Manager issues, attenuates, verifies, consumes, and revokes capability leases.
// When backed by store.Backend, all lease records, ancestor chains, revocations,
// and call usage counters are persisted transactionally in SQLite/PostgreSQL.
type Manager struct {
	mu       sync.Mutex
	be       store.Backend
	identity *proof.Identity
	reg      *leaseRegistry
	now      func() time.Time
}

// NewManager creates an in-memory lease Manager backed by Seigo's Ed25519 signing identity.
func NewManager(id *proof.Identity) *Manager {
	return &Manager{
		identity: id,
		reg:      &leaseRegistry{Records: make(map[string]*leaseRecord)},
		now:      func() time.Time { return time.Now().UTC() },
	}
}

// NewManagerWithBackend creates a durable lease Manager persisted transactionally in store.Backend.
func NewManagerWithBackend(id *proof.Identity, be store.Backend) *Manager {
	return &Manager{
		be:       be,
		identity: id,
		reg:      &leaseRegistry{Records: make(map[string]*leaseRecord)},
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (m *Manager) withRegistry(fn func(*leaseRegistry) error) error {
	if m.be != nil {
		return m.be.UpdateKV(context.Background(), kvNamespace, kvStateKey, func(cur []byte, exists bool) ([]byte, error) {
			reg := &leaseRegistry{Records: make(map[string]*leaseRecord)}
			if exists && len(cur) > 0 {
				if err := json.Unmarshal(cur, reg); err != nil {
					return nil, err
				}
				if reg.Records == nil {
					reg.Records = make(map[string]*leaseRecord)
				}
			}
			if err := fn(reg); err != nil {
				return nil, err
			}
			return json.Marshal(reg)
		})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(m.reg)
}

func (m *Manager) sign(l *Lease) error {
	if m.identity == nil {
		return errors.New("lease manager requires Ed25519 identity")
	}
	l.KeyID = m.identity.KeyID
	digest, err := leaseDigest(*l)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(m.identity.PrivateKey, digest)
	l.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifySignature checks the Ed25519 signature over the canonical lease payload.
func (m *Manager) VerifySignature(l Lease) error {
	if m.identity == nil || l.KeyID != m.identity.KeyID {
		return ErrLeaseInvalid
	}
	digest, err := leaseDigest(l)
	if err != nil {
		return ErrLeaseInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(l.Signature)
	if err != nil || !ed25519.Verify(m.identity.PublicKey, digest, sig) {
		return ErrLeaseInvalid
	}
	return nil
}

// Issue creates, signs, and durably registers a new root capability lease.
func (m *Manager) Issue(spec Lease) (*Lease, error) {
	if len(spec.AllowedActions) == 0 {
		return nil, errors.New("allowed_actions must be non-empty")
	}
	if spec.MaxCalls <= 0 {
		return nil, errors.New("max_calls must be positive")
	}
	if _, err := time.Parse(time.RFC3339Nano, spec.ExpiresAt); err != nil {
		return nil, fmt.Errorf("invalid expires_at: %w", err)
	}
	var out Lease
	err := m.withRegistry(func(reg *leaseRegistry) error {
		if strings.TrimSpace(spec.ID) == "" {
			for {
				candidate := newLeaseID()
				if _, dup := reg.Records[candidate]; !dup {
					spec.ID = candidate
					break
				}
			}
		} else if _, dup := reg.Records[spec.ID]; dup {
			return fmt.Errorf("duplicate lease id %q", spec.ID)
		}
		if err := m.sign(&spec); err != nil {
			return err
		}
		reg.Records[spec.ID] = &leaseRecord{Lease: spec}
		out = spec
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Attenuate derives a child lease from parent while strictly enforcing monotonic
// attenuation, ancestor validity, and bounded delegation depth.
func (m *Manager) Attenuate(parent *Lease, child Lease) (*Lease, error) {
	if parent == nil {
		return nil, ErrLeaseInvalid
	}
	if err := m.VerifySignature(*parent); err != nil {
		return nil, err
	}
	parentExp, err := time.Parse(time.RFC3339Nano, parent.ExpiresAt)
	if err != nil || m.now().After(parentExp) {
		return nil, ErrLeaseExpired
	}
	childExp, err := time.Parse(time.RFC3339Nano, child.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("invalid child expires_at: %w", err)
	}
	if childExp.After(parentExp) {
		return nil, fmt.Errorf("%w: child expires_at (%s) exceeds parent (%s)", ErrPrivilegeEscalation, child.ExpiresAt, parent.ExpiresAt)
	}
	if len(child.AllowedActions) == 0 {
		return nil, fmt.Errorf("%w: child allowed_actions cannot be empty", ErrPrivilegeEscalation)
	}
	for _, act := range child.AllowedActions {
		if !slices.Contains(parent.AllowedActions, act) {
			return nil, fmt.Errorf("%w: action %q not allowed by parent lease", ErrPrivilegeEscalation, act)
		}
	}
	if parent.ResourcePrefix != "" && !strings.HasPrefix(child.ResourcePrefix, parent.ResourcePrefix) {
		return nil, fmt.Errorf("%w: child resource_prefix %q widens parent %q", ErrPrivilegeEscalation, child.ResourcePrefix, parent.ResourcePrefix)
	}
	if parent.MaxAmount > 0 && (child.MaxAmount <= 0 || child.MaxAmount > parent.MaxAmount) {
		return nil, fmt.Errorf("%w: child max_amount=%v widens parent max_amount=%v", ErrPrivilegeEscalation, child.MaxAmount, parent.MaxAmount)
	}

	var out Lease
	err = m.withRegistry(func(reg *leaseRegistry) error {
		// Validate entire parent ancestor chain (revocation, depth, cycle protection).
		chain, cErr := collectAncestors(reg, parent.ID)
		if cErr != nil {
			return cErr
		}
		if len(chain) >= maxDelegationDepth {
			return fmt.Errorf("%w: depth %d >= max %d", ErrDelegationDepth, len(chain), maxDelegationDepth)
		}
		for _, rec := range chain {
			if rec.Revoked {
				return ErrLeaseRevoked
			}
		}
		parentUsed := 0
		if pr, ok := reg.Records[parent.ID]; ok {
			parentUsed = pr.Used
		}
		remaining := parent.MaxCalls - parentUsed
		if child.MaxCalls <= 0 || child.MaxCalls > remaining {
			return fmt.Errorf("%w: child max_calls=%d exceeds parent remaining=%d", ErrPrivilegeEscalation, child.MaxCalls, remaining)
		}

		if strings.TrimSpace(child.ID) == "" {
			for {
				candidate := newLeaseID()
				if _, dup := reg.Records[candidate]; !dup {
					child.ID = candidate
					break
				}
			}
		} else if _, dup := reg.Records[child.ID]; dup {
			return fmt.Errorf("duplicate lease id %q", child.ID)
		}
		child.ParentLeaseID = parent.ID
		if err := m.sign(&child); err != nil {
			return err
		}
		reg.Records[child.ID] = &leaseRecord{Lease: child}
		out = child
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// AuthorizeAndConsume validates signature, scope, amount, and transactionally
// checks and charges the ENTIRE ancestor chain up to the root lease.
func (m *Manager) AuthorizeAndConsume(l *Lease, action, resourceKey string, amount float64) error {
	if l == nil {
		return ErrLeaseInvalid
	}
	if err := m.VerifySignature(*l); err != nil {
		return err
	}
	now := m.now()
	exp, err := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if err != nil || now.After(exp) {
		return ErrLeaseExpired
	}
	if !slices.Contains(l.AllowedActions, action) {
		return fmt.Errorf("%w: action %q not in lease allowlist", ErrLeaseScopeDenied, action)
	}
	if l.ResourcePrefix != "" && !strings.HasPrefix(resourceKey, l.ResourcePrefix) {
		return fmt.Errorf("%w: resource %q outside prefix %q", ErrLeaseScopeDenied, resourceKey, l.ResourcePrefix)
	}
	if l.MaxAmount > 0 && amount > l.MaxAmount {
		return fmt.Errorf("%w: amount %v exceeds lease max_amount %v", ErrLeaseScopeDenied, amount, l.MaxAmount)
	}

	return m.withRegistry(func(reg *leaseRegistry) error {
		if _, ok := reg.Records[l.ID]; !ok {
			reg.Records[l.ID] = &leaseRecord{Lease: *l}
		}
		chain, err := collectAncestors(reg, l.ID)
		if err != nil {
			return err
		}
		// Validate EVERY lease in the ancestor chain before charging any of them.
		for _, rec := range chain {
			if rec.Revoked {
				return ErrLeaseRevoked
			}
			aExp, pErr := time.Parse(time.RFC3339Nano, rec.Lease.ExpiresAt)
			if pErr != nil || now.After(aExp) {
				return ErrLeaseExpired
			}
			if rec.Used >= rec.Lease.MaxCalls {
				return fmt.Errorf("%w: lease %s exhausted (%d/%d)", ErrLeaseConsumed, rec.Lease.ID, rec.Used, rec.Lease.MaxCalls)
			}
		}
		// Atomically charge every lease in the ancestor chain up to the root!
		for _, rec := range chain {
			rec.Used++
		}
		return nil
	})
}

// Revoke durably revokes leaseID (and transitively invalidates all descendants).
func (m *Manager) Revoke(leaseID string) error {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return errors.New("lease_id is required")
	}
	return m.withRegistry(func(reg *leaseRegistry) error {
		rec, ok := reg.Records[lid]
		if !ok {
			reg.Records[lid] = &leaseRecord{Lease: Lease{ID: lid}, Revoked: true}
			return nil
		}
		rec.Revoked = true
		return nil
	})
}

func collectAncestors(reg *leaseRegistry, startID string) ([]*leaseRecord, error) {
	seen := make(map[string]bool)
	var chain []*leaseRecord
	curr := startID
	for curr != "" {
		if seen[curr] {
			return nil, fmt.Errorf("%w: cycle at lease %q", ErrDelegationDepth, curr)
		}
		if len(chain) >= maxDelegationDepth {
			return nil, fmt.Errorf("%w: depth exceeded at %q", ErrDelegationDepth, curr)
		}
		seen[curr] = true
		rec, ok := reg.Records[curr]
		if !ok {
			break
		}
		chain = append(chain, rec)
		curr = rec.Lease.ParentLeaseID
	}
	return chain, nil
}

func leaseDigest(l Lease) ([]byte, error) {
	payload := map[string]any{
		"id":              l.ID,
		"parent_lease_id": l.ParentLeaseID,
		"allowed_actions": l.AllowedActions,
		"max_calls":       l.MaxCalls,
		"resource_prefix": l.ResourcePrefix,
		"max_amount":      l.MaxAmount,
		"expires_at":      l.ExpiresAt,
		"key_id":          l.KeyID,
	}
	canon, err := proof.CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	return sum[:], nil
}

func newLeaseID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "lease_" + hex.EncodeToString(b)
}
