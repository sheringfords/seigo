package lease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

var (
	ErrPrivilegeEscalation = errors.New("monotonic attenuation violated: child lease cannot widen parent permissions")
	ErrLeaseInvalid        = errors.New("invalid lease signature or key")
	ErrLeaseExpired        = errors.New("capability lease has expired")
	ErrLeaseConsumed       = errors.New("capability lease call budget exhausted")
	ErrLeaseRevoked        = errors.New("capability lease has been revoked")
	ErrLeaseScopeDenied    = errors.New("operation outside capability lease scope")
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

// Manager issues, attenuates, verifies, consumes, and revokes capability leases.
type Manager struct {
	mu       sync.Mutex
	identity *proof.Identity
	used     map[string]int
	revoked  map[string]bool
	parents  map[string]string // childID -> parentID
	now      func() time.Time
}

// NewManager creates a lease Manager backed by Seigo's Ed25519 signing identity.
func NewManager(id *proof.Identity) *Manager {
	return &Manager{
		identity: id,
		used:     make(map[string]int),
		revoked:  make(map[string]bool),
		parents:  make(map[string]string),
		now:      func() time.Time { return time.Now().UTC() },
	}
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

// Issue creates and signs a new root capability lease.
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
	if strings.TrimSpace(spec.ID) == "" {
		spec.ID = newLeaseID()
	}
	if err := m.sign(&spec); err != nil {
		return nil, err
	}
	return &spec, nil
}

// Attenuate derives a child lease from parent while strictly enforcing monotonic
// attenuation: a child can ONLY narrow permissions, call budget, resource prefix,
// amount cap, and expiration — never widen them.
func (m *Manager) Attenuate(parent *Lease, child Lease) (*Lease, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if parent == nil {
		return nil, ErrLeaseInvalid
	}
	if err := m.VerifySignature(*parent); err != nil {
		return nil, err
	}
	if m.isRevokedLocked(parent.ID) {
		return nil, ErrLeaseRevoked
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

	remaining := parent.MaxCalls - m.used[parent.ID]
	if child.MaxCalls <= 0 || child.MaxCalls > remaining {
		return nil, fmt.Errorf("%w: child max_calls=%d exceeds parent remaining=%d", ErrPrivilegeEscalation, child.MaxCalls, remaining)
	}

	if parent.ResourcePrefix != "" && !strings.HasPrefix(child.ResourcePrefix, parent.ResourcePrefix) {
		return nil, fmt.Errorf("%w: child resource_prefix %q widens parent %q", ErrPrivilegeEscalation, child.ResourcePrefix, parent.ResourcePrefix)
	}

	if parent.MaxAmount > 0 && (child.MaxAmount <= 0 || child.MaxAmount > parent.MaxAmount) {
		return nil, fmt.Errorf("%w: child max_amount=%v widens parent max_amount=%v", ErrPrivilegeEscalation, child.MaxAmount, parent.MaxAmount)
	}

	if strings.TrimSpace(child.ID) == "" {
		child.ID = newLeaseID()
	}
	child.ParentLeaseID = parent.ID
	if err := m.sign(&child); err != nil {
		return nil, err
	}
	m.parents[child.ID] = parent.ID
	return &child, nil
}

// AuthorizeAndConsume validates signature, revocation, TTL, scope, amount, and
// call budget, atomically consuming 1 call on the lease (and its ancestors).
func (m *Manager) AuthorizeAndConsume(l *Lease, action, resourceKey string, amount float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if l == nil {
		return ErrLeaseInvalid
	}
	if err := m.VerifySignature(*l); err != nil {
		return err
	}
	if m.isRevokedLocked(l.ID) {
		return ErrLeaseRevoked
	}
	exp, err := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if err != nil || m.now().After(exp) {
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
	if m.used[l.ID] >= l.MaxCalls {
		return fmt.Errorf("%w: %d/%d calls used", ErrLeaseConsumed, m.used[l.ID], l.MaxCalls)
	}

	m.used[l.ID]++
	if l.ParentLeaseID != "" {
		m.used[l.ParentLeaseID]++
	}
	return nil
}

// Revoke revokes leaseID (and transitively invalidates any child leases).
func (m *Manager) Revoke(leaseID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revoked[strings.TrimSpace(leaseID)] = true
}

func (m *Manager) isRevokedLocked(id string) bool {
	curr := id
	for curr != "" {
		if m.revoked[curr] {
			return true
		}
		curr = m.parents[curr]
	}
	return false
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
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "lease_" + hex.EncodeToString(b)
}
