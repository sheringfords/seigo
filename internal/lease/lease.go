package lease

import (
	"context"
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

	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrPrivilegeEscalation = errors.New("monotonic attenuation violated: child lease cannot widen parent permissions")
	ErrLeaseInvalid        = errors.New("invalid lease signature or key")
	ErrLeaseExpired        = errors.New("capability lease has expired")
	ErrLeaseConsumed       = errors.New("capability lease call budget exhausted")
	ErrLeaseTotal          = errors.New("capability lease total amount or tokens would be exceeded")
	ErrLeaseCorrupt        = errors.New("the stored lease does not say what was signed")
	ErrLeaseRevoked        = errors.New("capability lease has been revoked")
	ErrLeaseScopeDenied    = errors.New("operation outside capability lease scope")
	ErrDelegationDepth     = errors.New("capability lease delegation depth or cycle limit exceeded")
	ErrAncestorMissing     = errors.New("an ancestor of the capability lease is not in the store, so its budget and revocation cannot be checked")
	ErrLeaseSuperseded     = errors.New("capability lease was issued before the server restarted or took over the store (another authority incarnation); request a new one")
	ErrWorkloadMismatch    = errors.New("lease_denied: workload binding mismatch")
	ErrCaveatDenied        = errors.New("lease_denied: caveat not satisfied")
	ErrUnknownCaveat       = errors.New("lease_denied: unknown caveat type")
)

const (
	kvNamespace        = "capability_leases"
	kvStateKey         = "registry"
	maxDelegationDepth = 16
)

const (
	// leaseVersion is the version of every lease signed now: amounts are decimal text
	// in it. Older leases still verify, but are not issued any more. Up to version 3
	// max_amount is a float64, and up to version 2 they have no domain.
	leaseVersion  = 4
	leaseDomain   = "seigo.lease.v4\x00"
	leaseDomainV3 = "seigo.lease.v3\x00"

	// The same for the revocation list.
	revocationVersion = 2
	revocationDomain  = "seigo.revocations.v2\x00"
)

// domainDigest is the SHA-256 of canon under domain, or of canon alone when
// domain is empty.
func domainDigest(domain string, canon []byte) []byte {
	sum := sha256.Sum256(append([]byte(domain), canon...))
	return sum[:]
}

// Lease is an Ed25519-signed, short-lived, call-bounded capability token.
type Lease struct {
	ID             string   `json:"id"`
	ParentLeaseID  string   `json:"parent_lease_id,omitempty"`
	Version        int      `json:"version,omitempty"`
	Ancestors      []string `json:"ancestors,omitempty"`
	AllowedActions []string `json:"allowed_actions"`
	MaxCalls       int      `json:"max_calls"`
	ResourcePrefix string   `json:"resource_prefix,omitempty"`
	// MaxAmount is the most that one call may name, 0 for no limit.
	MaxAmount model.Decimal `json:"max_amount,omitzero"`
	// MaxTotalAmount is the most that all calls together may name, those of every
	// child included. It needs a Currency.
	MaxTotalAmount model.Decimal `json:"max_total_amount,omitzero"`
	// Currency is the ISO 4217 code that every call has to state.
	Currency string `json:"currency,omitempty"`
	// MaxTotalTokens is the same as MaxTotalAmount for the tokens that a call may use.
	MaxTotalTokens       int64    `json:"max_total_tokens,omitempty"`
	ExpiresAt            string   `json:"expires_at"`
	BoundWorkload        string   `json:"bound_workload,omitempty"`
	Caveats              []Caveat `json:"caveats,omitempty"`
	AllowFineGrainedIFC  bool     `json:"allow_fine_grained_ifc,omitempty"`
	AuthorityIncarnation uint64   `json:"authority_incarnation,omitempty"`
	AuthorityNonce       string   `json:"authority_nonce,omitempty"`
	KeyID                string   `json:"key_id"`
	Signature            string   `json:"signature"`
}

type leaseRecord struct {
	Lease   Lease `json:"lease"`
	Used    int   `json:"used"`
	Revoked bool  `json:"revoked"`

	Spent store.LeaseSpend `json:"spent,omitzero"`
}

type leaseRegistry struct {
	Records       map[string]*leaseRecord `json:"records"`
	RevocationSeq uint64                  `json:"revocation_seq,omitempty"`
	// Holds are the charges that are neither spent nor given back.
	Holds map[string]*heldCharge `json:"holds,omitempty"`
}

// heldCharge is one charge and who may still give it back (store.LeaseHold).
type heldCharge struct {
	Leases  []string         `json:"leases"`
	Holders []string         `json:"holders"`
	Spend   store.LeaseSpend `json:"spend,omitzero"`
}

// Manager issues, attenuates, verifies, consumes, and revokes capability leases.
// When backed by store.Backend, all lease records, ancestor chains, revocations,
// and call usage counters are persisted transactionally in SQLite/PostgreSQL.
type Manager struct {
	mu       sync.Mutex
	be       store.Backend
	rel      store.RelationalStore
	migrated bool
	identity *proof.Identity
	reg      *leaseRegistry
	now      func() time.Time
	// incarnation returns the authority incarnation in force (package
	// authority). A lease is good only under the one that issued it.
	life func(context.Context) (store.Life, error)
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
	m := &Manager{
		be:       be,
		identity: id,
		reg:      &leaseRegistry{Records: make(map[string]*leaseRecord)},
		now:      func() time.Time { return time.Now().UTC() },
	}
	if rel, ok := be.(store.RelationalStore); ok {
		m.rel = rel
	}
	m.life = authority.New(be, "", nil).Life
	return m
}

// UseAuthority makes a the source of the incarnation.
func (m *Manager) UseAuthority(a *authority.Authority) { m.life = a.Life }

func (m *Manager) currentLife() (store.Life, error) {
	if m.life == nil {
		return store.Life{}, nil // in memory: the leases do not outlive the process
	}
	return m.life(context.Background())
}

// checkIncarnation refuses a lease of another incarnation. What was spent of it
// may be forgotten.
func (m *Manager) checkIncarnation(l Lease) error {
	life, err := m.currentLife()
	if err != nil {
		return err
	}
	if (store.Life{Number: l.AuthorityIncarnation, Nonce: l.AuthorityNonce}) != life {
		return ErrLeaseSuperseded
	}
	return nil
}

func (m *Manager) ensureLegacyMigrated(ctx context.Context) error {
	if m.rel == nil {
		return nil
	}
	m.mu.Lock()
	if m.migrated {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	cur, exists, err := m.be.GetKV(ctx, kvNamespace, kvStateKey)
	if err != nil {
		return err
	}
	if exists && len(cur) > 0 {
		reg := &leaseRegistry{Records: make(map[string]*leaseRecord)}
		if err := json.Unmarshal(cur, reg); err != nil {
			return err
		}
		nowUTC := m.now().UTC().Format(time.RFC3339Nano)
		for _, rec := range reg.Records {
			if rec == nil {
				continue
			}
			b, err := json.Marshal(rec.Lease)
			if err != nil {
				return err
			}
			// A row that is there already has the newer count: an earlier move got this
			// far, and stopped before it could clear the old state.
			if err := m.rel.InsertLease(ctx, store.LeaseRow{
				LeaseID:   rec.Lease.ID,
				ParentID:  rec.Lease.ParentLeaseID,
				LeaseJSON: string(b),
				UsedCalls: rec.Used,
				MaxCalls:  rec.Lease.MaxCalls,
				Revoked:   rec.Revoked,
				ExpiresAt: rec.Lease.ExpiresAt,
				UpdatedAt: nowUTC,
			}); err != nil && !errors.Is(err, store.ErrLeaseDuplicate) {
				return fmt.Errorf("move lease %s: %w", rec.Lease.ID, err)
			}
			if rec.Revoked {
				if _, err := m.rel.RevokeLease(ctx, rec.Lease.ID, nowUTC); err != nil {
					return fmt.Errorf("move the revocation of lease %s: %w", rec.Lease.ID, err)
				}
			}
		}
		if err := m.be.UpdateKV(ctx, kvNamespace, kvStateKey, func(_ []byte, _ bool) ([]byte, error) { return nil, nil }); err != nil {
			return fmt.Errorf("clear the moved leases: %w", err)
		}
	}
	m.mu.Lock()
	m.migrated = true
	m.mu.Unlock()
	return nil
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
		return errors.New("lease manager requires a signing identity")
	}
	l.KeyID = m.identity.KeyID
	l.Version = leaseVersion
	life, err := m.currentLife()
	if err != nil {
		return err
	}
	l.AuthorityIncarnation, l.AuthorityNonce = life.Number, life.Nonce
	digest, err := leaseDigest(*l)
	if err != nil {
		return err
	}
	sig, err := m.identity.Sign(digest)
	if err != nil {
		return err
	}
	l.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifySignature checks the signature over the canonical lease payload.
func (m *Manager) VerifySignature(l Lease) error {
	if m.identity == nil || l.KeyID != m.identity.KeyID {
		return ErrLeaseInvalid
	}
	v, err := m.identity.Verifier()
	if err != nil {
		return ErrLeaseInvalid
	}
	return verifySignature(l, v)
}

// Issue creates, signs, and durably registers a new root capability lease.
func (m *Manager) Issue(spec Lease) (*Lease, error) {
	if len(spec.AllowedActions) == 0 {
		return nil, errors.New("allowed_actions must be non-empty")
	}
	if spec.MaxCalls <= 0 {
		return nil, errors.New("max_calls must be positive")
	}
	if err := validateTotals(&spec); err != nil {
		return nil, err
	}
	if _, err := time.Parse(time.RFC3339Nano, spec.ExpiresAt); err != nil {
		return nil, fmt.Errorf("invalid expires_at: %w", err)
	}
	if err := validateCaveats(spec.Caveats); err != nil {
		return nil, err
	}
	if m.rel != nil {
		ctx := context.Background()
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return nil, err
		}
		if strings.TrimSpace(spec.ID) == "" {
			spec.ID = newLeaseID()
		}
		if err := m.sign(&spec); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(spec)
		if err != nil {
			return nil, err
		}
		err = m.rel.InsertLease(ctx, store.LeaseRow{
			LeaseID:   spec.ID,
			ParentID:  spec.ParentLeaseID,
			LeaseJSON: string(raw),
			UsedCalls: 0,
			MaxCalls:  spec.MaxCalls,
			Revoked:   false,
			ExpiresAt: spec.ExpiresAt,
			UpdatedAt: m.now().UTC().Format(time.RFC3339Nano),
		})
		if errors.Is(err, store.ErrLeaseDuplicate) {
			return nil, fmt.Errorf("duplicate lease id %q", spec.ID)
		}
		if err != nil {
			return nil, err
		}
		out := spec
		return &out, nil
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
	if err := m.checkIncarnation(*parent); err != nil {
		return nil, err
	}
	parentExp, err := time.Parse(time.RFC3339Nano, parent.ExpiresAt)
	if err != nil || m.now().After(parentExp) {
		return nil, ErrLeaseExpired
	}
	if _, err := time.Parse(time.RFC3339Nano, child.ExpiresAt); err != nil {
		return nil, fmt.Errorf("invalid child expires_at: %w", err)
	}
	if err := validateTotals(&child); err != nil {
		return nil, err
	}
	if err := validateCaveats(child.Caveats); err != nil {
		return nil, err
	}
	if err := checkAttenuation(child, *parent); err != nil {
		return nil, err
	}

	if m.rel != nil {
		ctx := context.Background()
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return nil, err
		}
		chain, err := m.storedChain(ctx, parent.ID, maxDelegationDepth-1)
		if err != nil {
			return nil, err
		}
		if err := checkSignedAncestors(parent.Ancestors, chain); err != nil {
			return nil, err
		}
		if _, err := m.checkChain(*parent, chain[0], chain[1:]); err != nil {
			return nil, err
		}
		if err := checkRemaining(child, *parent, chain[0].Used); err != nil {
			return nil, err
		}
		parentUsed := chain[0].UsedCalls
		remaining := parent.MaxCalls - parentUsed
		if child.MaxCalls <= 0 || child.MaxCalls > remaining {
			return nil, fmt.Errorf("%w: child max_calls=%d exceeds parent remaining=%d", ErrPrivilegeEscalation, child.MaxCalls, remaining)
		}
		if strings.TrimSpace(child.ID) == "" {
			child.ID = newLeaseID()
		}
		child.ParentLeaseID = parent.ID
		ancestors := make([]string, 0, 1+len(parent.Ancestors))
		ancestors = append(ancestors, parent.ID)
		ancestors = append(ancestors, parent.Ancestors...)
		child.Ancestors = ancestors
		if err := m.sign(&child); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(child)
		if err != nil {
			return nil, err
		}
		err = m.rel.InsertLease(ctx, store.LeaseRow{
			LeaseID:   child.ID,
			ParentID:  child.ParentLeaseID,
			LeaseJSON: string(raw),
			UsedCalls: 0,
			MaxCalls:  child.MaxCalls,
			Revoked:   false,
			ExpiresAt: child.ExpiresAt,
			UpdatedAt: m.now().UTC().Format(time.RFC3339Nano),
		})
		if errors.Is(err, store.ErrLeaseDuplicate) {
			return nil, fmt.Errorf("duplicate lease id %q", child.ID)
		}
		if err != nil {
			return nil, err
		}
		out := child
		return &out, nil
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
		rows, err := recordRows(chain)
		if err != nil {
			return err
		}
		if err := checkSignedAncestors(parent.Ancestors, rows); err != nil {
			return err
		}
		if _, err := m.checkChain(*parent, rows[0], rows[1:]); err != nil {
			return err
		}
		if err := checkRemaining(child, *parent, chain[0].Spent); err != nil {
			return err
		}
		parentUsed := chain[0].Used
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
		// Round 5 B1-H8: cryptographically chain the full ancestor list & sign version.
		ancestors := make([]string, 0, 1+len(parent.Ancestors))
		ancestors = append(ancestors, parent.ID)
		ancestors = append(ancestors, parent.Ancestors...)
		child.Ancestors = ancestors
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
func (m *Manager) AuthorizeAndConsume(l *Lease, action, resourceKey string, amount model.Decimal) error {
	return m.AuthorizeAndConsumeWithContext(l, AuthContext{
		Action:      action,
		ResourceKey: resourceKey,
		Amount:      &amount,
		Now:         m.now(),
	})
}

// AuthorizeAndConsumeWithContext validates signature, expiry, action, resource,
// amount, workload binding, and all caveats, then transactionally checks and
// charges the ENTIRE ancestor chain up to the root lease.
func (m *Manager) AuthorizeAndConsumeWithContext(l *Lease, actx AuthContext) error {
	return m.Reserve(l, actx, store.LeaseHold{})
}

// Reserve does what AuthorizeAndConsumeWithContext does, once for hold.Key: who
// reserves the same key again is checked, and not charged. End it with Settle. A
// hold without a key cannot be given back.
func (m *Manager) Reserve(l *Lease, actx AuthContext, hold store.LeaseHold) error {
	return m.ReserveContext(context.Background(), l, actx, hold)
}

// ReserveContext is Reserve for work that ctx bounds.
func (m *Manager) ReserveContext(ctx context.Context, l *Lease, actx AuthContext, hold store.LeaseHold) error {
	if l == nil {
		return ErrLeaseInvalid
	}
	if err := m.VerifySignature(*l); err != nil {
		return err
	}
	if err := m.checkIncarnation(*l); err != nil {
		return err
	}
	if actx.Now.IsZero() {
		actx.Now = m.now()
	}
	if err := checkLeaseClaims(*l, actx); err != nil {
		return err
	}
	now := actx.Now

	if m.rel != nil {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return err
		}
		nowUTC := now.UTC().Format(time.RFC3339Nano)
		// Every ancestor must be there, or its budget and revocation would
		// silently not count.
		chain, err := m.storedChain(ctx, l.ParentLeaseID, maxDelegationDepth-1)
		if err != nil {
			return err
		}
		if err := checkSignedAncestors(l.Ancestors, chain); err != nil {
			return err
		}
		own, exists, err := m.rel.GetLease(ctx, l.ID)
		if err != nil {
			return err
		}
		if !exists {
			own = &store.LeaseRow{LeaseID: l.ID, ParentID: l.ParentLeaseID, MaxCalls: l.MaxCalls, ExpiresAt: l.ExpiresAt}
		}
		totals, err := m.checkChain(*l, *own, chain)
		if err != nil {
			return err
		}
		// An externally signed lease gets its row here, once its ancestors are
		// known to be there and to allow it.
		if !exists {
			raw, err := json.Marshal(*l)
			if err != nil {
				return err
			}
			if err := m.rel.InsertLease(ctx, store.LeaseRow{
				LeaseID:   l.ID,
				ParentID:  l.ParentLeaseID,
				LeaseJSON: string(raw),
				MaxCalls:  l.MaxCalls,
				ExpiresAt: l.ExpiresAt,
				UpdatedAt: nowUTC,
			}); err != nil && !errors.Is(err, store.ErrLeaseDuplicate) { // another call was first
				return err
			}
		}
		persistedAncestors := make([]string, 0, len(chain)+1)
		for _, row := range chain {
			persistedAncestors = append(persistedAncestors, row.LeaseID)
		}
		err = m.rel.ReserveLeaseCall(ctx, hold, store.LeaseCharge{LeaseID: l.ID, AncestorIDs: persistedAncestors, Spend: actx.spend(), Totals: totals}, nowUTC)
		switch {
		case errors.Is(err, store.ErrLeaseRevoked):
			return ErrLeaseRevoked
		case errors.Is(err, store.ErrLeaseExpired):
			return ErrLeaseExpired
		case errors.Is(err, store.ErrLeaseExhausted):
			return fmt.Errorf("%w: lease %s exhausted", ErrLeaseConsumed, l.ID)
		case errors.Is(err, store.ErrLeaseTotal):
			return fmt.Errorf("%w: lease %s or an ancestor", ErrLeaseTotal, l.ID)
		case errors.Is(err, store.ErrLeaseNotFound):
			return ErrLeaseInvalid
		}
		return err
	}

	return m.withRegistry(func(reg *leaseRegistry) (err error) {
		if _, ok := reg.Records[l.ID]; !ok {
			reg.Records[l.ID] = &leaseRecord{Lease: *l}
			defer func() {
				if err != nil {
					delete(reg.Records, l.ID) // a refused lease leaves no record
				}
			}()
		}
		chain, err := collectAncestors(reg, l.ID)
		if err != nil {
			return err
		}
		rows, err := recordRows(chain)
		if err != nil {
			return err
		}
		if err := checkSignedAncestors(l.Ancestors, rows); err != nil {
			return err
		}
		totals, err := m.checkChain(*l, rows[0], rows[1:])
		if err != nil {
			return err
		}
		held := reg.Holds[hold.Key]
		charged := held != nil
		// Validate EVERY lease in the ancestor chain before charging any of them.
		for _, rec := range chain {
			if rec.Revoked {
				return ErrLeaseRevoked
			}
			aExp, pErr := time.Parse(time.RFC3339Nano, rec.Lease.ExpiresAt)
			if pErr != nil || now.After(aExp) {
				return ErrLeaseExpired
			}
			if !charged && rec.Used >= rec.Lease.MaxCalls {
				return fmt.Errorf("%w: lease %s exhausted (%d/%d)", ErrLeaseConsumed, rec.Lease.ID, rec.Used, rec.Lease.MaxCalls)
			}
			if !charged && !actx.spend().Limited(totals[rec.Lease.ID]).Within(rec.Spent, totals[rec.Lease.ID]) {
				return fmt.Errorf("%w: lease %s", ErrLeaseTotal, rec.Lease.ID)
			}
		}
		if !charged {
			// Atomically charge every lease in the ancestor chain up to the root!
			held = &heldCharge{Spend: actx.spend()}
			for _, rec := range chain {
				spend := held.Spend.Limited(totals[rec.Lease.ID])
				rec.Used++
				rec.Spent.Amount, rec.Spent.Tokens = rec.Spent.Amount.Add(spend.Amount), rec.Spent.Tokens+spend.Tokens
				held.Leases = append(held.Leases, rec.Lease.ID)
			}
		}
		if hold.Key != "" && !slices.Contains(held.Holders, hold.Holder) {
			held.Holders = append(held.Holders, hold.Holder)
			if reg.Holds == nil {
				reg.Holds = map[string]*heldCharge{}
			}
			reg.Holds[hold.Key] = held
		}
		return nil
	})
}

// Settle ends the part of hold.Holder in a reserved charge. A spent call is gone.
// Otherwise the leases get it back once the last holder has settled. Settling
// again changes nothing.
func (m *Manager) Settle(hold store.LeaseHold, spent bool) error {
	if m.rel != nil {
		return m.rel.SettleLeaseCall(context.Background(), hold, spent, m.now().UTC().Format(time.RFC3339Nano))
	}
	return m.withRegistry(func(reg *leaseRegistry) error {
		held := reg.Holds[hold.Key]
		if held == nil || !slices.Contains(held.Holders, hold.Holder) {
			return nil
		}
		held.Holders = slices.DeleteFunc(held.Holders, func(h string) bool { return h == hold.Holder })
		if !spent && len(held.Holders) > 0 {
			return nil
		}
		delete(reg.Holds, hold.Key)
		if !spent {
			for _, id := range held.Leases {
				if rec := reg.Records[id]; rec != nil && rec.Used > 0 {
					spend := held.Spend.Limited(rec.Lease.totals())
					rec.Used--
					rec.Spent.Amount, rec.Spent.Tokens = rec.Spent.Amount.Sub(spend.Amount), rec.Spent.Tokens-spend.Tokens
				}
			}
		}
		return nil
	})
}

// Revoke durably revokes leaseID (and transitively invalidates all descendants),
// advancing the durable monotonic revocation sequence number (B1-H8).
func (m *Manager) Revoke(leaseID string) error {
	lid := strings.TrimSpace(leaseID)
	if lid == "" {
		return errors.New("lease_id is required")
	}
	if m.rel != nil {
		ctx := context.Background()
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return err
		}
		_, err := m.rel.RevokeLease(ctx, lid, m.now().UTC().Format(time.RFC3339Nano))
		return err
	}
	return m.withRegistry(func(reg *leaseRegistry) error {
		rec, ok := reg.Records[lid]
		if !ok {
			reg.Records[lid] = &leaseRecord{Lease: Lease{ID: lid}, Revoked: true}
		} else {
			rec.Revoked = true
		}
		reg.RevocationSeq++
		return nil
	})
}

// storedChain returns the stored lease startID and its ancestors up to the root.
// A lease that is not in the store, a revoked one, a cycle and a chain of more
// than limit leases are refused.
func (m *Manager) storedChain(ctx context.Context, startID string, limit int) ([]store.LeaseRow, error) {
	seen := map[string]bool{}
	var chain []store.LeaseRow
	for id := startID; id != ""; {
		if seen[id] {
			return nil, fmt.Errorf("%w: cycle at lease %q", ErrDelegationDepth, id)
		}
		if len(chain) >= limit {
			return nil, fmt.Errorf("%w: depth exceeded at %q", ErrDelegationDepth, id)
		}
		seen[id] = true
		row, exists, err := m.rel.GetLease(ctx, id)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, fmt.Errorf("%w: lease %q", ErrAncestorMissing, id)
		}
		if row.Revoked {
			return nil, ErrLeaseRevoked
		}
		row.LeaseID = id
		chain = append(chain, *row)
		id = row.ParentID
	}
	return chain, nil
}

// checkSignedAncestors refuses a chain that lacks an ancestor the lease was
// signed with. The parent links in the store are not signed, so one that was cut
// shows only here.
func checkSignedAncestors(signed []string, chain []store.LeaseRow) error {
	for _, id := range signed {
		if !slices.ContainsFunc(chain, func(row store.LeaseRow) bool { return row.LeaseID == id }) {
			return fmt.Errorf("%w: lease %q", ErrAncestorMissing, id)
		}
	}
	return nil
}

// recordRows is chain in the form that it has in a relational store.
func recordRows(chain []*leaseRecord) ([]store.LeaseRow, error) {
	rows := make([]store.LeaseRow, len(chain))
	for i, rec := range chain {
		raw, err := json.Marshal(rec.Lease)
		if err != nil {
			return nil, err
		}
		rows[i] = store.LeaseRow{LeaseID: rec.Lease.ID, ParentID: rec.Lease.ParentLeaseID, LeaseJSON: string(raw),
			MaxCalls: rec.Lease.MaxCalls, Revoked: rec.Revoked, ExpiresAt: rec.Lease.ExpiresAt}
	}
	return rows, nil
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
			return nil, fmt.Errorf("%w: lease %q", ErrAncestorMissing, curr)
		}
		chain = append(chain, rec)
		curr = rec.Lease.ParentLeaseID
	}
	return chain, nil
}

func leaseDigest(l Lease) ([]byte, error) {
	if l.Version < 0 || l.Version > leaseVersion {
		return nil, fmt.Errorf("unsupported lease version %d", l.Version)
	}
	domain := ""
	switch l.Version {
	case leaseVersion:
		domain = leaseDomain
	case 3:
		domain = leaseDomainV3
	}
	var maxAmount any = l.MaxAmount
	if l.Version < 4 {
		// What was signed is a float64. A decimal that it does not name is another
		// amount than the signed one.
		amount, exact := l.MaxAmount.Float64()
		if !exact {
			return nil, fmt.Errorf("max_amount %s was not signed by a lease of version %d", l.MaxAmount, l.Version)
		}
		maxAmount = amount
	}
	payload := map[string]any{
		"id":              l.ID,
		"parent_lease_id": l.ParentLeaseID,
		"allowed_actions": l.AllowedActions,
		"max_calls":       l.MaxCalls,
		"resource_prefix": l.ResourcePrefix,
		"max_amount":      maxAmount,
		"expires_at":      l.ExpiresAt,
		"key_id":          l.KeyID,
	}
	// Backwards-compatible v0.6 fields: included in signed digest only when set.
	if l.Version > 0 {
		payload["version"] = l.Version
	}
	if len(l.Ancestors) > 0 {
		payload["ancestors"] = l.Ancestors
	}
	if l.BoundWorkload != "" {
		payload["bound_workload"] = l.BoundWorkload
	}
	if len(l.Caveats) > 0 {
		payload["caveats"] = l.Caveats
	}
	if l.AllowFineGrainedIFC {
		payload["allow_fine_grained_ifc"] = true
	}
	if l.AuthorityIncarnation > 0 {
		payload["authority_incarnation"] = l.AuthorityIncarnation
	}
	if l.AuthorityNonce != "" {
		payload["authority_nonce"] = l.AuthorityNonce
	}
	if !l.MaxTotalAmount.IsZero() {
		payload["max_total_amount"] = l.MaxTotalAmount
	}
	if l.Currency != "" {
		payload["currency"] = l.Currency
	}
	if l.MaxTotalTokens != 0 {
		payload["max_total_tokens"] = l.MaxTotalTokens
	}
	canon, err := proof.CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	return domainDigest(domain, canon), nil
}

// NewID returns a fresh random lease ID.
func NewID() string { return newLeaseID() }

func newLeaseID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "lease_" + hex.EncodeToString(b)
}
