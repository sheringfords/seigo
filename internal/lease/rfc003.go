package lease

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// Caveat is a Macaroon/Biscuit-style first-party restriction appended to a Lease.
// The caveat language is closed and deterministic (no arbitrary code evaluation).
type Caveat struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// AuthContext carries request attributes verified against a Lease's workload
// binding and caveats.
type AuthContext struct {
	Action      string
	ResourceKey string
	Method      string
	Transport   string // "http", "mcp", "cli"
	WorkloadID  string // derived by Seigo (mTLS SPIFFE SAN, principal:<name>, or loopback dev header)
	Amount      float64
	Now         time.Time
}

// RevocationList is a signed, sequence-numbered snapshot of revoked lease IDs
// for offline / partition-tolerant verification (RFC-003 §4.5, Round 5 B1-H8).
type RevocationList struct {
	Version     int      `json:"version"`
	IssuerKeyID string   `json:"issuer_key_id"`
	Seq         uint64   `json:"seq"`
	IssuedAt    string   `json:"issued_at"`
	Revoked     []string `json:"revoked"`
	Signature   string   `json:"signature"`
}

func (l Lease) hasV2Fields() bool {
	return len(l.Ancestors) > 0 || l.BoundWorkload != "" || len(l.Caveats) > 0 || l.AllowFineGrainedIFC
}

// MatchWorkloadPrefix checks segment-aware prefix matching so
// "spiffe://example.internal/agent/fork-7" does NOT match
// "spiffe://example.internal/agent/fork-70" (Round 5 B1-H7).
func MatchWorkloadPrefix(workload, prefix string) bool {
	w := strings.TrimSpace(workload)
	p := strings.TrimSpace(prefix)
	if w == "" || p == "" {
		return false
	}
	if w == p {
		return true
	}
	if strings.HasSuffix(p, "/") {
		return strings.HasPrefix(w, p) && len(w) > len(p)
	}
	return strings.HasPrefix(w, p+"/")
}

func validateCaveats(caveats []Caveat) error {
	for _, c := range caveats {
		switch c.Type {
		case "method", "transport", "workload_prefix", "resource_prefix":
			if strings.TrimSpace(c.Value) == "" {
				return fmt.Errorf("%w: caveat %q requires a non-empty value", ErrCaveatDenied, c.Type)
			}
		case "not_before":
			if _, err := time.Parse(time.RFC3339, c.Value); err != nil {
				if _, err2 := time.Parse(time.RFC3339Nano, c.Value); err2 != nil {
					return fmt.Errorf("%w: invalid not_before %q", ErrCaveatDenied, c.Value)
				}
			}
		case "max_amount":
			v, err := strconv.ParseFloat(strings.TrimSpace(c.Value), 64)
			if err != nil || v < 0 {
				return fmt.Errorf("%w: invalid max_amount %q", ErrCaveatDenied, c.Value)
			}
		default:
			return fmt.Errorf("%w: %q", ErrUnknownCaveat, c.Type)
		}
	}
	return nil
}

func caveatsSuperset(child, parent []Caveat) bool {
	for _, pc := range parent {
		if !slices.Contains(child, pc) {
			return false
		}
	}
	return true
}

func checkLeaseClaims(l Lease, actx AuthContext) error {
	now := actx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp, err := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if err != nil || now.After(exp) {
		return ErrLeaseExpired
	}
	if !slices.Contains(l.AllowedActions, actx.Action) {
		return fmt.Errorf("%w: action %q not in lease allowlist", ErrLeaseScopeDenied, actx.Action)
	}
	if l.ResourcePrefix != "" && !strings.HasPrefix(actx.ResourceKey, l.ResourcePrefix) {
		return fmt.Errorf("%w: resource %q outside prefix %q", ErrLeaseScopeDenied, actx.ResourceKey, l.ResourcePrefix)
	}
	if l.MaxAmount > 0 && actx.Amount > l.MaxAmount {
		return fmt.Errorf("%w: amount %v exceeds lease max_amount %v", ErrLeaseScopeDenied, actx.Amount, l.MaxAmount)
	}
	if l.BoundWorkload != "" {
		if !MatchWorkloadPrefix(actx.WorkloadID, l.BoundWorkload) {
			return fmt.Errorf("%w: caller %q does not match bound_workload %q", ErrWorkloadMismatch, actx.WorkloadID, l.BoundWorkload)
		}
	}
	for _, c := range l.Caveats {
		if err := evalCaveat(c, actx, now); err != nil {
			return err
		}
	}
	return nil
}

func evalCaveat(c Caveat, actx AuthContext, now time.Time) error {
	switch c.Type {
	case "method":
		if !strings.EqualFold(strings.TrimSpace(actx.Method), strings.TrimSpace(c.Value)) {
			return fmt.Errorf("%w: method %q != %q", ErrCaveatDenied, actx.Method, c.Value)
		}
	case "transport":
		if !strings.EqualFold(strings.TrimSpace(actx.Transport), strings.TrimSpace(c.Value)) {
			return fmt.Errorf("%w: transport %q != %q", ErrCaveatDenied, actx.Transport, c.Value)
		}
	case "workload_prefix":
		if !MatchWorkloadPrefix(actx.WorkloadID, c.Value) {
			return fmt.Errorf("%w: workload %q outside prefix %q", ErrWorkloadMismatch, actx.WorkloadID, c.Value)
		}
	case "resource_prefix":
		if !strings.HasPrefix(actx.ResourceKey, c.Value) {
			return fmt.Errorf("%w: resource %q outside caveat prefix %q", ErrCaveatDenied, actx.ResourceKey, c.Value)
		}
	case "not_before":
		nb, err := time.Parse(time.RFC3339Nano, c.Value)
		if err != nil {
			nb, err = time.Parse(time.RFC3339, c.Value)
		}
		if err != nil || now.Before(nb) {
			return fmt.Errorf("%w: not valid before %s", ErrCaveatDenied, c.Value)
		}
	case "max_amount":
		lim, err := strconv.ParseFloat(strings.TrimSpace(c.Value), 64)
		if err != nil || actx.Amount > lim {
			return fmt.Errorf("%w: amount %v exceeds caveat max_amount %v", ErrCaveatDenied, actx.Amount, c.Value)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnknownCaveat, c.Type)
	}
	return nil
}

// VerifyOffline verifies a Lease's Ed25519 signature, expiry, scope, workload
// binding, and caveats without contacting the store (RFC-003 §4.5).
func VerifyOffline(l Lease, pub ed25519.PublicKey, keyID string, actx AuthContext) error {
	if len(pub) != ed25519.PublicKeySize || (keyID != "" && l.KeyID != keyID) {
		return ErrLeaseInvalid
	}
	digest, err := leaseDigest(l)
	if err != nil {
		return ErrLeaseInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(l.Signature)
	if err != nil || !ed25519.Verify(pub, digest, sig) {
		return ErrLeaseInvalid
	}
	return checkLeaseClaims(l, actx)
}

func revocationDigest(rl RevocationList) ([]byte, error) {
	rev := append([]string(nil), rl.Revoked...)
	sort.Strings(rev)
	payload := map[string]any{
		"version":       rl.Version,
		"issuer_key_id": rl.IssuerKeyID,
		"seq":           rl.Seq,
		"issued_at":     rl.IssuedAt,
		"revoked":       rev,
	}
	canon, err := proof.CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	return sum[:], nil
}

// SignedRevocations builds and signs the current monotonic RevocationList from
// the durable lease registry (RFC-003 §4.5, Round 5 B1-H8).
func (m *Manager) SignedRevocations() (*RevocationList, error) {
	if m.identity == nil {
		return nil, errors.New("lease manager requires Ed25519 identity")
	}
	var rl RevocationList
	if m.rel != nil {
		ctx := context.Background()
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return nil, err
		}
		rows, err := m.rel.ListLeases(ctx)
		if err != nil {
			return nil, err
		}
		seq, err := m.rel.GetRevocationSeq(ctx)
		if err != nil {
			return nil, err
		}
		var revoked []string
		for _, r := range rows {
			if r.Revoked {
				revoked = append(revoked, r.LeaseID)
			}
		}
		sort.Strings(revoked)
		rl = RevocationList{
			Version:     1,
			IssuerKeyID: m.identity.KeyID,
			Seq:         seq,
			IssuedAt:    m.now().UTC().Format(time.RFC3339Nano),
			Revoked:     revoked,
		}
	} else {
		err := m.withRegistry(func(reg *leaseRegistry) error {
			var revoked []string
			for id, rec := range reg.Records {
				if rec != nil && rec.Revoked {
					revoked = append(revoked, id)
				}
			}
			sort.Strings(revoked)
			rl = RevocationList{
				Version:     1,
				IssuerKeyID: m.identity.KeyID,
				Seq:         reg.RevocationSeq,
				IssuedAt:    m.now().UTC().Format(time.RFC3339Nano),
				Revoked:     revoked,
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	digest, err := revocationDigest(rl)
	if err != nil {
		return nil, err
	}
	rl.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(m.identity.PrivateKey, digest))
	return &rl, nil
}

// VerifyOfflineWithRevocations performs offline lease verification plus
// partition-tolerant revocation checks:
//  1. Verifies the RevocationList Ed25519 signature and IssuerKeyID.
//  2. Rejects revocation list sequence regression (rl.Seq < minSeq, B1-H8).
//  3. Fails closed if now - rl.IssuedAt > maxStaleness (CAP safety).
//  4. Rejects if l.ID, l.ParentLeaseID, or any signed ancestor in l.Ancestors is revoked.
func VerifyOfflineWithRevocations(
	l Lease,
	pub ed25519.PublicKey,
	keyID string,
	rl *RevocationList,
	maxStaleness time.Duration,
	minSeq uint64,
	actx AuthContext,
) error {
	if rl == nil {
		return ErrRevocationStale
	}
	if len(pub) != ed25519.PublicKeySize || (keyID != "" && rl.IssuerKeyID != keyID) {
		return ErrLeaseInvalid
	}
	rlDigest, err := revocationDigest(*rl)
	if err != nil {
		return ErrLeaseInvalid
	}
	rlSig, err := base64.StdEncoding.DecodeString(rl.Signature)
	if err != nil || !ed25519.Verify(pub, rlDigest, rlSig) {
		return ErrLeaseInvalid
	}
	if rl.Seq < minSeq {
		return fmt.Errorf("%w: revocation seq %d < last seen %d", ErrRevocationReplay, rl.Seq, minSeq)
	}
	now := actx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	issuedAt, err := time.Parse(time.RFC3339Nano, rl.IssuedAt)
	if err != nil {
		return ErrRevocationStale
	}
	if maxStaleness <= 0 || now.Sub(issuedAt) > maxStaleness {
		return fmt.Errorf("%w: revocation list age %v exceeds max_staleness %v", ErrRevocationStale, now.Sub(issuedAt), maxStaleness)
	}
	revSet := make(map[string]bool, len(rl.Revoked))
	for _, id := range rl.Revoked {
		revSet[id] = true
	}
	if revSet[l.ID] || (l.ParentLeaseID != "" && revSet[l.ParentLeaseID]) {
		return ErrLeaseRevoked
	}
	for _, anc := range l.Ancestors {
		if revSet[anc] {
			return ErrLeaseRevoked
		}
	}
	return VerifyOffline(l, pub, keyID, actx)
}
