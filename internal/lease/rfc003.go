package lease

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/model"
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
	// Amount is the call's amount, or nil when the call states none. A lease
	// that limits the amount refuses a call whose amount is unknown.
	Amount *model.Decimal
	// Currency is the ISO 4217 code that the call states, or "".
	Currency string
	// Tokens is the most that the call may use, or nil when it does not say.
	Tokens *int64
	Now    time.Time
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

// MatchResourcePrefix reports whether resource is prefix or lies beneath it.
// Beneath starts at a boundary: "acct/12" holds acct/12 and acct/12/refunds,
// never acct/123. A prefix that ends in something other than a letter or digit
// ("acct/", "billing:", "transfer_") states its boundary itself.
func MatchResourcePrefix(resource, prefix string) bool {
	if prefix == "" || !strings.HasPrefix(resource, prefix) {
		return false
	}
	rest := resource[len(prefix):]
	if rest == "" {
		return true
	}
	last, _ := utf8.DecodeLastRuneInString(prefix)
	if last != utf8.RuneError && !unicode.IsLetter(last) && !unicode.IsDigit(last) && !unicode.IsMark(last) {
		return true
	}
	// A query belongs to the path before it.
	return strings.ContainsRune("/:?", rune(rest[0]))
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
			if v, err := model.ParseDecimal(strings.TrimSpace(c.Value)); err != nil || v.Sign() < 0 {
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

// LimitsAmount reports whether l bounds the amount of a call.
func (l Lease) LimitsAmount() bool {
	return !l.MaxAmount.IsZero() || !l.MaxTotalAmount.IsZero() || slices.ContainsFunc(l.Caveats, func(c Caveat) bool { return c.Type == "max_amount" })
}

// LimitsResource reports whether l bounds what a call may touch.
func (l Lease) LimitsResource() bool {
	return l.ResourcePrefix != "" || slices.ContainsFunc(l.Caveats, func(c Caveat) bool { return c.Type == "resource_prefix" })
}

// withinAmount is false for an unknown amount.
func withinAmount(amount *model.Decimal, limit model.Decimal) bool {
	return amount != nil && amount.Sign() >= 0 && amount.Cmp(limit) <= 0
}

func amountText(amount *model.Decimal) string {
	if amount == nil {
		return "(not stated in the call)"
	}
	return amount.String()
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
	if l.ResourcePrefix != "" && !MatchResourcePrefix(actx.ResourceKey, l.ResourcePrefix) {
		return fmt.Errorf("%w: resource %q outside prefix %q", ErrLeaseScopeDenied, actx.ResourceKey, l.ResourcePrefix)
	}
	if !l.MaxAmount.IsZero() && !withinAmount(actx.Amount, l.MaxAmount) {
		return fmt.Errorf("%w: amount %s exceeds lease max_amount %v", ErrLeaseScopeDenied, amountText(actx.Amount), l.MaxAmount)
	}
	if !l.MaxTotalAmount.IsZero() && !withinAmount(actx.Amount, l.MaxTotalAmount) {
		return fmt.Errorf("%w: amount %s exceeds lease max_total_amount %v", ErrLeaseScopeDenied, amountText(actx.Amount), l.MaxTotalAmount)
	}
	if l.Currency != "" && actx.Currency != l.Currency {
		return fmt.Errorf("%w: the call states the currency %q and the lease is for %s", ErrLeaseScopeDenied, actx.Currency, l.Currency)
	}
	if l.MaxTotalTokens != 0 {
		if actx.Tokens == nil {
			return fmt.Errorf("%w: the call does not state how many tokens it may use, and the lease limits them", ErrLeaseScopeDenied)
		}
		if *actx.Tokens < 0 || *actx.Tokens > l.MaxTotalTokens {
			return fmt.Errorf("%w: %d tokens exceed lease max_total_tokens %d", ErrLeaseScopeDenied, *actx.Tokens, l.MaxTotalTokens)
		}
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
		if !MatchResourcePrefix(actx.ResourceKey, c.Value) {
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
		lim, err := model.ParseDecimal(strings.TrimSpace(c.Value))
		if err != nil || !withinAmount(actx.Amount, lim) {
			return fmt.Errorf("%w: amount %s exceeds caveat max_amount %v", ErrCaveatDenied, amountText(actx.Amount), c.Value)
		}
	default:
		return fmt.Errorf("%w: %q", ErrUnknownCaveat, c.Type)
	}
	return nil
}

func verifySignature(l Lease, v proof.Verifier) error {
	digest, err := leaseDigest(l)
	if err != nil {
		return ErrLeaseInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(l.Signature)
	if err != nil || v.Verify(digest, sig) != nil {
		return ErrLeaseInvalid
	}
	return nil
}

// VerifyOffline verifies a Lease's signature, expiry, scope, workload
// binding, and caveats without contacting the store (RFC-003 §4.5). It says
// nothing about revocation or the remaining budget: only the authority's
// AuthorizeAndConsume does. A caller-held revocation list cannot replace it,
// because an offline verifier cannot know that its list is the latest one.
func VerifyOffline(l Lease, key proof.Verifier, keyID string, actx AuthContext) error {
	if key == nil || (keyID != "" && l.KeyID != keyID) {
		return ErrLeaseInvalid
	}
	if err := verifySignature(l, key); err != nil {
		return err
	}
	return checkLeaseClaims(l, actx)
}

// VerifyRevocations checks the signature of a RevocationList with the issuer's
// public key. It cannot tell whether the list is the latest one.
func VerifyRevocations(rl RevocationList, key proof.Verifier, keyID string) error {
	if key == nil || (keyID != "" && rl.IssuerKeyID != keyID) {
		return ErrLeaseInvalid
	}
	digest, err := revocationDigest(rl)
	if err != nil {
		return ErrLeaseInvalid
	}
	sig, err := base64.StdEncoding.DecodeString(rl.Signature)
	if err != nil || key.Verify(digest, sig) != nil {
		return ErrLeaseInvalid
	}
	return nil
}

func revocationDigest(rl RevocationList) ([]byte, error) {
	domain := ""
	switch rl.Version {
	case 1: // signed without a domain
	case revocationVersion:
		domain = revocationDomain
	default:
		return nil, fmt.Errorf("unsupported revocation list version %d", rl.Version)
	}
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
	return domainDigest(domain, canon), nil
}

// SignedRevocations builds and signs the current monotonic RevocationList from
// the durable lease registry (RFC-003 §4.5, Round 5 B1-H8).
func (m *Manager) SignedRevocations() (*RevocationList, error) {
	if m.identity == nil {
		return nil, errors.New("lease manager requires a signing identity")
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
			Version:     revocationVersion,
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
				Version:     revocationVersion,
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
	sig, err := m.identity.Sign(digest)
	if err != nil {
		return nil, err
	}
	rl.Signature = base64.StdEncoding.EncodeToString(sig)
	return &rl, nil
}
