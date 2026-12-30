package lease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// lossyStore has lost a lease row, or the parent link of one.
type lossyStore struct {
	*store.Store
	lost, cut string
}

func (l *lossyStore) GetLease(ctx context.Context, id string) (*store.LeaseRow, bool, error) {
	if id == l.lost {
		return nil, false, nil
	}
	row, ok, err := l.Store.GetLease(ctx, id)
	if row != nil && id == l.cut {
		row.ParentID = ""
	}
	return row, ok, err
}

// A lease whose ancestor is not in the store was accepted: the walk ended at the
// gap, so the budget and the revocation of everything above it did not count.
func TestMissingAncestorIsRefused(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spec := Lease{AllowedActions: []string{"deploy"}, MaxCalls: 3, ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)}
	chain := func(t *testing.T, m *Manager) (root, mid, leaf *Lease) {
		t.Helper()
		root, err := m.Issue(t.Context(), spec)
		if err != nil {
			t.Fatal(err)
		}
		if mid, err = m.Attenuate(t.Context(), root, spec); err != nil {
			t.Fatal(err)
		}
		if leaf, err = m.Attenuate(t.Context(), mid, spec); err != nil {
			t.Fatal(err)
		}
		if err := m.AuthorizeAndConsume(t.Context(), leaf, "deploy", "", model.MustDecimal("0")); err != nil {
			t.Fatalf("the whole chain is there: %v", err)
		}
		return root, mid, leaf
	}
	refused := func(t *testing.T, m *Manager, l *Lease) {
		t.Helper()
		if err := m.AuthorizeAndConsume(t.Context(), l, "deploy", "", model.MustDecimal("0")); !errors.Is(err, ErrAncestorMissing) {
			t.Fatalf("charge: %v, want ErrAncestorMissing", err)
		}
		one := spec
		one.MaxCalls = 1
		if _, err := m.Attenuate(t.Context(), l, one); !errors.Is(err, ErrAncestorMissing) {
			t.Fatalf("attenuate: %v, want ErrAncestorMissing", err)
		}
	}

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	lossy := &lossyStore{Store: st}
	durable := NewManagerWithBackend(id, lossy)
	root, mid, leaf := chain(t, durable)
	for name, set := range map[string]lossyStore{
		"root lost":               {lost: root.ID},
		"parent lost":             {lost: mid.ID},
		"link to the root is cut": {cut: mid.ID},
	} {
		t.Run(name, func(t *testing.T) {
			lossy.lost, lossy.cut = set.lost, set.cut
			refused(t, durable, leaf)
		})
	}
	lossy.lost, lossy.cut = "", ""
	if row, _, err := st.GetLease(context.Background(), leaf.ID); err != nil || row.UsedCalls != 1 {
		t.Fatalf("a refused lease was charged: %+v %v", row, err)
	}

	t.Run("in memory", func(t *testing.T) {
		mem := NewManager(id)
		root, mid, leaf := chain(t, mem)
		rec := mem.reg.Records[root.ID]
		delete(mem.reg.Records, root.ID)
		refused(t, mem, leaf)
		mem.reg.Records[root.ID] = rec
		mem.reg.Records[mid.ID].Lease.ParentLeaseID = ""
		refused(t, mem, leaf)
	})
}

// A lease that another holder of the key signed has no row yet. Refusing it for a
// missing ancestor leaves none behind.
func TestRefusedExternalLeaseLeavesNoRow(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	durable, memory := NewManagerWithBackend(id, st), NewManager(id)
	for name, c := range map[string]struct {
		m      *Manager
		stored func(string) bool
	}{
		"in the store": {durable, func(id string) bool {
			_, ok, err := st.GetLease(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}},
		"in memory": {memory, func(id string) bool { return memory.reg.Records[id] != nil }},
	} {
		t.Run(name, func(t *testing.T) {
			ext := Lease{ID: "lease_ext", AllowedActions: []string{"deploy"}, MaxCalls: 1, ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)}
			orphan := ext
			orphan.ID, orphan.ParentLeaseID, orphan.Ancestors = "lease_orphan", "lease_gone", []string{"lease_gone"}
			for _, l := range []*Lease{&ext, &orphan} {
				if err := c.m.sign(t.Context(), l); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.m.AuthorizeAndConsume(t.Context(), &orphan, "deploy", "", model.MustDecimal("0")); !errors.Is(err, ErrAncestorMissing) {
				t.Fatalf("%v, want ErrAncestorMissing", err)
			}
			if c.stored(orphan.ID) {
				t.Fatal("the refused lease has a row")
			}
			if err := c.m.AuthorizeAndConsume(t.Context(), &ext, "deploy", "", model.MustDecimal("0")); err != nil || !c.stored(ext.ID) {
				t.Fatalf("an external root lease: %v", err)
			}
		})
	}
}

// Signed by Seigo 1.5, and leaseV3 by the version before decimal amounts, with the key
// below.
const (
	leaseV0      = `{"id":"lease_v0","allowed_actions":["deploy"],"max_calls":3,"resource_prefix":"r/","max_amount":50,"expires_at":"2026-12-20T18:00:00Z","key_id":"ed25519:legacy","signature":"ztCopcCDCpKvVe7rSIYc3AYdqG3A2+HpaTqU0JSSBJLDC/vGrNQl+035rQB8DzrS3xYAU+nku/g1kQeifXq9Cg=="}`
	leaseV2      = `{"id":"lease_v2","parent_lease_id":"lease_v0","version":2,"ancestors":["lease_v0"],"allowed_actions":["deploy"],"max_calls":1,"resource_prefix":"r/","max_amount":50,"expires_at":"2026-12-20T18:00:00Z","authority_incarnation":9,"key_id":"ed25519:legacy","signature":"w9DRICK1JdinshgXDB3iMkPcCBMydhuSCrbAS6WTlWFSIvMEQ6Ledh1DlXyUeP2Xw7NsgjJWUIIL5ikDVsEDAg=="}`
	leaseV3      = `{"id":"lease_v3","version":3,"allowed_actions":["deploy"],"max_calls":3,"resource_prefix":"r/","max_amount":19.99,"expires_at":"2026-12-20T18:00:00Z","key_id":"ed25519:legacy","signature":"BrZ70DtiQmEmze8dDt4IPRPrQ4p9w/3+IiXUglYYYcByFgIAAhiBeCYIWL0VQAgUDSJo48ZsrnDXiHCAkktdAA=="}`
	revocationV1 = `{"version":1,"issuer_key_id":"ed25519:legacy","seq":4,"issued_at":"2026-12-20T18:00:00Z","revoked":["lease_v0"],"signature":"uJVjJCUleo16ikAGT6qP/OBDn6UxMqskOxH9ax26Z5UPMxzYuTDdKgZ15MQlKee0u8EuTQpyhJdyQqrYZgQcCw=="}`
)

func TestSignaturesBeforeTheDomainStillVerify(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	amount := model.MustDecimal("1")
	at := AuthContext{Action: "deploy", ResourceKey: "r/1", Amount: &amount, Now: time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)}
	for _, raw := range []string{leaseV0, leaseV2, leaseV3} {
		var l Lease
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatal(err)
		}
		if err := VerifyOffline(l, ed25519Key(t, pub), "ed25519:legacy", at); err != nil {
			t.Fatalf("%s: %v", l.ID, err)
		}
		// The version is signed: an old lease cannot be passed off as a new one.
		signed := l.Version
		for _, v := range []int{-1, 1, 3, 4, 5} {
			if v == signed {
				continue
			}
			l.Version = v
			if err := VerifyOffline(l, ed25519Key(t, pub), "", at); !errors.Is(err, ErrLeaseInvalid) {
				t.Fatalf("%s as version %d: %v", l.ID, v, err)
			}
		}
		// What such a lease did not sign does not count.
		for name, change := range map[string]func(*Lease){
			"an amount beside the float64": func(l *Lease) { l.MaxAmount = l.MaxAmount.Add(model.MustDecimal("1e-20")) },
			"a total":                      func(l *Lease) { l.MaxTotalAmount = model.MustDecimal("1") },
			"tokens":                       func(l *Lease) { l.MaxTotalTokens = 1 },
			"a currency":                   func(l *Lease) { l.Currency = "EUR" },
		} {
			other := l
			other.Version = signed
			change(&other)
			if err := VerifyOffline(other, ed25519Key(t, pub), "", at); !errors.Is(err, ErrLeaseInvalid) {
				t.Fatalf("%s with %s: %v", l.ID, name, err)
			}
		}
	}
	var rl RevocationList
	if err := json.Unmarshal([]byte(revocationV1), &rl); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRevocations(rl, ed25519Key(t, pub), "ed25519:legacy"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []int{0, 2, 3} {
		rl.Version = v
		if err := VerifyRevocations(rl, ed25519Key(t, pub), ""); !errors.Is(err, ErrLeaseInvalid) {
			t.Fatalf("revocation list as version %d: %v", v, err)
		}
	}
}

func TestNewSignaturesCarryADomain(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(id)
	l, err := m.Issue(t.Context(), Lease{AllowedActions: []string{"deploy"}, MaxCalls: 1, Version: 1, ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	if l.Version != 4 {
		t.Fatalf("version %d, want 4", l.Version)
	}
	rl, err := m.SignedRevocations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rl.Version != 2 {
		t.Fatalf("revocation list version %d, want 2", rl.Version)
	}
	if err := VerifyRevocations(*rl, ed25519Key(t, id.PublicKey), id.KeyID); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOffline(*l, ed25519Key(t, id.PublicKey), id.KeyID, AuthContext{Action: "deploy"}); err != nil {
		t.Fatal(err)
	}
	// The digest under the domain differs from the one without it, so neither
	// signature can stand for the other.
	canon := []byte(`{}`)
	seen := map[string]bool{}
	for _, d := range []string{"", leaseDomainV3, leaseDomain, revocationDomain} {
		seen[base64.StdEncoding.EncodeToString(domainDigest(d, canon))] = true
	}
	if len(seen) != 4 {
		t.Fatal("two domains give one digest")
	}
	bare := *l
	bare.Version = 2
	if err := VerifyOffline(bare, ed25519Key(t, id.PublicKey), "", AuthContext{Action: "deploy"}); !errors.Is(err, ErrLeaseInvalid) {
		t.Fatalf("a version 3 signature verified as version 2: %v", err)
	}
}

func ed25519Key(t *testing.T, pub ed25519.PublicKey) proof.Verifier {
	t.Helper()
	v, err := proof.NewVerifier(proof.AlgEd25519, pub)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
