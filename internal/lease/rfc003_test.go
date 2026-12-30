package lease

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
)

func TestRFC003SegmentAwareWorkloadPrefix(t *testing.T) {
	// Round 5 B1-H7: fork-7 must NEVER match fork-70!
	if MatchWorkloadPrefix("spiffe://example.internal/agent/fork-70", "spiffe://example.internal/agent/fork-7") {
		t.Fatal("fork-70 must not match prefix fork-7")
	}
	if !MatchWorkloadPrefix("spiffe://example.internal/agent/fork-7", "spiffe://example.internal/agent/fork-7") {
		t.Fatal("exact match should succeed")
	}
	if !MatchWorkloadPrefix("spiffe://example.internal/agent/fork-7/child", "spiffe://example.internal/agent/fork-7") {
		t.Fatal("segment descendant should succeed")
	}
	if !MatchWorkloadPrefix("spiffe://example.internal/agent/fork-7", "spiffe://example.internal/agent/") {
		t.Fatal("trailing-slash prefix should match")
	}
}

func TestRFC003CaveatsAttenuationAndWorkloadBinding(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(id)
	exp := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)

	root, err := mgr.Issue(t.Context(), Lease{
		AllowedActions:      []string{"http:pay:post:/v1/refunds", "http:pay:get:/v1/refunds"},
		MaxCalls:            5,
		ExpiresAt:           exp,
		BoundWorkload:       "spiffe://example.internal/agent/fork-7",
		Caveats:             []Caveat{{Type: "transport", Value: "http"}},
		AllowFineGrainedIFC: false,
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if root.Version != 4 {
		t.Fatalf("expected Version=4 for a new lease, got %d", root.Version)
	}

	// Dropping parent caveat fails.
	if _, err := mgr.Attenuate(t.Context(), root, Lease{
		AllowedActions: []string{"http:pay:post:/v1/refunds"},
		MaxCalls:       2,
		ExpiresAt:      exp,
		BoundWorkload:  "spiffe://example.internal/agent/fork-7/sub",
	}); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation when dropping caveat, got %v", err)
	}

	// Widening workload (fork-70 vs fork-7) fails.
	if _, err := mgr.Attenuate(t.Context(), root, Lease{
		AllowedActions: []string{"http:pay:post:/v1/refunds"},
		MaxCalls:       2,
		ExpiresAt:      exp,
		BoundWorkload:  "spiffe://example.internal/agent/fork-70",
		Caveats:        []Caveat{{Type: "transport", Value: "http"}},
	}); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation for fork-70 vs fork-7, got %v", err)
	}

	// Enabling AllowFineGrainedIFC when parent has false fails (Round 5 B2-H1).
	if _, err := mgr.Attenuate(t.Context(), root, Lease{
		AllowedActions:      []string{"http:pay:post:/v1/refunds"},
		MaxCalls:            2,
		ExpiresAt:           exp,
		BoundWorkload:       "spiffe://example.internal/agent/fork-7/sub",
		Caveats:             []Caveat{{Type: "transport", Value: "http"}},
		AllowFineGrainedIFC: true,
	}); !errors.Is(err, ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation for AllowFineGrainedIFC escalation, got %v", err)
	}

	// Valid narrowed child.
	child, err := mgr.Attenuate(t.Context(), root, Lease{
		AllowedActions: []string{"http:pay:post:/v1/refunds"},
		MaxCalls:       2,
		ExpiresAt:      exp,
		BoundWorkload:  "spiffe://example.internal/agent/fork-7/sub",
		Caveats: []Caveat{
			{Type: "transport", Value: "http"},
			{Type: "method", Value: "POST"},
		},
	})
	if err != nil {
		t.Fatalf("Attenuate valid child: %v", err)
	}
	if len(child.Ancestors) != 1 || child.Ancestors[0] != root.ID {
		t.Fatalf("expected signed Ancestors=[%s], got %v", root.ID, child.Ancestors)
	}

	// Wrong workload rejected.
	if err := mgr.AuthorizeAndConsumeWithContext(t.Context(), child, AuthContext{
		Action: "http:pay:post:/v1/refunds", Method: "POST", Transport: "http",
		WorkloadID: "spiffe://example.internal/agent/fork-70/sub",
	}); !errors.Is(err, ErrWorkloadMismatch) {
		t.Fatalf("expected ErrWorkloadMismatch, got %v", err)
	}

	// Wrong method rejected.
	if err := mgr.AuthorizeAndConsumeWithContext(t.Context(), child, AuthContext{
		Action: "http:pay:post:/v1/refunds", Method: "GET", Transport: "http",
		WorkloadID: "spiffe://example.internal/agent/fork-7/sub",
	}); !errors.Is(err, ErrCaveatDenied) {
		t.Fatalf("expected ErrCaveatDenied for GET, got %v", err)
	}

	// Matching context succeeds.
	if err := mgr.AuthorizeAndConsumeWithContext(t.Context(), child, AuthContext{
		Action: "http:pay:post:/v1/refunds", Method: "POST", Transport: "http",
		WorkloadID: "spiffe://example.internal/agent/fork-7/sub",
	}); err != nil {
		t.Fatalf("expected valid AuthorizeAndConsumeWithContext, got %v", err)
	}
}

func TestRFC003OfflineVerificationAndMonotonicRevocationReplay(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(id)
	exp := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)

	root, err := mgr.Issue(t.Context(), Lease{
		AllowedActions: []string{"deploy"},
		MaxCalls:       5,
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	child, err := mgr.Attenuate(t.Context(), root, Lease{
		AllowedActions: []string{"deploy"},
		MaxCalls:       2,
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	grandchild, err := mgr.Attenuate(t.Context(), child, Lease{
		AllowedActions: []string{"deploy"},
		MaxCalls:       1,
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatal(err)
	}

	rl0, err := mgr.SignedRevocations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Revoke root -> seq advances to 1; grandchild must fail via signed Ancestors chain!
	if err := mgr.Revoke(t.Context(), root.ID); err != nil {
		t.Fatal(err)
	}
	rl1, err := mgr.SignedRevocations(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rl1.Seq != rl0.Seq+1 {
		t.Fatalf("expected monotonic seq %d, got %d", rl0.Seq+1, rl1.Seq)
	}
	if !slices.Contains(rl1.Revoked, root.ID) || !slices.Contains(grandchild.Ancestors, root.ID) {
		t.Fatalf("the signed list %v and the signed ancestors %v do not meet", rl1.Revoked, grandchild.Ancestors)
	}
	if err := mgr.AuthorizeAndConsumeWithContext(t.Context(), grandchild, AuthContext{Action: "deploy"}); !errors.Is(err, ErrLeaseRevoked) {
		t.Fatalf("the authority accepted a lease with a revoked ancestor: %v", err)
	}
}

// B2-2: a lease that limits the amount refuses a call that states none.
func TestAmountLimitNeedsAnAmount(t *testing.T) {
	now := time.Now().UTC()
	f := func(v string) *model.Decimal { d := model.MustDecimal(v); return &d }
	limits := map[string]Lease{
		"field":    {MaxAmount: model.MustDecimal("50")},
		"caveat":   {Caveats: []Caveat{{Type: "max_amount", Value: "50"}}},
		"negative": {MaxAmount: model.MustDecimal("-1")},
		"nan":      {Caveats: []Caveat{{Type: "max_amount", Value: "NaN"}}},
	}
	for name, l := range limits {
		l.AllowedActions, l.ExpiresAt = []string{"pay"}, now.Add(time.Minute).Format(time.RFC3339Nano)
		for _, c := range []struct {
			amount *model.Decimal
			ok     bool
		}{{nil, false}, {f("-1"), false}, {f("50.00000000000000000001"), false}, {f("51"), false}, {f("50"), true}, {f("0"), true}} {
			want := c.ok && (name == "field" || name == "caveat")
			if err := checkLeaseClaims(l, AuthContext{Action: "pay", Amount: c.amount, Now: now}); (err == nil) != want {
				t.Errorf("%s, amount %s: %v", name, amountText(c.amount), err)
			}
		}
	}
	free := Lease{AllowedActions: []string{"pay"}, ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano)}
	if err := checkLeaseClaims(free, AuthContext{Action: "pay", Now: now}); err != nil {
		t.Errorf("a lease without a limit needs no amount: %v", err)
	}
	if validateCaveats([]Caveat{{Type: "max_amount", Value: "NaN"}}) == nil || validateCaveats([]Caveat{{Type: "max_amount", Value: "Inf"}}) == nil {
		t.Error("a max_amount caveat that is not a number was accepted")
	}
}
