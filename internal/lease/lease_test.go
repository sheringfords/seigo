package lease_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestMonotonicAttenuationAndFailClosedConsumption(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := lease.NewManager(id)
	exp := time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339Nano)

	root, err := mgr.Issue(t.Context(), lease.Lease{
		AllowedActions: []string{"refund.create", "deploy.staging"},
		MaxCalls:       3,
		ResourcePrefix: "billing:",
		MaxAmount:      model.MustDecimal("5000"),
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatalf("Issue root: %v", err)
	}

	// Escalation attempts MUST ALL FAIL CLOSED:
	// 1. Widening allowed actions
	if _, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create", "db.drop"},
		MaxCalls:       1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("1000"), ExpiresAt: exp,
	}); !errors.Is(err, lease.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation on widened actions, got %v", err)
	}
	// 2. Widening max_amount
	if _, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("9000"), ExpiresAt: exp,
	}); !errors.Is(err, lease.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation on widened amount, got %v", err)
	}
	// 3. Widening resource prefix
	if _, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1, ResourcePrefix: "other:", MaxAmount: model.MustDecimal("1000"), ExpiresAt: exp,
	}); !errors.Is(err, lease.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation on widened resource prefix, got %v", err)
	}
	// 4. Extending TTL
	later := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano)
	if _, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("1000"), ExpiresAt: later,
	}); !errors.Is(err, lease.ErrPrivilegeEscalation) {
		t.Fatalf("expected ErrPrivilegeEscalation on extended TTL, got %v", err)
	}

	// Valid narrowed single-use child lease succeeds once, then exhausts!
	child, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1,
		ResourcePrefix: "billing:eu:",
		MaxAmount:      model.MustDecimal("1000"),
		ExpiresAt:      exp,
	})
	if err != nil {
		t.Fatalf("valid Attenuate failed: %v", err)
	}
	if err := mgr.AuthorizeAndConsume(t.Context(), child, "refund.create", "billing:eu:ord-1", model.MustDecimal("500")); err != nil {
		t.Fatalf("first consume failed: %v", err)
	}
	if err := mgr.AuthorizeAndConsume(t.Context(), child, "refund.create", "billing:eu:ord-2", model.MustDecimal("500")); !errors.Is(err, lease.ErrLeaseConsumed) {
		t.Fatalf("expected ErrLeaseConsumed on 2nd use, got %v", err)
	}

	// Revoking root transitively revokes any new child.
	child2, err := mgr.Attenuate(t.Context(), root, lease.Lease{
		AllowedActions: []string{"refund.create"},
		MaxCalls:       1, ResourcePrefix: "billing:eu:", MaxAmount: model.MustDecimal("1000"), ExpiresAt: exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Revoke(t.Context(), root.ID)
	if err := mgr.AuthorizeAndConsume(t.Context(), child2, "refund.create", "billing:eu:ord-3", model.MustDecimal("100")); !errors.Is(err, lease.ErrLeaseRevoked) {
		t.Fatalf("expected ErrLeaseRevoked after root revocation, got %v", err)
	}
}

// Whoever asked for a revocation can also give up waiting for it.
func TestRevocationEndsWithItsRequest(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, giveUp := context.WithCancel(t.Context())
	giveUp()
	if err := lease.NewManagerWithBackend(id, st).Revoke(ctx, "some"); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}
