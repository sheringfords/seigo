package gitfence

import (
	"context"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
)

// The in-memory controller separates tenants like the stored one.
func TestGitFenceForTenantInMemory(t *testing.T) {
	ctx := context.Background()
	exact := concurrency.NewController()
	c := New(exact)
	a, err := c.ForTenant("acme").Acquire(ctx, []string{"repo:app"}, "r", "x", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Acquire(ctx, []string{"repo:app"}, "r", "x", time.Minute); err != nil {
		t.Fatalf("default tenant: %v", err)
	}
	if _, err := New(exact).ForTenant("acme").Acquire(ctx, []string{"repo:app/pkg:p"}, "r", "x", time.Minute); err == nil {
		t.Fatal("a second controller did not see the intent")
	}
	if err := c.Release(ctx, a); err != nil { // the lease names its tenant
		t.Fatal(err)
	}
	if _, err := c.ForTenant("acme").Acquire(ctx, []string{"repo:app/pkg:p"}, "r", "x", time.Minute); err != nil {
		t.Fatalf("not released: %v", err)
	}
}
