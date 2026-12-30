package gitfence

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/store"
)

func TestScopes(t *testing.T) {
	for _, s := range []string{"repo:app", "repo:app/pkg:auth", "repo:app/pkg:internal/auth/sym:Verify", "repo:app/pkg:auth/sym:Client.Verify"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"", "repo:", "repo:../pkg:x", "repo:a/sym:x", "repo:a/pkg:", "repo:a/pkg:a/../b", "repo:a/pkg:/a", "repo:a/pkg:a//b", "repo:a/pkg:a/sym:", "repo:a/pkg:a/sym:x/sym:y", "repo:a\n"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
func exercise(t *testing.T, a, b *Controller) {
	t.Helper()
	ctx := context.Background()
	first, err := a.Acquire(ctx, []string{"repo:app/pkg:auth/sym:Verify"}, "one", "agent", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"repo:app", "repo:app/pkg:auth", "repo:app/pkg:auth/sym:Verify"} {
		if _, err := b.Acquire(ctx, []string{scope}, "two", "agent", time.Minute); err == nil {
			t.Fatalf("overlap admitted: %s", scope)
		}
	}
	for _, scope := range []string{"repo:app/pkg:auth/sym:Sign", "repo:app/pkg:billing", "repo:other"} {
		l, err := b.Acquire(ctx, []string{scope}, "two", "agent", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.Release(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if err = a.Release(ctx, first); err != nil {
		t.Fatal(err)
	}
	parent, err := b.Acquire(ctx, []string{"repo:app/pkg:auth"}, "two", "agent", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.Acquire(ctx, []string{"repo:app/pkg:auth/sym:Verify"}, "one", "agent", time.Minute); !errors.Is(err, ErrOverlap) {
		t.Fatalf("parent overlap: %v", err)
	}
	if err = a.Release(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err = b.Validate(ctx, parent); err != nil {
		t.Fatalf("stale release broke parent: %v", err)
	}
	if err = b.Release(ctx, parent); err != nil {
		t.Fatal(err)
	}
}
func TestHierarchy(t *testing.T) { c := concurrency.NewController(); exercise(t, New(c), New(c)) }
func TestDurableHierarchy(t *testing.T) {
	be, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	exercise(t, NewWithBackend(be), NewWithBackend(be))
}
func TestAtomicAndExpired(t *testing.T) {
	c := New(nil)
	ctx := context.Background()
	l, err := c.Acquire(ctx, []string{"repo:a/pkg:x"}, "r", "a", 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	next, err := c.Acquire(ctx, []string{"repo:a"}, "s", "b", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if c.Validate(ctx, l) == nil {
		t.Fatal("expired valid")
	}
	_ = c.Release(ctx, l)
	_ = c.Release(ctx, next)
	held, err := c.Acquire(ctx, []string{"repo:z"}, "x", "a", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Acquire(ctx, []string{"repo:a", "repo:z/pkg:x"}, "y", "a", time.Minute); err == nil {
		t.Fatal("partial admitted")
	}
	free, err := c.Acquire(ctx, []string{"repo:a"}, "z", "a", time.Minute)
	if err != nil {
		t.Fatal("rollback: ", err)
	}
	_ = c.Release(ctx, free)
	_ = c.Release(ctx, held)
}
func TestConcurrentDisjointAndCanonicalOrder(t *testing.T) {
	c := New(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	start := make(chan struct{})
	release := make(chan struct{})
	ready := make(chan struct{}, 2)
	for _, scopes := range [][]string{{"repo:a/pkg:x", "repo:a/pkg:y"}, {"repo:a/pkg:w", "repo:a/pkg:v"}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			l, err := c.Acquire(ctx, scopes, "run", "agent", time.Minute)
			if err != nil {
				t.Error(err)
				return
			}
			ready <- struct{}{}
			<-release
			_ = c.Release(ctx, l)
		}()
	}
	close(start)
	for range 2 {
		select {
		case <-ready:
		case <-ctx.Done():
			t.Fatal("disjoint edits serialized")
		}
	}
	close(release)
	wg.Wait()
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := c.Acquire(canceled, []string{"repo:x"}, "r", "a", time.Second); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
