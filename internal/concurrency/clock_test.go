package concurrency

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// The locks on PostgreSQL end by the clock of the database, and not by the one of
// the server that looks.
func TestLocksEndByTheClockOfTheDatabase(t *testing.T) {
	be, err := store.OpenPostgres(t.Context(), store.TestPostgres(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	ahead, behind := NewControllerWithBackend(be), NewControllerWithBackend(be)
	ahead.now = func() time.Time { return time.Now().Add(time.Hour) }
	behind.now = func() time.Time { return time.Now().Add(-time.Hour) }

	tok, err := behind.Acquire(t.Context(), "r", "run-1", "a", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(tok.ExpiresAt); left < 0 || left > 2*time.Minute || tok.TTL != time.Minute {
		t.Errorf("the lock ends in %v, with a TTL of %v", left, tok.TTL)
	}
	if _, err := ahead.Acquire(t.Context(), "r", "run-2", "b", 0, time.Minute); !errors.Is(err, ErrResourceConflict) {
		t.Errorf("a server whose clock is ahead took a lock that is held: %v", err)
	}
	if err := ahead.ValidateFence(t.Context(), tok); err != nil {
		t.Error(err)
	}
	if err := ahead.Renew(t.Context(), tok, time.Millisecond); err != nil {
		t.Error(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := behind.ValidateFence(t.Context(), tok); !errors.Is(err, ErrInvalidFence) {
		t.Errorf("a lock that ended is good for a server whose clock is behind: %v", err)
	}
	if _, err := behind.Commit(t.Context(), tok); !errors.Is(err, ErrInvalidFence) {
		t.Errorf("and can be committed: %v", err)
	}
	if err := behind.Renew(t.Context(), tok, time.Minute); !errors.Is(err, ErrInvalidFence) {
		t.Errorf("and can be renewed: %v", err)
	}
}

// Locks in memory end by the monotonic clock: a step of the wall clock neither
// ends nor extends them.
func TestLocksInMemoryAreMonotonic(t *testing.T) {
	c := NewController()
	if _, err := c.Acquire(t.Context(), "r", "run", "a", 0, time.Minute); err != nil {
		t.Fatal(err)
	}
	if end := c.slots["r"].ExpiresAt.String(); !strings.Contains(end, " m=") {
		t.Fatalf("the end of the lock has no monotonic reading: %s", end)
	}
}
