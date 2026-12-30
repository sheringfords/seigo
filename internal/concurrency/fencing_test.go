package concurrency_test

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
)

func TestResourceKeyedConflictControlAndVersionFencing(t *testing.T) {
	ctrl := concurrency.NewController()

	// Agent A acquires exclusive lock on "user:42".
	tokA, err := ctrl.Acquire(t.Context(), "user:42", "run_a", "agent-a", 0, 5*time.Second)
	if err != nil {
		t.Fatalf("Acquire A: %v", err)
	}

	// Agent B attempts a DIFFERENT concurrent mutation on the SAME resource_key -> MUST conflict!
	if _, err := ctrl.Acquire(t.Context(), "user:42", "run_b", "agent-b", 0, 5*time.Second); !errors.Is(err, concurrency.ErrResourceConflict) {
		t.Fatalf("expected ErrResourceConflict for concurrent agent B, got %v", err)
	}

	// Agent C mutating a DIFFERENT resource_key ("user:99") proceeds unimpeded.
	tokC, err := ctrl.Acquire(t.Context(), "user:99", "run_c", "agent-c", 0, 5*time.Second)
	if err != nil {
		t.Fatalf("Acquire C on disjoint resource failed: %v", err)
	}
	if _, err := ctrl.Commit(t.Context(), tokC); err != nil {
		t.Fatalf("Commit C: %v", err)
	}

	// Agent A commits -> version advances to 1.
	v, err := ctrl.Commit(t.Context(), tokA)
	if err != nil || v != 1 {
		t.Fatalf("Commit A: v=%d err=%v", v, err)
	}

	// Stale version check (expectedVersion=2 when actual=1) -> rejected!
	if _, err := ctrl.Acquire(t.Context(), "user:42", "run_stale", "agent-b", 2, 5*time.Second); !errors.Is(err, concurrency.ErrStaleVersion) {
		t.Fatalf("expected ErrStaleVersion, got %v", err)
	}

	// Concurrent storm of 20 agents on same resource_key: at most 1 wins at any instant.
	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			if _, err := ctrl.Acquire(t.Context(), "k8s:prod", "run_storm_"+string(rune('a'+idx)), "agent", 0, 5*time.Second); err == nil {
				winners.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("expected exactly 1 lock winner under concurrency, got %d", got)
	}
}
