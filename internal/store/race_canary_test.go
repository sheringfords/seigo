//go:build racecanary

package store

import (
	"sync"
	"testing"
)

// canary is written without a lock on purpose.
var canary int

// TestRaceCanary has a data race, so it must FAIL under the race detector. Only
// conformance.TestRaceFlagsKeepTheDetector builds it, to show that the flags of
// `make race` still find a race in a package that is built on SQLite.
func TestRaceCanary(t *testing.T) {
	st, err := OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.CheckHealth(t.Context()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() { canary++ })
	}
	wg.Wait()
	if canary == 0 {
		t.Error("not reached")
	}
}
