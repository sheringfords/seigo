package dst

import (
	"math"
	"testing"
	"time"
)

// A spread over 2^62 made the offset negative, and the result was 0 or below the range.
func TestJitterOfLargeDurations(t *testing.T) {
	low := func(uint64) uint64 { return 0 }
	middle := func(n uint64) uint64 { return n / 2 }
	high := func(n uint64) uint64 { return n - 1 }
	const most = time.Duration(math.MaxInt64)
	for _, c := range []struct {
		base           time.Duration
		frac           float64
		low, mid, high time.Duration
	}{
		{1000, 0.25, 750, 1000, 1250},
		{1 << 62, 1, 0, 1 << 62, most},
		{1<<62 + 1, 1, 0, 1<<62 + 1, most},
		{most / 2, 1, 0, most / 2, most - 1},
		{most, 1, 0, most, most},
		{most, 0.5, 1<<62 - 1, most, most},
		{most - 1, math.Inf(1), 0, most - 1, most},
	} {
		for i, draw := range []func(uint64) uint64{low, middle, high} {
			if got, want := jitter(c.base, c.frac, draw), []time.Duration{c.low, c.mid, c.high}[i]; got != want {
				t.Errorf("jitter(%d, %v), draw %d: %d, want %d", c.base, c.frac, i, got, want)
			}
		}
	}
	for _, r := range []RNG{NewSimRNG(7), RealRNG{}} {
		above := false
		for range 200 {
			j := r.Jitter(most/2, 1)
			if j < 0 {
				t.Fatalf("a negative duration: %d", j)
			}
			above = above || j > most/2
		}
		if !above {
			t.Fatal("200 draws and none above the base")
		}
	}
}
