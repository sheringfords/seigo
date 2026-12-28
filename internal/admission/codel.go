package admission

import (
	"math/bits"
	"time"
)

// CoDel tells a burst from a standing queue by how long work waited (RFC 8289). A
// burst drains within an interval, and nobody is turned away. When every wait for a
// whole interval was longer than the target, the queue stands: it adds a delay and
// no throughput. Work is then turned away at its turn, at first once an interval and
// then more often, until a wait is short again.
//
// It counts in whole microseconds. It has no clock of its own and no lock: whoever
// has the queue holds one.
type CoDel struct {
	target, interval uint64 // microseconds

	above    time.Time // when waits will have been too long for an interval, zero if they are not
	dropping bool
	next     time.Time // when dropping turns the next one away
	count    uint64    // turned away since dropping began
	last     uint64    // count when dropping began
}

// The defaults of RFC 8289, for work that takes a few milliseconds.
const (
	DefaultCoDelTarget   = 5 * time.Millisecond
	DefaultCoDelInterval = 100 * time.Millisecond
)

// maxCoDelInterval is an interval whose square in microseconds fits 64 bits.
const maxCoDelInterval = time.Hour

// NewCoDel accepts waits up to target, and longer ones for up to interval, which is
// at most an hour.
func NewCoDel(target, interval time.Duration) *CoDel {
	return &CoDel{target: uint64(max(target, 0).Microseconds()), interval: uint64(min(max(interval, time.Microsecond), maxCoDelInterval).Microseconds())}
}

// Shed reports whether the work whose turn it is at now, after it waited, is turned
// away. behind says whether other work waits after it: the last one never is, because
// that would leave the place empty.
func (c *CoDel) Shed(now time.Time, waited time.Duration, behind bool) bool {
	if !behind || waited < 0 || uint64(waited.Microseconds()) <= c.target {
		c.above, c.dropping = time.Time{}, false
		return false
	}
	if c.above.IsZero() {
		c.above = now.Add(micros(c.interval))
		return false
	}
	if now.Before(c.above) {
		return false
	}
	if c.dropping {
		if now.Before(c.next) {
			return false
		}
		c.count++
		c.next = c.next.Add(c.gap())
		return true
	}
	// The queue stands. If it did so a short while ago, go on at about that rate.
	c.dropping = true
	since := c.count - c.last
	if c.count = 1; since > 1 && now.Sub(c.next) < micros(16*c.interval) {
		c.count = since
	}
	c.last = c.count
	c.next = now.Add(c.gap())
	return true
}

// gap is the time to the next one: interval / sqrt(count).
func (c *CoDel) gap() time.Duration {
	return micros(isqrt(c.interval * c.interval / c.count))
}

func micros(n uint64) time.Duration { return time.Duration(n) * time.Microsecond }

// isqrt is the square root of n, rounded down.
func isqrt(n uint64) uint64 {
	if n == 0 {
		return 0
	}
	// Newton's method from above.
	x := uint64(1) << ((bits.Len64(n) + 1) / 2)
	for {
		y := (x + n/x) / 2
		if y >= x {
			return x
		}
		x = y
	}
}
