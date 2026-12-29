package admission

import (
	"context"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestIsqrt(t *testing.T) {
	for _, n := range []uint64{0, 1, 2, 3, 4, 8, 9, 15, 16, 17, 99, 100, 1e10, 1<<52 - 1, 3600e12, math.MaxUint32, math.MaxUint64} {
		r := isqrt(n)
		if r > math.MaxUint32 || r*r > n || r < math.MaxUint32 && (r+1)*(r+1) <= n {
			t.Errorf("isqrt(%d) = %d", n, r)
		}
	}
	for n := range uint64(5000) {
		if r := isqrt(n); r*r > n || (r+1)*(r+1) <= n {
			t.Fatalf("isqrt(%d) = %d", n, r)
		}
	}
}

// The times at which a queue that stands turns work away are those of RFC 8289:
// after one interval, and then after interval/sqrt(count).
func TestCoDelControlLaw(t *testing.T) {
	c := NewCoDel(5*time.Millisecond, 100*time.Millisecond)
	start := time.Unix(1000, 0)
	var shed []time.Duration
	for at := time.Duration(0); at < 500*time.Millisecond; at += 100 * time.Microsecond {
		if c.Shed(start.Add(at), 50*time.Millisecond, true) {
			shed = append(shed, at.Round(time.Millisecond))
		}
	}
	want := []time.Duration{100, 200, 271, 328, 378, 423, 464}
	if len(shed) != len(want) {
		t.Fatalf("turned away at %v", shed)
	}
	for i, w := range want {
		if d := shed[i] - w*time.Millisecond; d < -time.Millisecond || d > time.Millisecond {
			t.Errorf("number %d at %s, want %dms", i, shed[i], w)
		}
	}
	// One short wait ends it, and it takes a whole interval to begin again.
	now := start.Add(500 * time.Millisecond)
	if c.Shed(now, 5*time.Millisecond, true) || c.Shed(now, time.Second, true) || c.Shed(now.Add(99*time.Millisecond), time.Second, true) {
		t.Fatal("turned away after a wait within the target")
	}
	// It goes on at about the rate that it had.
	now = now.Add(100 * time.Millisecond)
	if !c.Shed(now, time.Second, true) || c.count != 6 {
		t.Fatalf("begins again with count %d", c.count)
	}
}

func TestCoDelKeepsTheLastOne(t *testing.T) {
	c := NewCoDel(time.Millisecond, 10*time.Millisecond)
	now := time.Unix(1000, 0)
	for i := range 1000 {
		if c.Shed(now.Add(time.Duration(i)*time.Millisecond), time.Hour, false) {
			t.Fatal("turned away with nobody behind it")
		}
	}
}

// The square of a longer interval does not fit, and the gap would be any number.
func TestCoDelIntervalHasALimit(t *testing.T) {
	for _, interval := range []time.Duration{time.Hour, 72 * time.Minute, 1000 * time.Hour, math.MaxInt64} {
		c := NewCoDel(time.Millisecond, interval)
		for c.count = 1; c.count <= 100; c.count++ {
			want := time.Duration(float64(time.Hour) / math.Sqrt(float64(c.count)))
			if got := c.gap(); got > want || got < want-2*time.Microsecond {
				t.Fatalf("interval %s: gap %d is %s, want %s", interval, c.count, got, want)
			}
		}
	}
}

func TestBulkheadWithoutALineHasNoCoDel(t *testing.T) {
	b := NewBulkhead(4, 3, time.Minute)
	b.UseCoDel(5*time.Millisecond, 100*time.Millisecond)
	made, codel := 0, b.codel
	b.codel = func() *CoDel { made++; return codel() }
	for range 3 {
		leave, ok := b.Enter(context.Background(), Owner{Agent: "a"})
		if !ok {
			t.Fatal("no place")
		}
		defer leave()
	}
	if made != 0 {
		t.Fatalf("made %d for calls that did not wait", made)
	}
}

// A line that stands is cut before the wait of its members ends, and only for the
// owner whose line it is.
func TestBulkheadCoDelIsPerOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewBulkhead(40, 30, time.Minute)
		b.UseCoDel(5*time.Millisecond, 100*time.Millisecond)
		work := func(o Owner, every, takes time.Duration, n int) (ok, shed *atomic.Int32) {
			ok, shed = new(atomic.Int32), new(atomic.Int32)
			go func() {
				for range n {
					go func() {
						leave, in := b.Enter(context.Background(), o)
						if !in {
							shed.Add(1)
							return
						}
						ok.Add(1)
						time.Sleep(takes)
						leave()
					}()
					time.Sleep(every)
				}
			}()
			return
		}
		// Thirty places at 30 ms each are 1000 a second. greedy wants 2000 for 0.2 s, and
		// the 200 that are left over would find room in the line.
		greedyOK, greedyShed := work(Owner{Agent: "greedy"}, 500*time.Microsecond, 30*time.Millisecond, 400)
		_, calmShed := work(Owner{Agent: "calm"}, 41*time.Millisecond, 30*time.Millisecond, 40)
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if calmShed.Load() != 0 || greedyShed.Load() == 0 || greedyOK.Load() < 350 {
			t.Fatalf("calm lost %d, greedy lost %d and got %d", calmShed.Load(), greedyShed.Load(), greedyOK.Load())
		}
		if len(b.flows) != 0 || b.Load().Used != 0 {
			t.Fatalf("left behind: %v %+v", b.flows, b.Load())
		}
	})
}
