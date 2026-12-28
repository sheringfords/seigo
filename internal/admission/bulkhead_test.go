package admission

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Whatever one tenant sends, another finds room, and in the end everything is
// given back.
func TestByteBudgetNoTenantStarvation(t *testing.T) {
	const mib = 1 << 20
	b := NewByteBudget(64*mib, 8*mib)
	var held []*Bytes
	take := func(tenant, agent string, n int64) bool {
		h := b.Hold(Owner{tenant, agent})
		held = append(held, h)
		return h.Grow(n)
	}
	for i := range 100 {
		take("greedy", fmt.Sprint("agent-", i), mib)
	}
	if got := b.Load(); got.Used != 8*mib || got.Shed != 92 {
		t.Fatalf("one tenant with many agents: %+v", got)
	}
	for i := range 7 {
		if !take(fmt.Sprint("tenant-", i), "a", 8*mib) {
			t.Fatalf("tenant %d found no room", i)
		}
	}
	if take("late", "a", 1) {
		t.Fatal("more than the whole budget")
	}
	for _, h := range held {
		h.Release()
		h.Release()
	}
	// Without tenants the agents share nothing but the total.
	if !take("", "a", 8*mib) || take("", "a", 1) || !take("", "b", 8*mib) {
		t.Fatal("the limit of one agent")
	}
	for _, h := range held {
		h.Release()
	}
	if b.used != 0 || len(b.byAgent) != 0 || len(b.byTenant) != 0 {
		t.Fatalf("left behind: %d %v %v", b.used, b.byAgent, b.byTenant)
	}

	// Many at once never get more than there is.
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			h := b.Hold(Owner{fmt.Sprint(i % 16), fmt.Sprint(i)})
			defer h.Release()
			for range 200 {
				if h.Grow(3 * mib) {
					if used := b.Load().Used; used > 64*mib {
						t.Errorf("%d bytes in use", used)
					}
					h.Shrink(3 * mib)
				}
			}
		})
	}
	wg.Wait()
	if b.used != 0 {
		t.Fatalf("%d bytes left", b.used)
	}
}

// The answer to a call that was sent is always taken, and new requests pay for it.
func TestByteBudgetOverdraft(t *testing.T) {
	b := NewByteBudget(10, 10)
	sent := b.Hold(Owner{Agent: "a"})
	if !sent.Grow(10) {
		t.Fatal("no room")
	}
	sent.Must(5)
	other := b.Hold(Owner{Agent: "b"})
	if b.Load().Used != 15 || other.Grow(1) {
		t.Fatalf("overdrawn: %+v", b.Load())
	}
	sent.Release()
	if !other.Grow(10) {
		t.Fatal("still no room")
	}
}

func TestBulkhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		b := NewBulkhead(4, 3, 2*time.Second)
		a, c := Owner{Agent: "a"}, Owner{Agent: "c"}
		var leave []func()
		for range 3 {
			l, ok := b.Enter(ctx, a)
			if !ok {
				t.Fatal("no place")
			}
			leave = append(leave, l)
		}
		// a waits for its own limit, and c passes it.
		start := time.Now()
		entered := make(chan time.Duration, 1)
		go func() {
			if _, ok := b.Enter(ctx, a); ok {
				entered <- time.Since(start)
			}
		}()
		synctest.Wait()
		if _, ok := b.Enter(ctx, c); !ok || time.Since(start) != 0 {
			t.Fatal("c waited for a")
		}
		// Every place is taken now. c waits its time and is turned away.
		time.Sleep(time.Second)
		go func() {
			time.Sleep(500 * time.Millisecond)
			leave[0]()
		}()
		if _, ok := b.Enter(ctx, c); ok || time.Since(start) != 3*time.Second {
			t.Fatalf("entered a full bulkhead after %s", time.Since(start))
		}
		if got := <-entered; got != 1500*time.Millisecond {
			t.Fatalf("a entered after %s", got)
		}
		if got := b.Load(); got != (Load{Used: 4, Limit: 4, Shed: 1}) {
			t.Fatalf("load %+v", got)
		}
	})
}

func TestBulkheadLineIsShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewBulkhead(4, 3, time.Second)
		for range 100 {
			go b.Enter(t.Context(), Owner{Agent: "greedy"})
		}
		synctest.Wait()
		if got := b.Load(); got.Used != 3 || got.Waiting != 24 || got.Shed != 73 {
			t.Fatalf("load %+v", got)
		}
		for i := range 9 { // one place, and room for 8 in the line
			go b.Enter(t.Context(), Owner{Agent: fmt.Sprint(i)})
		}
		synctest.Wait()
		if got := b.Load(); got.Used != 4 || got.Waiting != 32 || got.Shed != 73 {
			t.Fatalf("load %+v", got)
		}
		time.Sleep(time.Second)
	})
}

func TestBulkheadLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := NewBulkhead(1, 1, time.Second)
		leave, _ := b.Enter(t.Context(), Owner{})
		var got []int
		for i := range 8 {
			go func() {
				if l, ok := b.Enter(t.Context(), Owner{Agent: fmt.Sprint(i)}); ok {
					got = append(got, i)
					time.Sleep(10 * time.Millisecond)
					l()
				}
			}()
			synctest.Wait()
		}
		start := time.Now()
		if _, ok := b.Enter(t.Context(), Owner{}); ok || time.Since(start) != 0 {
			t.Fatal("the line has no end")
		}
		gone, cancel := context.WithCancel(t.Context())
		cancel()
		leave()
		leave() // counts once
		synctest.Wait()
		if _, ok := b.Enter(gone, Owner{}); ok {
			t.Fatal("a caller who left has a place")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if fmt.Sprint(got) != "[0 1 2 3 4 5 6 7]" {
			t.Fatalf("order %v", got)
		}
		if l := b.Load(); l.Used != 0 || l.Waiting != 0 || len(b.by) != 0 {
			t.Fatalf("left behind: %+v", l)
		}
	})
}
