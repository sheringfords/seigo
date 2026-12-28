package ifc

import (
	"math"
	"math/big"
	"math/rand"
	"testing"
)

// exactMillibits is the definition: the smallest m with 2^m >= n^1000.
func exactMillibits(n *big.Int) int64 {
	p := new(big.Int).Exp(n, big.NewInt(1000), nil)
	return int64(p.Sub(p, big.NewInt(1)).BitLen())
}

func TestCeilMillibitsNeverUnderestimates(t *testing.T) {
	check := func(n uint64) {
		t.Helper()
		got, want := CeilMillibitsU64(n), exactMillibits(new(big.Int).SetUint64(n))
		if got < want || got > want+2 || n <= 2048 && got != want {
			t.Fatalf("%d outcomes cost %d, exactly %d", n, got, want)
		}
	}
	// 1025..2048 is every entry of the table but the last, which is 1000.
	for n := uint64(1); n <= 1<<13; n++ {
		check(n)
	}
	if last := ceilLog2Step[1024]; last != 1000 {
		t.Fatalf("the last entry is %d", last)
	}
	for e := range 64 {
		p := uint64(1) << e
		for _, n := range []uint64{p, p + 1, p - 1, p | p>>1, p | p>>10, p | p>>11, p | (p>>10 - 1)} {
			if n > 0 {
				check(n)
			}
		}
	}
	check(math.MaxUint64)
	r := rand.New(rand.NewSource(1))
	for range 20_000 {
		check(r.Uint64()>>r.Intn(64) | 1)
	}
	if got := CeilMillibitsU64(0); got != 0 {
		t.Fatalf("no outcome costs %d", got)
	}
	if n := testing.AllocsPerRun(100, func() { sinkMbt = CeilMillibitsU64(r.Uint64()) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

var sinkMbt int64

func BenchmarkCeilMillibits(b *testing.B) {
	b.ReportAllocs()
	n := uint64(1)
	for b.Loop() {
		n = n*6364136223846793005 + 1442695040888963407
		sinkMbt = CeilMillibitsU64(n)
	}
}
