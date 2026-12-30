package dst

import (
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/bits"
	"sync"
	"time"
)

// RNG is the randomness source injected into code under simulation.
type RNG interface {
	Uint64() uint64
	// Intn returns a uniform integer in [0, n); it panics if n <= 0.
	Intn(n int) int
	// Float64 returns a uniform float in [0, 1).
	Float64() float64
	// Read fills p with random bytes and never fails.
	Read(p []byte) (int, error)
	// UUID returns an RFC 9562 version-4 UUID string.
	UUID() string
	// ID returns prefix + "_" + 24 lowercase hex characters (96 random bits).
	ID(prefix string) string
	// Jitter returns base perturbed uniformly by up to ±frac·base, never
	// negative. frac is clamped to [0, 1].
	Jitter(base time.Duration, frac float64) time.Duration
}

var (
	_ RNG = (*SimRNG)(nil)
	_ RNG = RealRNG{}
)

// splitmix64 is used for seeding and stream derivation (Steele et al.).
func splitmix64(x *uint64) uint64 {
	*x += 0x9e3779b97f4a7c15
	z := *x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func fnv1a64(s string) uint64 {
	h := uint64(0xcbf29ce484222325)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 0x100000001b3
	}
	return h
}

// SimRNG is a seeded, thread-safe xoshiro256** generator. Its output depends
// only on the seed and the sequence of calls, so two runs with the same seed
// produce identical values.
type SimRNG struct {
	mu    sync.Mutex
	seed  uint64
	s     [4]uint64
	draws uint64
}

// NewSimRNG returns a generator seeded with seed.
func NewSimRNG(seed uint64) *SimRNG {
	r := &SimRNG{seed: seed}
	x := seed
	for i := range r.s {
		r.s[i] = splitmix64(&x)
	}
	return r
}

// Seed returns the seed the generator was created with.
func (r *SimRNG) Seed() uint64 { return r.seed }

// Draws returns how many 64-bit values have been drawn so far.
func (r *SimRNG) Draws() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.draws
}

// Fork derives an independent child stream named label. The child depends
// only on the parent's seed and label (not on how many values the parent has
// drawn), so per-node streams stay stable even if node scheduling changes.
func (r *SimRNG) Fork(label string) *SimRNG {
	x := r.seed ^ fnv1a64(label)
	return NewSimRNG(splitmix64(&x))
}

func (r *SimRNG) next() uint64 {
	s := &r.s
	result := bits.RotateLeft64(s[1]*5, 7) * 9
	t := s[1] << 17
	s[2] ^= s[0]
	s[3] ^= s[1]
	s[1] ^= s[2]
	s[0] ^= s[3]
	s[2] ^= t
	s[3] = bits.RotateLeft64(s[3], 45)
	r.draws++
	return result
}

// Uint64 returns a uniformly distributed 64-bit value.
func (r *SimRNG) Uint64() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next()
}

// Uint64n returns a uniform value in [0, n) without modulo bias.
func (r *SimRNG) Uint64n(n uint64) uint64 {
	if n == 0 {
		panic("dst: Uint64n called with n == 0")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	threshold := -n % n
	for {
		v := r.next()
		if v >= threshold {
			return v % n
		}
	}
}

// Intn returns a uniform value in [0, n).
func (r *SimRNG) Intn(n int) int {
	if n <= 0 {
		panic("dst: Intn called with n <= 0")
	}
	return int(r.Uint64n(uint64(n)))
}

// Float64 returns a uniform value in [0, 1) with 53 bits of precision.
func (r *SimRNG) Float64() float64 { return float64(r.Uint64()>>11) / (1 << 53) }

// Read fills p deterministically.
func (r *SimRNG) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var buf [8]byte
	for i := 0; i < len(p); i += 8 {
		binary.LittleEndian.PutUint64(buf[:], r.next())
		copy(p[i:], buf[:])
	}
	return len(p), nil
}

// UUID returns a deterministic version-4 UUID.
func (r *SimRNG) UUID() string {
	var b [16]byte
	_, _ = r.Read(b[:])
	return formatUUIDv4(b)
}

// ID returns a deterministic prefixed identifier.
func (r *SimRNG) ID(prefix string) string {
	var b [12]byte
	_, _ = r.Read(b[:])
	return formatID(prefix, b)
}

// Jitter returns a deterministic perturbation of base.
func (r *SimRNG) Jitter(base time.Duration, frac float64) time.Duration {
	return jitter(base, frac, r.Uint64n)
}

// Shuffle deterministically permutes n elements using swap (Fisher-Yates).
func (r *SimRNG) Shuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		swap(i, r.Intn(i+1))
	}
}

// RealRNG draws from crypto/rand; use it outside simulation.
type RealRNG struct{}

func (RealRNG) Read(p []byte) (int, error) {
	// crypto/rand.Read never returns an error on supported platforms.
	_, _ = crand.Read(p)
	return len(p), nil
}

func (g RealRNG) Uint64() uint64 {
	var b [8]byte
	_, _ = g.Read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func (g RealRNG) Intn(n int) int {
	if n <= 0 {
		panic("dst: Intn called with n <= 0")
	}
	bound := uint64(n)
	threshold := -bound % bound
	for {
		if v := g.Uint64(); v >= threshold {
			return int(v % bound)
		}
	}
}

func (g RealRNG) Float64() float64 { return float64(g.Uint64()>>11) / (1 << 53) }

func (g RealRNG) UUID() string {
	var b [16]byte
	_, _ = g.Read(b[:])
	return formatUUIDv4(b)
}

func (g RealRNG) ID(prefix string) string {
	var b [12]byte
	_, _ = g.Read(b[:])
	return formatID(prefix, b)
}

func (g RealRNG) Jitter(base time.Duration, frac float64) time.Duration {
	return jitter(base, frac, func(n uint64) uint64 {
		threshold := -n % n
		for {
			if v := g.Uint64(); v >= threshold {
				return v % n
			}
		}
	})
}

func formatUUIDv4(b [16]byte) string {
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func formatID(prefix string, b [12]byte) string {
	if prefix == "" {
		return hex.EncodeToString(b[:])
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// jitter uses integer arithmetic after a single float multiply, so results
// are identical on every platform (no fused multiply-add can change rounding).
func jitter(base time.Duration, frac float64, uintn func(uint64) uint64) time.Duration {
	if base <= 0 {
		return 0
	}
	if math.IsNaN(frac) || frac <= 0 {
		return base
	}
	frac = min(frac, 1)
	spread := uint64(base)
	if s := float64(base) * frac; s < float64(base) {
		spread = uint64(s)
	}
	if spread == 0 {
		return base
	}
	// base and spread are at most 2^63-1, so neither 2*spread+1 nor their sum
	// overflows a uint64. The sum can be more than a Duration holds.
	off := uintn(2*spread + 1)
	return time.Duration(min(uint64(base)-spread+off, math.MaxInt64))
}
