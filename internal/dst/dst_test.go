package dst_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/dst"
)

// --- Clock ------------------------------------------------------------------

func TestSimClockTimerOrderAndNow(t *testing.T) {
	c := dst.NewSimClock(time.Time{})
	start := c.Now()
	if !start.Equal(dst.DefaultSimEpoch) {
		t.Fatalf("start = %v", start)
	}
	var fired []string
	// at schedules a timer due at absolute offset abs from start.
	at := func(name string, abs time.Duration) {
		c.AfterFunc(abs-c.Since(start), func() {
			if got := c.Since(start); got != abs {
				t.Errorf("%s fired at +%v, want +%v", name, got, abs)
			}
			fired = append(fired, name)
		})
	}
	at("c", 30*time.Millisecond)
	at("a1", 10*time.Millisecond)
	at("b", 20*time.Millisecond)
	at("a2", 10*time.Millisecond) // same deadline: creation order breaks the tie
	// A timer that schedules another timer due inside the same window.
	c.AfterFunc(15*time.Millisecond, func() { at("nested", 22*time.Millisecond) })
	ch := c.After(25 * time.Millisecond)

	c.Advance(-time.Hour) // ignored: virtual time is monotonic
	if !c.Now().Equal(start) {
		t.Fatal("negative advance moved time")
	}
	c.Advance(25 * time.Millisecond)
	if want := []string{"a1", "a2", "b", "nested"}; !slices.Equal(fired, want) {
		t.Fatalf("fired %v, want %v", fired, want)
	}
	select {
	case v := <-ch:
		if v.Sub(start) != 25*time.Millisecond {
			t.Fatalf("After delivered %v", v.Sub(start))
		}
	default:
		t.Fatal("After channel did not fire")
	}
	c.Advance(time.Second)
	if want := []string{"a1", "a2", "b", "nested", "c"}; !slices.Equal(fired, want) {
		t.Fatalf("fired %v, want %v", fired, want)
	}
	if c.Pending() != 0 || c.Fired() != 7 {
		t.Fatalf("pending=%d fired=%d", c.Pending(), c.Fired())
	}
	if c.Since(start) != 25*time.Millisecond+time.Second {
		t.Fatalf("now = +%v", c.Since(start))
	}
	select {
	case <-c.After(0):
	default:
		t.Fatal("After(0) must fire immediately")
	}
	c.Sleep(0) // must not block
	if c.RunNext() {
		t.Fatal("RunNext with no timers must report false")
	}
}

func TestSimClockConcurrentSleepers(t *testing.T) {
	c := dst.NewSimClock(time.Time{})
	const n = 64
	var wg sync.WaitGroup
	woke := make([]time.Time, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Sleep(time.Duration(i+1) * time.Millisecond)
			woke[i] = c.Now()
		}()
	}
	c.BlockUntil(n)
	c.Advance(time.Duration(n) * time.Millisecond)
	wg.Wait()
	for i, w := range woke {
		if w.Before(dst.DefaultSimEpoch.Add(time.Duration(i+1) * time.Millisecond)) {
			t.Fatalf("sleeper %d woke early at %v", i, w)
		}
	}
}

func TestSkewAndRealClock(t *testing.T) {
	base := dst.NewSimClock(time.Time{})
	sk := dst.NewSkewClock(base, 2*time.Second)
	if sk.Now().Sub(base.Now()) != 2*time.Second {
		t.Fatal("skew not applied")
	}
	sk.SetOffset(-3 * time.Second)
	if sk.Since(base.Now()) != -3*time.Second || sk.Offset() != -3*time.Second {
		t.Fatal("negative skew not applied")
	}
	ch := sk.After(time.Second)
	base.Advance(time.Second)
	select {
	case <-ch:
	default:
		t.Fatal("skewed After must follow base durations")
	}
	var rc dst.RealClock
	t0 := rc.Now()
	rc.Sleep(time.Millisecond)
	if rc.Since(t0) <= 0 {
		t.Fatal("real clock did not advance")
	}
	<-rc.After(time.Millisecond)
}

// --- RNG --------------------------------------------------------------------

var (
	uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	idRe     = regexp.MustCompile(`^run_[0-9a-f]{24}$`)
)

func drawAll(r *dst.SimRNG) []string {
	var out []string
	for i := range 200 {
		out = append(out, fmt.Sprint(r.Uint64()), fmt.Sprint(r.Intn(i+1)), fmt.Sprint(r.Float64()),
			r.UUID(), r.ID("run"), fmt.Sprint(r.Jitter(time.Second, 0.25)))
	}
	b := make([]byte, 13)
	_, _ = r.Read(b)
	out = append(out, fmt.Sprintf("%x", b))
	perm := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	r.Shuffle(len(perm), func(i, j int) { perm[i], perm[j] = perm[j], perm[i] })
	return append(out, fmt.Sprint(perm))
}

func TestSimRNGDeterminism(t *testing.T) {
	a, b := drawAll(dst.NewSimRNG(42)), drawAll(dst.NewSimRNG(42))
	if !slices.Equal(a, b) {
		t.Fatal("same seed produced different streams")
	}
	if slices.Equal(a, drawAll(dst.NewSimRNG(43))) {
		t.Fatal("different seeds produced identical streams")
	}
	// Golden values pin the algorithm (xoshiro256** seeded by splitmix64) so
	// recorded seeds keep reproducing across Go versions and platforms.
	g := dst.NewSimRNG(1)
	got := []uint64{g.Uint64(), g.Uint64(), g.Uint64()}
	want := goldenSeed1
	if !slices.Equal(got, want) {
		t.Fatalf("seed 1 golden stream = %v, want %v", got, want)
	}
	if g.Draws() != 3 || g.Seed() != 1 {
		t.Fatalf("draws=%d seed=%d", g.Draws(), g.Seed())
	}
}

var goldenSeed1 = []uint64{12966619160104079557, 9600361134598540522, 10590380919521690900}

func TestSimRNGForkIsStableAndIndependent(t *testing.T) {
	p1 := dst.NewSimRNG(7)
	p2 := dst.NewSimRNG(7)
	for range 100 {
		p2.Uint64() // parent consumption must not affect forks
	}
	f1, f2 := p1.Fork("node-a"), p2.Fork("node-a")
	if !slices.Equal(drawAll(f1), drawAll(f2)) {
		t.Fatal("fork depends on parent draw count")
	}
	if slices.Equal(drawAll(p1.Fork("node-a")), drawAll(p1.Fork("node-b"))) {
		t.Fatal("forks with different labels collided")
	}
}

func TestRNGFormatsAndBounds(t *testing.T) {
	for _, r := range []dst.RNG{dst.NewSimRNG(9), dst.RealRNG{}} {
		counts := make([]int, 10)
		for range 20000 {
			counts[r.Intn(10)]++
			if f := r.Float64(); f < 0 || f >= 1 {
				t.Fatalf("Float64 out of range: %v", f)
			}
			j := r.Jitter(time.Second, 0.2)
			if j < 800*time.Millisecond || j > 1200*time.Millisecond {
				t.Fatalf("jitter out of bounds: %v", j)
			}
		}
		for i, c := range counts {
			if c < 1700 || c > 2300 {
				t.Fatalf("%T Intn bucket %d count %d is not roughly uniform", r, i, c)
			}
		}
		if u := r.UUID(); !uuidV4Re.MatchString(u) {
			t.Fatalf("bad UUID %q", u)
		}
		if id := r.ID("run"); !idRe.MatchString(id) {
			t.Fatalf("bad ID %q", id)
		}
		if len(r.ID("")) != 24 {
			t.Fatal("unprefixed ID length")
		}
		if r.Jitter(time.Second, 0) != time.Second || r.Jitter(-time.Second, 0.5) != 0 || r.Jitter(time.Second, 5) > 2*time.Second {
			t.Fatal("jitter edge cases")
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("Intn(0) must panic")
		}
	}()
	dst.NewSimRNG(1).Intn(0)
}

// --- Fault injection --------------------------------------------------------

func TestFaultConfigValidate(t *testing.T) {
	bad := []dst.FaultConfig{
		{NetworkDropRate: -0.1},
		{StorageBusyRate: 1.5},
		{NetworkDropRate: 0.6, Network5xxRate: 0.6},
		{StorageBusyRate: 0.7, StorageCrashRate: 0.4},
		{MaxFaults: -1},
		{ClockSkewRate: 0.1, MaxClockSkew: -time.Second},
	}
	for i, c := range bad {
		if _, err := dst.NewFaultInjector(1, c, nil); !errors.Is(err, dst.ErrInvalidConfig) {
			t.Errorf("config %d accepted: %v", i, err)
		}
	}
}

var chaos = dst.FaultConfig{
	NetworkDropRate: 0.1, NetworkTimeoutRate: 0.1, Network5xxRate: 0.1,
	StorageBusyRate: 0.1, StorageCrashRate: 0.05, ClockSkewRate: 0.1,
	MaxClockSkew: 2 * time.Second,
}

func driveFaults(f *dst.FaultInjector, c *dst.SimClock, n int) []string {
	var out []string
	for i := range n {
		c.Advance(time.Millisecond)
		nf := f.Network("POST", fmt.Sprintf("host-%d", i%3))
		out = append(out, fmt.Sprintf("%s/%d/%v/%v", nf.Kind, nf.Status, nf.Delay, nf.Err()))
		out = append(out, fmt.Sprint(f.Storage("insert", fmt.Sprintf("k%d", i))))
		out = append(out, fmt.Sprint(f.ClockSkew("node-1")))
	}
	return out
}

func TestFaultInjectorDeterministicTrace(t *testing.T) {
	run := func(seed uint64) (*dst.FaultInjector, []string) {
		c := dst.NewSimClock(time.Time{})
		f, err := dst.NewFaultInjector(seed, chaos, c)
		if err != nil {
			t.Fatal(err)
		}
		return f, driveFaults(f, c, 500)
	}
	f1, o1 := run(99)
	f2, o2 := run(99)
	if !slices.Equal(o1, o2) || !bytes.Equal(f1.TraceJSON(), f2.TraceJSON()) || f1.TraceHash() != f2.TraceHash() {
		t.Fatal("same seed produced different fault traces")
	}
	if !reflect.DeepEqual(f1.Counts(), f2.Counts()) {
		t.Fatal("counts differ")
	}
	f3, _ := run(100)
	if f3.TraceHash() == f1.TraceHash() {
		t.Fatal("different seeds produced identical traces")
	}
	counts := f1.Counts()
	for _, k := range []dst.FaultKind{dst.FaultNetDrop, dst.FaultNetTimeout, dst.FaultNet5xx, dst.FaultStorageBusy, dst.FaultStorageCrash, dst.FaultClockSkew} {
		if counts[k] == 0 {
			t.Fatalf("fault kind %s never injected in 1500 decisions: %v", k, counts)
		}
	}
	// Rough rate check: ~10% of 500 network calls dropped.
	if d := counts[dst.FaultNetDrop]; d < 25 || d > 80 {
		t.Fatalf("drop count %d far from expected ~50", d)
	}
	tr := f1.Trace()
	if len(tr) != 1500 || tr[0].Seq != 1 || tr[0].AtUnixNano != dst.DefaultSimEpoch.Add(time.Millisecond).UnixNano() {
		t.Fatalf("trace shape: len=%d first=%+v", len(tr), tr[0])
	}
	for _, e := range tr {
		if e.Kind == dst.FaultClockSkew && (e.Skew == 0 || e.Skew < -2*time.Second || e.Skew > 2*time.Second) {
			t.Fatalf("skew out of bounds: %+v", e)
		}
		if e.Kind == dst.FaultNet5xx && e.Status != 500 && e.Status != 502 && e.Status != 503 {
			t.Fatalf("bad 5xx status: %+v", e)
		}
	}
}

func TestFaultInjectorExtremesAndBudget(t *testing.T) {
	none, _ := dst.NewFaultInjector(1, dst.FaultConfig{}, nil)
	all, _ := dst.NewFaultInjector(1, dst.FaultConfig{NetworkDropRate: 1, StorageCrashRate: 1, ClockSkewRate: 1}, nil)
	for range 200 {
		if none.Network("GET", "x").Kind != dst.FaultNone || none.Storage("w", "k") != nil || none.ClockSkew("n") != 0 {
			t.Fatal("zero config injected a fault")
		}
		if all.Network("GET", "x").Kind != dst.FaultNetDrop || !errors.Is(all.Storage("w", "k"), dst.ErrStorageCrash) || all.ClockSkew("n") == 0 {
			t.Fatal("rate 1 did not always fault")
		}
	}
	budget, _ := dst.NewFaultInjector(1, dst.FaultConfig{StorageBusyRate: 1, MaxFaults: 3}, nil)
	var busy int
	for range 50 {
		if errors.Is(budget.Storage("w", "k"), dst.ErrSQLiteBusy) {
			busy++
		}
	}
	if busy != 3 || len(budget.FaultSeqs()) != 3 {
		t.Fatalf("MaxFaults budget: busy=%d seqs=%v", busy, budget.FaultSeqs())
	}
}

// Suppressing a fault must not shift any other decision: every decision
// consumes the same number of RNG draws whatever its outcome.
func TestFaultSuppressionKeepsStreamAligned(t *testing.T) {
	c1, c2 := dst.NewSimClock(time.Time{}), dst.NewSimClock(time.Time{})
	f1, _ := dst.NewFaultInjector(5, chaos, c1)
	driveFaults(f1, c1, 300)
	seqs := f1.FaultSeqs()
	if len(seqs) < 10 {
		t.Fatalf("too few faults: %d", len(seqs))
	}
	victim := seqs[len(seqs)/2]
	f2, _ := dst.NewFaultInjector(5, chaos, c2)
	f2.Suppress(victim)
	driveFaults(f2, c2, 300)
	t1, t2 := f1.Trace(), f2.Trace()
	for i := range t1 {
		if t1[i].Seq == victim {
			if t2[i].Kind != dst.FaultNone || !t2[i].Suppressed {
				t.Fatalf("victim not suppressed: %+v", t2[i])
			}
			continue
		}
		if t1[i] != t2[i] {
			t.Fatalf("decision %d shifted: %+v vs %+v", i, t1[i], t2[i])
		}
	}
	f3, _ := dst.NewFaultInjector(5, chaos, nil)
	f3.AllowOnly(victim)
	driveFaults(f3, dst.NewSimClock(time.Time{}), 300)
	if got := f3.FaultSeqs(); !slices.Equal(got, []uint64{victim}) {
		t.Fatalf("AllowOnly faults = %v, want [%d]", got, victim)
	}
}

func TestReplayInjector(t *testing.T) {
	c := dst.NewSimClock(time.Time{})
	orig, _ := dst.NewFaultInjector(11, chaos, c)
	want := driveFaults(orig, c, 200)

	c2 := dst.NewSimClock(time.Time{})
	rep := dst.NewReplayInjector(orig.Trace(), c2)
	got := driveFaults(rep, c2, 200)
	if !slices.Equal(want, got) || rep.TraceHash() != orig.TraceHash() {
		t.Fatal("replay did not reproduce the recorded run")
	}
	if err := rep.Divergence(); err != nil {
		t.Fatalf("unexpected divergence: %v", err)
	}

	short := dst.NewReplayInjector(orig.Trace(), nil)
	driveFaults(short, dst.NewSimClock(time.Time{}), 10)
	if err := short.Divergence(); !errors.Is(err, dst.ErrReplayDiverged) {
		t.Fatalf("early stop not reported: %v", err)
	}
	wrong := dst.NewReplayInjector(orig.Trace(), nil)
	if wrong.Network("GET", "other-host").Kind != dst.FaultNone || !errors.Is(wrong.Divergence(), dst.ErrReplayDiverged) {
		t.Fatal("op mismatch not reported as divergence")
	}
}

// --- Oracle: effects and leases --------------------------------------------

func kinds(r *dst.Report) []dst.ViolationKind {
	var out []dst.ViolationKind
	for _, v := range r.Violations {
		out = append(out, v.Kind)
	}
	return out
}

func TestOracleEffects(t *testing.T) {
	o := dst.NewEffectOracle()
	o.ExpectExactlyOnce("k-ok", "k-dup", "k-missing")
	o.ExpectAtMostOnce("k-maybe", "k-maybe-dup")
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-ok"})
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-dup"})
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-dup"})
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-maybe-dup"})
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-maybe-dup"})
	o.RecordEffect(dst.Effect{IdempotencyKey: "k-rogue"})
	r := o.Check()
	want := []dst.ViolationKind{dst.ViolationDuplicateEffect, dst.ViolationDuplicateEffect, dst.ViolationMissingEffect, dst.ViolationUnexpectedEffect}
	if !slices.Equal(kinds(r), want) {
		t.Fatalf("violations = %v, want %v", r.Violations, want)
	}
	if r.EffectCounts["k-dup"] != 2 || r.OK() || !errors.Is(r.Err(), dst.ErrOracleViolation) {
		t.Fatalf("report = %+v", r)
	}
	o2 := dst.NewEffectOracle()
	o2.AllowUnexpected = true
	o2.ExpectExactlyOnce("a")
	o2.RecordEffect(dst.Effect{IdempotencyKey: "a"})
	o2.RecordEffect(dst.Effect{IdempotencyKey: "b"})
	if r := o2.Check(); !r.OK() || r.Err() != nil {
		t.Fatalf("clean history flagged: %v", r.Err())
	}
}

func TestOracleLeases(t *testing.T) {
	o := dst.NewEffectOracle()
	o.AllowUnexpected = true
	o.GrantLease("ledger", 1)
	o.RecordEffect(dst.Effect{IdempotencyKey: "a", ResourceKey: "ledger", FenceToken: 1}) // ok
	o.GrantLease("ledger", 2)
	o.RecordEffect(dst.Effect{IdempotencyKey: "b", ResourceKey: "ledger", FenceToken: 1}) // stale
	o.RecordEffect(dst.Effect{IdempotencyKey: "c", ResourceKey: "ledger"})                // unfenced
	o.RecordEffect(dst.Effect{IdempotencyKey: "d", ResourceKey: "ledger", FenceToken: 9}) // forged
	o.RecordEffect(dst.Effect{IdempotencyKey: "e", ResourceKey: "ledger", FenceToken: 2}) // ok
	o.RecordEffect(dst.Effect{IdempotencyKey: "f", ResourceKey: "unleased"})              // ok: never leased
	o.GrantLease("ledger", 2)                                                             // non-monotonic
	want := []dst.ViolationKind{dst.ViolationStaleLeaseCommit, dst.ViolationUnfencedCommit, dst.ViolationUnknownFenceToken, dst.ViolationNonMonotonicLease}
	if got := kinds(o.Check()); !slices.Equal(got, want) {
		t.Fatalf("lease violations = %v, want %v", got, want)
	}
}

// --- Oracle: linearizability -------------------------------------------------

func TestLinearizabilityClassicHistories(t *testing.T) {
	t.Run("sequential ok", func(t *testing.T) {
		o := dst.NewEffectOracle()
		w := o.Invoke("c1", dst.OpWrite, "x", "1", "")
		o.CompleteWrite(w)
		r := o.Invoke("c2", dst.OpRead, "x", "", "")
		o.CompleteRead(r, "1", true)
		if rep := o.Check(); !rep.OK() || !rep.Linearizable || rep.OpsChecked != 2 {
			t.Fatalf("%+v", rep)
		}
	})
	t.Run("stale read after completed write", func(t *testing.T) {
		o := dst.NewEffectOracle()
		w1 := o.Invoke("c1", dst.OpWrite, "x", "1", "")
		o.CompleteWrite(w1)
		w2 := o.Invoke("c1", dst.OpWrite, "x", "2", "")
		o.CompleteWrite(w2)
		r := o.Invoke("c2", dst.OpRead, "x", "", "")
		o.CompleteRead(r, "1", true)
		if rep := o.Check(); rep.Linearizable || !slices.Contains(kinds(rep), dst.ViolationNotLinearizable) {
			t.Fatalf("stale read accepted: %+v", rep)
		}
	})
	t.Run("concurrent read may see either value", func(t *testing.T) {
		for _, seen := range []string{"0", "1"} {
			o := dst.NewEffectOracle()
			w0 := o.Invoke("c0", dst.OpWrite, "x", "0", "")
			o.CompleteWrite(w0)
			w := o.Invoke("c1", dst.OpWrite, "x", "1", "")
			r := o.Invoke("c2", dst.OpRead, "x", "", "")
			o.CompleteRead(r, seen, true)
			o.CompleteWrite(w)
			if rep := o.Check(); !rep.OK() {
				t.Fatalf("overlapping read of %s rejected: %v", seen, rep.Err())
			}
		}
	})
	t.Run("pending write may or may not apply", func(t *testing.T) {
		for _, tc := range []struct {
			val   string
			found bool
		}{{"", false}, {"1", true}} {
			o := dst.NewEffectOracle()
			o.Invoke("c1", dst.OpWrite, "x", "1", "") // timed out, never completed
			r := o.Invoke("c2", dst.OpRead, "x", "", "")
			o.CompleteRead(r, tc.val, tc.found)
			if rep := o.Check(); !rep.OK() {
				t.Fatalf("read %q/%v after pending write rejected: %v", tc.val, tc.found, rep.Err())
			}
		}
	})
	t.Run("failed write must not be visible", func(t *testing.T) {
		o := dst.NewEffectOracle()
		w := o.Invoke("c1", dst.OpWrite, "x", "1", "")
		o.Fail(w)
		r := o.Invoke("c2", dst.OpRead, "x", "", "")
		o.CompleteRead(r, "1", true)
		if rep := o.Check(); rep.OK() {
			t.Fatal("read of a definitely-failed write accepted")
		}
	})
	t.Run("cas", func(t *testing.T) {
		o := dst.NewEffectOracle()
		w := o.Invoke("c1", dst.OpWrite, "x", "a", "")
		o.CompleteWrite(w)
		c1 := o.Invoke("c1", dst.OpCAS, "x", "b", "a")
		c2 := o.Invoke("c2", dst.OpCAS, "x", "c", "a")
		o.CompleteCAS(c1, true)
		o.CompleteCAS(c2, true) // both CASes from "a" succeeding is impossible
		if rep := o.Check(); rep.OK() {
			t.Fatal("double-successful CAS accepted")
		}
		o2 := dst.NewEffectOracle()
		w = o2.Invoke("c1", dst.OpWrite, "x", "a", "")
		o2.CompleteWrite(w)
		c1 = o2.Invoke("c1", dst.OpCAS, "x", "b", "a")
		c2 = o2.Invoke("c2", dst.OpCAS, "x", "c", "a")
		o2.CompleteCAS(c2, false)
		o2.CompleteCAS(c1, true)
		r := o2.Invoke("c3", dst.OpRead, "x", "", "")
		o2.CompleteRead(r, "b", true)
		if rep := o2.Check(); !rep.OK() {
			t.Fatalf("valid CAS race rejected: %v", rep.Err())
		}
	})
	t.Run("search budget", func(t *testing.T) {
		o := dst.NewEffectOracle()
		o.MaxSearchStates = 3
		var ids []int
		for i := range 8 {
			ids = append(ids, o.Invoke(fmt.Sprint(i), dst.OpWrite, "x", fmt.Sprint(i), ""))
		}
		for _, id := range ids {
			o.CompleteWrite(id)
		}
		r := o.Invoke("r", dst.OpRead, "x", "", "")
		o.CompleteRead(r, "missing", true)
		if got := kinds(o.Check()); !slices.Contains(got, dst.ViolationLinearizabilityHalt) {
			t.Fatalf("budget exhaustion not reported: %v", got)
		}
	})
}

// register is a real concurrent register; buggy mode serves reads from a
// stale per-client cache, which the checker must catch.
type register struct {
	mu    sync.Mutex
	val   map[string]string
	cache map[string]string
	buggy bool
}

func (r *register) write(client, k, v string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.val[k] = v
	if r.cache[client+k] == "" {
		r.cache[client+k] = v
	}
}

func (r *register) read(client, k string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buggy {
		if v, ok := r.cache[client+k]; ok {
			return v, true
		}
	}
	v, ok := r.val[k]
	return v, ok
}

func (r *register) cas(k, expected, v string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cur, ok := r.val[k]; ok && cur == expected {
		r.val[k] = v
		return true
	}
	return false
}

func runRegister(t *testing.T, buggy bool) *dst.Report {
	t.Helper()
	reg := &register{val: map[string]string{}, cache: map[string]string{}, buggy: buggy}
	o := dst.NewEffectOracle()
	var wg sync.WaitGroup
	for c := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := fmt.Sprintf("c%d", c)
			rng := dst.NewSimRNG(uint64(c)).Fork(client)
			for i := range 12 {
				k := fmt.Sprintf("k%d", rng.Intn(2))
				switch rng.Intn(3) {
				case 0:
					v := fmt.Sprintf("%s-%d", client, i)
					id := o.Invoke(client, dst.OpWrite, k, v, "")
					reg.write(client, k, v)
					o.CompleteWrite(id)
				case 1:
					id := o.Invoke(client, dst.OpRead, k, "", "")
					v, ok := reg.read(client, k)
					o.CompleteRead(id, v, ok)
				default:
					exp := fmt.Sprintf("c%d-%d", rng.Intn(4), rng.Intn(12))
					v := fmt.Sprintf("%s-cas-%d", client, i)
					id := o.Invoke(client, dst.OpCAS, k, v, exp)
					o.CompleteCAS(id, reg.cas(k, exp, v))
				}
			}
		}()
	}
	wg.Wait()
	return o.Check()
}

func TestLinearizabilityConcurrentRegister(t *testing.T) {
	for range 20 {
		if rep := runRegister(t, false); !rep.OK() {
			t.Fatalf("correct register flagged: %v", rep.Err())
		}
	}
	caught := false
	for range 50 {
		if rep := runRegister(t, true); !rep.Linearizable {
			caught = true
			break
		}
	}
	if !caught {
		t.Fatal("stale-cache register never detected as non-linearizable")
	}
}

// --- End-to-end deterministic simulation -------------------------------------

type simResult struct {
	TraceHash   string
	TraceJSON   []byte
	IDs         []string
	EffectTimes []int64
	EndTime     int64
	Faults      []uint64
	Report      *dst.Report
}

// simulatePayments runs 3 clients × 4 payments against a target over a flaky
// network and storage. Clients retry with jittered backoff until the target
// acknowledges. dedup selects a correct (idempotency-key dedup) or buggy
// target. The whole run is single-threaded on the SimClock event loop.
func simulatePayments(t *testing.T, seed uint64, dedup bool, allow []uint64) simResult {
	t.Helper()
	clock := dst.NewSimClock(time.Time{})
	root := dst.NewSimRNG(seed)
	cfg := dst.FaultConfig{NetworkDropRate: 0.1, NetworkTimeoutRate: 0.15, Network5xxRate: 0.1, StorageBusyRate: 0.1, StorageCrashRate: 0.05, ClockSkewRate: 0.05, MaxClockSkew: time.Second}
	fi, err := dst.NewFaultInjector(seed, cfg, clock)
	if err != nil {
		t.Fatal(err)
	}
	if allow != nil {
		fi.AllowOnly(allow...)
	}
	oracle := dst.NewEffectOracle()
	applied := map[string]bool{}
	var res simResult
	const resource = "ledger"
	oracle.GrantLease(resource, 1)

	for c := range 3 {
		node := fmt.Sprintf("client-%d", c)
		rng := root.Fork(node)
		nodeClock := dst.NewSkewClock(clock, 0)
		for range 4 {
			key := rng.ID("pay")
			res.IDs = append(res.IDs, key)
			oracle.ExpectExactlyOnce(key)
			attempt := 0
			var try func()
			try = func() {
				attempt++
				if attempt > 100 {
					return // client gives up; oracle reports the missing effect
				}
				nodeClock.SetOffset(nodeClock.Offset() + fi.ClockSkew(node))
				nf := fi.Network("POST", "/v1/payments")
				acked := false
				if nf.Kind == dst.FaultNone || nf.Kind == dst.FaultNetTimeout {
					// Request delivered; on timeout only the response is lost.
					if err := fi.Storage("insert", key); err == nil {
						if !dedup || !applied[key] {
							applied[key] = true
							oracle.RecordEffect(dst.Effect{IdempotencyKey: key, ResourceKey: resource, FenceToken: 1, RunID: node})
							res.EffectTimes = append(res.EffectTimes, nodeClock.Now().UnixNano())
						}
						acked = nf.Kind == dst.FaultNone
					}
				}
				if !acked {
					backoff := rng.Jitter(time.Duration(attempt)*50*time.Millisecond, 0.5) + nf.Delay
					clock.AfterFunc(backoff, try)
				}
			}
			clock.AfterFunc(time.Duration(rng.Intn(500))*time.Millisecond, try)
		}
	}
	for steps := 0; clock.RunNext(); steps++ {
		if steps > 1_000_000 {
			t.Fatal("simulation did not quiesce")
		}
	}
	res.TraceHash, res.TraceJSON = fi.TraceHash(), fi.TraceJSON()
	res.EndTime = clock.Now().UnixNano()
	res.Faults = fi.FaultSeqs()
	res.Report = oracle.Check()
	return res
}

func TestSimulationBitForBitDeterministic(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3, 0xdeadbeef} {
		a := simulatePayments(t, seed, true, nil)
		b := simulatePayments(t, seed, true, nil)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("seed %d: runs differ", seed)
		}
		if len(a.Faults) == 0 {
			t.Fatalf("seed %d: no faults injected; scenario is not exercising failures", seed)
		}
		if !a.Report.OK() {
			t.Fatalf("seed %d: correct target violated oracle: %v", seed, a.Report.Err())
		}
	}
	x, y := simulatePayments(t, 1, true, nil), simulatePayments(t, 2, true, nil)
	if x.TraceHash == y.TraceHash || slices.Equal(x.IDs, y.IDs) || x.EndTime == y.EndTime {
		t.Fatal("different seeds produced identical runs")
	}
}

func TestSimulationFindsAndShrinksDuplicateWriteBug(t *testing.T) {
	var seed uint64
	var failing simResult
	for s := uint64(1); s <= 50; s++ {
		r := simulatePayments(t, s, false, nil)
		if slices.Contains(kinds(r.Report), dst.ViolationDuplicateEffect) {
			seed, failing = s, r
			break
		}
	}
	if seed == 0 {
		t.Fatal("buggy (non-deduplicating) target never produced a duplicate write")
	}
	reproduces := func(allowed []uint64) bool {
		r := simulatePayments(t, seed, false, allowed)
		return slices.Contains(kinds(r.Report), dst.ViolationDuplicateEffect)
	}
	minimal := dst.Shrink(failing.Faults, reproduces)
	if len(minimal) == 0 || len(minimal) >= len(failing.Faults) || !reproduces(minimal) {
		t.Fatalf("shrink from %d faults gave %v", len(failing.Faults), minimal)
	}
	for i := range minimal {
		if reproduces(slices.Delete(slices.Clone(minimal), i, i+1)) {
			t.Fatalf("shrunk set %v is not 1-minimal (fault %d removable)", minimal, minimal[i])
		}
	}
	// The minimal reproduction is the same with dedup on: it is not a bug there.
	if r := simulatePayments(t, seed, true, minimal); !r.Report.OK() {
		t.Fatalf("correct target fails on the minimal schedule: %v", r.Report.Err())
	}
	// Deterministic: shrinking twice gives the same answer.
	if again := dst.Shrink(failing.Faults, reproduces); !slices.Equal(again, minimal) {
		t.Fatalf("shrink not deterministic: %v vs %v", again, minimal)
	}
	t.Logf("seed %d: %d faults shrunk to %v", seed, len(failing.Faults), minimal)
}
