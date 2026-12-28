package dst_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// --- B2-H4: SIGKILL freezes the instance -------------------------------------

const ts = "2026-12-20T00:00:00.000000Z"

// dispatch mimics the engine's dispatch path: create PENDING, claim
// DISPATCHED, perform the effect, then mark REPORTED_SUCCESS. If the context
// is cancelled mid-flight, it runs graceful finalization (mark UNCERTAIN) on
// a WithoutCancel context, exactly as production code does.
func dispatch(ctx context.Context, be store.Backend, cancelAfterDispatch context.CancelFunc) error {
	run := store.RunRecord{ID: "run_1", ActionName: "pay", IdempotencyKey: "k1", State: "PENDING", CreatedAt: ts, UpdatedAt: ts}
	if err := be.CreateRun(ctx, run); err != nil {
		return err
	}
	if _, err := be.TransitionRunState(ctx, "run_1", "PENDING", "DISPATCHED", "", ts); err != nil {
		return err
	}
	if cancelAfterDispatch != nil {
		cancelAfterDispatch()
	}
	if ctx.Err() != nil {
		fin := context.WithoutCancel(ctx)
		_, err := be.TransitionRunState(fin, "run_1", "DISPATCHED", "UNCERTAIN", "cancelled", ts)
		return errors.Join(ctx.Err(), err)
	}
	_, err := be.TransitionRunState(ctx, "run_1", "DISPATCHED", "REPORTED_SUCCESS", "", ts)
	return err
}

func stateAfterRestart(t *testing.T, dir string) string {
	t.Helper()
	st, err := store.Open(dir) // the "restarted process"
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r, err := st.GetRunByID(context.Background(), "run_1")
	if err != nil || r == nil {
		return "ABSENT"
	}
	return r.State
}

func TestFaultyBackendSIGKILLIsNotGracefulCancel(t *testing.T) {
	newBE := func(t *testing.T) (string, *store.Store) {
		dir := t.TempDir()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		return dir, st
	}

	t.Run("cancel runs graceful finalization", func(t *testing.T) {
		dir, st := newBE(t)
		ctx, cancel := context.WithCancel(context.Background())
		if err := dispatch(ctx, dst.NewFaultyBackend(st, nil), cancel); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		if got := stateAfterRestart(t, dir); got != "UNCERTAIN" {
			t.Fatalf("state = %s, want UNCERTAIN (graceful path)", got)
		}
	})

	t.Run("kill after durable dispatch freezes finalization", func(t *testing.T) {
		dir, st := newBE(t)
		fb := dst.NewFaultyBackend(st, nil)
		fb.KillAt(2, dst.PhaseAfter) // the PENDING->DISPATCHED transition
		ctx, cancel := context.WithCancel(context.Background())
		err := dispatch(ctx, fb, cancel)
		if !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatalf("err = %v", err)
		}
		if got := stateAfterRestart(t, dir); got != "DISPATCHED" {
			t.Fatalf("state = %s, want DISPATCHED orphan (no finalization after SIGKILL)", got)
		}
		// Everything after the kill point fails without touching storage,
		// including a WithoutCancel finalizer and Close.
		if _, err := fb.TransitionRunState(context.WithoutCancel(ctx), "run_1", "DISPATCHED", "UNCERTAIN", "", ts); !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatalf("finalizer ran after kill: %v", err)
		}
		if err := fb.Close(); !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatalf("Close after kill: %v", err)
		}
		select {
		case <-fb.Killed():
		default:
			t.Fatal("Killed channel not closed")
		}
		log := fb.Log()
		if !fb.IsKilled() || !strings.HasPrefix(log[len(log)-1], "KILLED:after:TransitionRunState") {
			t.Fatalf("log = %v", log)
		}
		if got := stateAfterRestart(t, dir); got != "DISPATCHED" {
			t.Fatalf("frozen instance mutated storage: %s", got)
		}
	})

	t.Run("kill before leaves the write unapplied", func(t *testing.T) {
		dir, st := newBE(t)
		fb := dst.NewFaultyBackend(st, nil)
		fb.KillAt(2, dst.PhaseBefore)
		if err := dispatch(context.Background(), fb, nil); !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatalf("err = %v", err)
		}
		if got := stateAfterRestart(t, dir); got != "PENDING" {
			t.Fatalf("state = %s, want PENDING", got)
		}
	})

	t.Run("injected kills, busy and crash faults are deterministic", func(t *testing.T) {
		outcome := func(seed uint64) []string {
			_, st := newBE(t)
			fi, err := dst.NewFaultInjector(seed, dst.FaultConfig{StorageBusyRate: 0.2, StorageCrashRate: 0.1, StorageKillRate: 0.1}, nil)
			if err != nil {
				t.Fatal(err)
			}
			fb := dst.NewFaultyBackend(st, fi)
			ctx := context.Background()
			for i := range 40 {
				err := fb.UpdateKV(ctx, "sim", fmt.Sprintf("k%d", i), func([]byte, bool) ([]byte, error) { return []byte(`1`), nil })
				if errors.Is(err, dst.ErrProcessKilled) {
					break
				}
			}
			return fb.Log()
		}
		var seed uint64
		for s := uint64(1); s <= 50 && seed == 0; s++ {
			joined := strings.Join(outcome(s), " ")
			if strings.Contains(joined, "FAULT:storage_busy") && strings.Contains(joined, "KILLED:") && strings.Contains(joined, "UpdateKV:sim/") {
				seed = s
			}
		}
		if seed == 0 {
			t.Fatal("no seed exercised applied writes, busy faults and a kill")
		}
		if a, b := outcome(seed), outcome(seed); !slices.Equal(a, b) {
			t.Fatalf("fault outcomes differ:\n%v\n%v", a, b)
		}
	})

	t.Run("kill races in-flight operations", func(t *testing.T) {
		_, st := newBE(t)
		fb := dst.NewFaultyBackend(st, nil)
		var wg sync.WaitGroup
		for i := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if i == 8 {
					fb.Kill()
				}
				_, _, _ = fb.GetKV(context.Background(), "sim", "x")
			}()
		}
		wg.Wait()
		if _, _, err := fb.GetKV(context.Background(), "sim", "x"); !errors.Is(err, dst.ErrProcessKilled) {
			t.Fatalf("op after kill: %v", err)
		}
	})
}

// --- B2-H5: cooperative deterministic scheduler -----------------------------

func runTasks(seed uint64) (*dst.Scheduler, []string) {
	s := dst.NewScheduler(seed, nil)
	var mu sync.Mutex
	var order []string
	for _, name := range []string{"renewer-a", "renewer-b", "dispatcher"} {
		s.Go(name, func(t *dst.Task) {
			for i := range 5 {
				mu.Lock()
				order = append(order, fmt.Sprintf("%s:%d", t.Name(), i))
				mu.Unlock()
				t.Yield()
			}
		})
	}
	if err := s.Run(10_000); err != nil {
		panic(err)
	}
	return s, order
}

func TestSchedulerDeterministicInterleaving(t *testing.T) {
	s1, o1 := runTasks(11)
	s2, o2 := runTasks(11)
	if !slices.Equal(o1, o2) || s1.TraceHash() != s2.TraceHash() || len(o1) != 15 {
		t.Fatal("same seed produced different interleavings")
	}
	distinct := map[string]bool{}
	for seed := uint64(1); seed <= 8; seed++ {
		s, _ := runTasks(seed)
		distinct[s.TraceHash()] = true
	}
	if len(distinct) < 4 {
		t.Fatalf("scheduler explores too few interleavings: %d distinct of 8", len(distinct))
	}
}

func TestSchedulerSleepMutexSpawnPanicAndLimit(t *testing.T) {
	s := dst.NewScheduler(5, nil)
	start := s.Clock().Now()
	var woke []string
	var m dst.SimMutex
	inside := 0
	for i, d := range []time.Duration{30 * time.Second, 10 * time.Second, 20 * time.Second} {
		s.Go(fmt.Sprintf("sleeper-%d", i), func(t *dst.Task) {
			t.Sleep(d)
			woke = append(woke, fmt.Sprintf("%s@%v", t.Name(), s.Clock().Since(start)))
			m.Lock(t)
			inside++
			if inside != 1 {
				panic("mutual exclusion violated")
			}
			t.Yield()
			inside--
			m.Unlock()
		})
	}
	s.Go("spawner", func(t *dst.Task) {
		t.Go("child", func(t *dst.Task) { t.Yield() })
	})
	if err := s.Run(10_000); err != nil {
		t.Fatal(err)
	}
	want := []string{"sleeper-1@10s", "sleeper-2@20s", "sleeper-0@30s"}
	if !slices.Equal(woke, want) {
		t.Fatalf("wake order %v, want %v", woke, want)
	}
	if !slices.Contains(s.Trace(), "child") {
		t.Fatal("spawned child never ran")
	}

	p := dst.NewScheduler(1, nil)
	p.Go("boom", func(*dst.Task) { panic("kaboom") })
	if err := p.Run(100); !errors.Is(err, dst.ErrTaskPanic) {
		t.Fatalf("panic not reported: %v", err)
	}
	l := dst.NewScheduler(1, nil)
	l.Go("spin", func(t *dst.Task) {
		for {
			t.Yield()
		}
	})
	if err := l.Run(50); !errors.Is(err, dst.ErrStepLimit) {
		t.Fatalf("livelock not reported: %v", err)
	}
}

// leaseSim runs two renewers racing for one lease. The buggy variant does
// check-then-act across a yield point (the N-1 race); the correct variant
// claims atomically. Every holder then commits an effect with its token.
func leaseSim(seed uint64, buggy bool) *dst.Report {
	s := dst.NewScheduler(seed, nil)
	o := dst.NewEffectOracle()
	o.AllowUnexpected = true
	var token int64
	holder := ""
	for _, name := range []string{"node-a", "node-b"} {
		s.Go(name, func(t *dst.Task) {
			for round := range 3 {
				var mine int64
				if buggy {
					seen := token
					free := holder == "" || holder == name
					t.Yield() // another node may claim in between
					if !free {
						continue
					}
					mine = seen + 1
					token, holder = mine, name
				} else {
					if holder != "" && holder != name {
						t.Yield()
						continue
					}
					token++
					mine, holder = token, name
				}
				o.GrantLease("ledger", mine)
				t.Yield()
				o.RecordEffect(dst.Effect{IdempotencyKey: fmt.Sprintf("%s-%d", name, round), ResourceKey: "ledger", FenceToken: mine})
				if holder == name {
					holder = ""
				}
				t.Sleep(time.Second)
			}
		})
	}
	if err := s.Run(100_000); err != nil {
		panic(err)
	}
	return o.Check()
}

func TestSchedulerExposesN1LeaseRace(t *testing.T) {
	for seed := uint64(1); seed <= 30; seed++ {
		if r := leaseSim(seed, false); !r.OK() {
			t.Fatalf("seed %d: atomic claim flagged: %v", seed, r.Err())
		}
	}
	found := 0
	for seed := uint64(1); seed <= 30; seed++ {
		r := leaseSim(seed, true)
		for _, v := range r.Violations {
			if v.Kind == dst.ViolationNonMonotonicLease || v.Kind == dst.ViolationStaleLeaseCommit {
				found++
				break
			}
		}
	}
	if found == 0 {
		t.Fatal("scheduler never interleaved the check-then-act lease race")
	}
	if a, b := leaseSim(7, true), leaseSim(7, true); !slices.Equal(kinds(a), kinds(b)) {
		t.Fatal("lease race outcome not reproducible per seed")
	}
}

// --- B2-H6: deterministic Env (clock, RNG, HTTP client, executor, identity) --

type envOutcome struct {
	EventHashes []string
	Signatures  []string
	Delivered   []string
	ExecRan     int
	End         int64
	FaultHash   string
}

func envScenario(t *testing.T, seed uint64) envOutcome {
	t.Helper()
	applied := map[string]int{}
	var mu sync.Mutex
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		key := r.Header.Get("Idempotency-Key")
		mu.Lock()
		applied[key]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"len":%d}`, len(body))
	})
	cfg := dst.FaultConfig{NetworkDropRate: 0.15, NetworkTimeoutRate: 0.1, Network5xxRate: 0.1, NetworkDelayRate: 0.1, ExecCrashRate: 0.2, DelayedDelivery: 2 * time.Second}
	env, err := dst.NewEnv(seed, cfg, target, func(r dst.ExecRequest) dst.ExecResult {
		return dst.ExecResult{Stdout: []byte("probe:" + r.Args[0])}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var out envOutcome
	prev := ""
	seq := 0
	sign := func(runID, typ, summary string) {
		seq++
		ev, err := env.Identity.SignEvent(proof.Event{
			Seq: seq, RunID: runID, ActionName: "pay", IdempotencyKey: runID, EventType: typ,
			TimestampUTC: env.Clock.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), Summary: summary, PreviousEventHash: prev,
		})
		if err != nil {
			t.Fatal(err)
		}
		prev = ev.EventHash
		out.EventHashes = append(out.EventHashes, ev.EventHash)
		out.Signatures = append(out.Signatures, ev.Signature)
	}
	for i := range 6 {
		runID := env.RNG.ID("run")
		sign(runID, proof.EventAuthorized, "authorized")
		for attempt := 1; attempt <= 20; attempt++ {
			req, _ := http.NewRequest(http.MethodPost, "http://target.sim/v1/pay", strings.NewReader(fmt.Sprintf(`{"n":%d}`, i)))
			req.Header.Set("Idempotency-Key", runID)
			resp, err := env.HTTP.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == 200 {
					sign(runID, proof.EventTargetReported, fmt.Sprintf("attempt %d ok", attempt))
					break
				}
			}
			env.Clock.Advance(env.RNG.Jitter(time.Duration(attempt)*200*time.Millisecond, 0.5))
		}
		res, err := env.Exec.Run(ctx, dst.ExecRequest{Name: "probe", Args: []string{runID}})
		sign(runID, proof.EventIndependentlyVerified, fmt.Sprintf("probe exit=%d err=%v out=%s", res.ExitCode, err, res.Stdout))
	}
	env.Clock.Advance(time.Minute) // drain delayed deliveries
	for _, d := range env.Transport.Delivered() {
		out.Delivered = append(out.Delivered, fmt.Sprintf("%d %s %s late=%v at=%d", d.Seq, d.Header.Get("Idempotency-Key"), d.Body, d.Late, d.AtUnixNano))
	}
	out.ExecRan = len(env.Exec.Ran())
	out.End = env.Clock.Now().UnixNano()
	out.FaultHash = env.Faults.TraceHash()
	return out
}

func TestEnvMakesEventHashesReproducible(t *testing.T) {
	a, b := envScenario(t, 21), envScenario(t, 21)
	if !slices.Equal(a.EventHashes, b.EventHashes) || !slices.Equal(a.Signatures, b.Signatures) || !slices.Equal(a.Delivered, b.Delivered) || a.End != b.End || a.FaultHash != b.FaultHash || a.ExecRan != b.ExecRan {
		t.Fatal("same seed produced different signed event chains or deliveries")
	}
	c := envScenario(t, 22)
	if slices.Equal(a.EventHashes, c.EventHashes) {
		t.Fatal("different seeds produced identical event hashes")
	}
	late := 0
	for _, d := range a.Delivered {
		if strings.Contains(d, "late=true") {
			late++
		}
	}
	if late == 0 {
		t.Fatalf("no delayed (late) deliveries exercised: %v", a.Delivered)
	}
	id1, _ := dst.SimIdentity(dst.NewSimRNG(9))
	id2, _ := dst.SimIdentity(dst.NewSimRNG(9))
	if id1.KeyID != id2.KeyID || id1.PublicPEM != id2.PublicPEM {
		t.Fatal("SimIdentity not deterministic")
	}
	if _, err := proof.ParsePublicKeyPEM(id1.PublicPEM); err != nil {
		t.Fatalf("SimIdentity PEM invalid: %v", err)
	}
}

func TestSimHTTPClientRefusesRedirects(t *testing.T) {
	tr := &dst.SimTransport{Handler: http.RedirectHandler("http://elsewhere.sim/", http.StatusFound)}
	_, err := dst.NewSimHTTPClient(tr).Get("http://target.sim/")
	if !errors.Is(err, dst.ErrRedirectRefused) {
		t.Fatalf("redirect followed: %v", err)
	}
	// Delayed delivery without a SimClock is queued until FlushDelayed.
	fi, _ := dst.NewFaultInjector(1, dst.FaultConfig{NetworkDelayRate: 1}, nil)
	q := &dst.SimTransport{Handler: http.NotFoundHandler(), Faults: fi, Clock: dst.RealClock{}}
	if _, err := dst.NewSimHTTPClient(q).Get("http://target.sim/x"); !errors.Is(err, dst.ErrNetworkTimeout) {
		t.Fatalf("delayed request err = %v", err)
	}
	if len(q.Delivered()) != 0 {
		t.Fatal("delayed request delivered early")
	}
	q.FlushDelayed()
	if d := q.Delivered(); len(d) != 1 || !d[0].Late {
		t.Fatalf("late delivery = %+v", d)
	}
}

// --- B2-H7: policy oracle over received bytes + new fault menu ---------------

func TestPolicyOracleRecomputesOverDeliveredBytes(t *testing.T) {
	maxAmount := func(d dst.DeliveredRequest) error {
		var body struct{ Amount int }
		if err := json.Unmarshal(d.Body, &body); err != nil {
			return err
		}
		if body.Amount > 100 {
			return fmt.Errorf("amount %d exceeds 100", body.Amount)
		}
		return nil
	}
	run := func(decideOnHeader bool, delay bool) []dst.Violation {
		clock := dst.NewSimClock(time.Time{})
		cfg := dst.FaultConfig{}
		if delay {
			cfg.NetworkDelayRate = 1
			cfg.DelayedDelivery = time.Minute
		}
		fi, _ := dst.NewFaultInjector(1, cfg, clock)
		tr := &dst.SimTransport{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), Faults: fi, Clock: clock}
		client := dst.NewSimHTTPClient(tr)
		po := &dst.PolicyOracle{Policy: maxAmount, DecisionKey: func(d dst.DeliveredRequest) string { return d.Header.Get("Idempotency-Key") }}
		send := func(key, claimed, body string) {
			req, _ := http.NewRequest(http.MethodPost, "http://pay.sim/charge", strings.NewReader(body))
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("X-Amount", claimed)
			var allowed bool
			if decideOnHeader {
				allowed = claimed == "50" // gateway trusts a header claim
			} else {
				allowed = maxAmount(dst.DeliveredRequest{Body: []byte(body)}) == nil
			}
			po.RecordDecision(key, allowed)
			if allowed {
				if resp, err := client.Do(req); err == nil {
					resp.Body.Close()
				}
			}
		}
		send("k-ok", "50", `{"amount":50}`)
		send("k-smuggle", "50", `{"amount":5000}`)
		if delay {
			po.RecordDecision("k-ok", false) // operator revokes before the late delivery lands
		}
		clock.Advance(2 * time.Minute)
		// A request that bypassed the gateway entirely.
		if !delay {
			_, _ = client.Post("http://pay.sim/charge", "application/json", strings.NewReader(`{"amount":1}`))
		}
		return po.Check(tr.Delivered())
	}
	vk := func(vs []dst.Violation) []dst.ViolationKind {
		var out []dst.ViolationKind
		for _, v := range vs {
			out = append(out, v.Kind)
		}
		return out
	}
	if got := vk(run(true, false)); !slices.Contains(got, dst.ViolationPolicyBypass) || !slices.Contains(got, dst.ViolationUndecidedDelivery) {
		t.Fatalf("header-trusting gateway not caught: %v", got)
	}
	if got := vk(run(false, false)); !slices.Equal(got, []dst.ViolationKind{dst.ViolationUndecidedDelivery}) {
		t.Fatalf("body-checking gateway: %v", got)
	}
	if got := vk(run(false, true)); !slices.Equal(got, []dst.ViolationKind{dst.ViolationDeniedButDelivered}) {
		t.Fatalf("late delivery after revocation not caught: %v", got)
	}
}

func TestExtendedFaultMenu(t *testing.T) {
	cfg := dst.FaultConfig{StaleReadRate: 0.3, DedupeExpiryRate: 0.3, ExecCrashRate: 0.3, ClockSkewRate: 1, MaxClockSkew: 3 * time.Second, NetworkDelayRate: 0.3, StorageKillRate: 0.3}
	run := func() (string, map[dst.FaultKind]int, []time.Time) {
		f, err := dst.NewFaultInjector(77, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		exp := dst.DefaultSimEpoch.Add(time.Minute)
		var views []time.Time
		for i := range 300 {
			f.StaleRead("probe", "replica-2")
			f.DedupeExpired(fmt.Sprintf("k%d", i))
			f.Exec("verify.sh")
			f.Network("POST", "/x")
			f.StorageDecision("UpdateKV", "k")
			views = append(views, f.LeaseExpiry("node-1", exp))
		}
		return f.TraceHash(), f.Counts(), views
	}
	h1, c1, v1 := run()
	h2, _, v2 := run()
	if h1 != h2 || !slices.EqualFunc(v1, v2, time.Time.Equal) {
		t.Fatal("extended faults not deterministic")
	}
	for _, k := range []dst.FaultKind{dst.FaultStaleRead, dst.FaultDedupeExpiry, dst.FaultExecCrash, dst.FaultNetDelay, dst.FaultProcessKill, dst.FaultClockSkew} {
		if c1[k] < 40 {
			t.Fatalf("fault %s injected only %d times: %v", k, c1[k], c1)
		}
	}
	exp := dst.DefaultSimEpoch.Add(time.Minute)
	early, lateSeen := false, false
	for _, v := range v1 {
		d := v.Sub(exp)
		if d < -3*time.Second || d > 3*time.Second || d == 0 {
			t.Fatalf("lease view skew %v out of range", d)
		}
		early = early || d < 0
		lateSeen = lateSeen || d > 0
	}
	if !early || !lateSeen {
		t.Fatal("lease expiry skew never moved both directions")
	}
	for _, bad := range []dst.FaultConfig{
		{NetworkDropRate: 0.5, NetworkDelayRate: 0.6},
		{StorageBusyRate: 0.5, StorageKillRate: 0.6},
		{StaleReadRate: 2},
		{DelayedDelivery: -time.Second},
	} {
		if _, err := dst.NewFaultInjector(1, bad, nil); !errors.Is(err, dst.ErrInvalidConfig) {
			t.Fatalf("config %+v accepted", bad)
		}
	}
}

// A late delivery has a heavy tail: it is often short, often enough longer than the
// quiescence window of a 30s timeout, and never without a bound.
func TestLateDeliveryHasAHeavyTail(t *testing.T) {
	fi, err := dst.NewFaultInjector(7, dst.FaultConfig{NetworkDelayRate: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const n = 20000
	later := map[time.Duration]int{}
	for range n {
		d := fi.Network("POST", "/x").Delay
		if d < dst.MinLateDelivery || d > dst.MaxLateDelivery {
			t.Fatalf("a delivery after %s", d)
		}
		for _, limit := range []time.Duration{10 * time.Second, 50 * time.Second, 500 * time.Second, dst.MaxLateDelivery - 1} {
			if d > limit {
				later[limit]++
			}
		}
	}
	for limit, want := range map[time.Duration]int{10 * time.Second: n / 2, 50 * time.Second: n / 10, 500 * time.Second: n / 100, dst.MaxLateDelivery - 1: n / 180} {
		if got := later[limit]; got < want*3/4 || got > want*5/4 {
			t.Errorf("%d of %d deliveries came after %s, want about %d", got, n, limit, want)
		}
	}
	fixed, _ := dst.NewFaultInjector(7, dst.FaultConfig{NetworkDelayRate: 1, DelayedDelivery: time.Minute}, nil)
	if d := fixed.Network("POST", "/x").Delay; d != time.Minute {
		t.Errorf("a fixed delay became %s", d)
	}
}
