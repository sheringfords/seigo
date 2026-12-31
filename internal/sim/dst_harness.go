package sim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

// DSTOptions configures RFC-005 Deterministic Simulation Testing of the real
// compiled Seigo kernel (server, engine, reconcile, store, guard, tx).
type DSTOptions struct {
	Seed  uint64
	Steps int
	// Faults overrides the default network-only fault mix (T15 adds storage
	// busy/crash, SIGKILL before/after a durable op, and lost acks).
	Faults *dst.FaultConfig
	// AllowFaults, when non-nil, restricts injection to these decision
	// sequence numbers (used to replay a subset and to shrink).
	AllowFaults []uint64
	// HealRounds > 0 adds a heal phase after the schedule: every fault stops,
	// connectivity is restored, and each round advances the logical clock,
	// runs recovery and probes uncertain runs. Afterwards every run must be
	// terminal or in an explicit state: UNCERTAIN, AWAITING_APPROVAL, or
	// RETRYABLE_CONFLICT (never dispatched; the key may be safely reclaimed).
	HealRounds int
	// Mutant deliberately removes one guard, to prove the oracle fails:
	// "probe_always_absent" replaces the reconciliation driver with one that
	// reports CONFIRMED_ABSENT without looking (retry without evidence, I2).
	// "trusts_errors" declares atomic_errors for a target that is not atomic
	// (Faults.TargetFailureRate), so an error counts as "nothing was done".
	Mutant string
	// TargetKnowsKeys lets the target apply a key only once, whatever arrives.
	TargetKnowsKeys bool
	// HoldAbsent leaves out allow_timed_absent_retry, as a target without that key
	// in its configuration does.
	HoldAbsent bool
	// ProbePack asks the target through a probe pack instead of the http driver, at
	// a list of operations whose answers dst.ProbeTransport spoils at
	// Faults.ProbeLieRate, and holds every verdict against what the target did
	// (SoundDisposition of spec/SeigoKernel.tla). The mutant "status_probe" asks
	// the same list with the http driver, which believes a 404.
	ProbePack bool
	// Unsynced keeps the database out of the syncs to the disk
	// (store.OpenTestCopy): a killed process loses nothing by it, only a killed
	// operating system does. It works only in a test binary.
	Unsynced bool
	// Changes, if set, receives every committed change of a run and every effect at
	// the target (store.WatchRuns). It works only in a test binary.
	Changes *[]store.RunChange
}

// DSTReport summarizes one deterministic real-kernel simulation run.
type DSTReport struct {
	Seed       uint64
	Steps      int
	TraceHash  string
	Applied    int
	Restarts   int
	DBReopens  int
	Probes     int
	Approvals  int
	Violations []string
	// Faults lists the decision sequence numbers that injected a fault;
	// FaultTraceHash identifies the full fault history bit for bit.
	Faults         []uint64
	FaultTraceHash string
	// Unsettled lists runs still in a non-explicit state after healing.
	Unsettled   []string
	FinalStates map[string]int
	// Findings are tolerated anomalies the oracle reports but does not fail.
	Findings []string
	// Verdicts counts what the probe pack said, and ProbeLies the spoiled answers.
	Verdicts  map[reconcile.Verdict]int
	ProbeLies map[string]int
	// TargetFailures counts the bad answers to writes that were applied.
	TargetFailures map[string]int
	// Late counts the requests that landed after their caller gave up.
	Late int
}

func (r *DSTReport) OK() bool { return len(r.Violations) == 0 }

func (r *DSTReport) FormatTable() string {
	var b strings.Builder
	status := "PASS"
	if !r.OK() {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "SEIGO RFC-005 DETERMINISTIC KERNEL SIMULATION [%s]\n", status)
	fmt.Fprintf(&b, "====================================================================\n")
	fmt.Fprintf(&b, "Seed:        %d\n", r.Seed)
	fmt.Fprintf(&b, "Steps:       %d\n", r.Steps)
	fmt.Fprintf(&b, "TraceHash:   %s\n", r.TraceHash)
	fmt.Fprintf(&b, "Applied:     %d\n", r.Applied)
	fmt.Fprintf(&b, "Restarts:    %d\n", r.Restarts)
	fmt.Fprintf(&b, "DBReopens:   %d\n", r.DBReopens)
	fmt.Fprintf(&b, "Probes:      %d\n", r.Probes)
	fmt.Fprintf(&b, "Approvals:   %d\n", r.Approvals)
	fmt.Fprintf(&b, "Violations:  %d\n", len(r.Violations))
	if !r.OK() {
		for _, v := range r.Violations {
			fmt.Fprintf(&b, "  - %s\n", v)
		}
		fmt.Fprintf(&b, "Replay:      go run ./cmd/seigo-sim --dst --seed %d --steps %d\n", r.Seed, r.Steps)
	}
	fmt.Fprintf(&b, "====================================================================\n")
	return b.String()
}

type dstObservedRun struct {
	state       string
	disposition string
	generation  int64
}

func isReachableTransition(from, to string) bool {
	if from == to {
		return true
	}
	if store.IsLegalTransition(from, to) {
		return true
	}
	visited := map[string]bool{from: true}
	queue := []string{from}
	all := store.AllRunStates()
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, next := range all {
			if visited[next] {
				continue
			}
			if store.IsLegalTransition(curr, next) {
				if next == to {
					return true
				}
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false
}

// RunDST drives the real compiled Seigo server, engine, reconcile driver, guard
// kernel, and SQLite store through a seeded deterministic schedule under
// dst.SimClock, dst.SimRNG, dst.SimTransport, and dst.FaultyBackend.
func RunDST(ctx context.Context, opts DSTOptions) (*DSTReport, error) {
	steps := opts.Steps
	if steps <= 0 {
		steps = 100
	}
	seed := opts.Seed
	if seed == 0 {
		seed = uint64(DefaultSeed)
	}

	dir, err := os.MkdirTemp("", "seigo-dst-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// Deterministic in-memory target model (ground truth applied[key]).
	var targetMu sync.Mutex
	applied := make(map[string]int)
	appliedAt := make(map[string]time.Time)
	clock := time.Now // that of the simulation, once there is one
	oracle := dst.NewEffectOracle()
	landed := func(string) error { return nil } // notes an effect, before the answer
	var noteErr error
	var falseProbe func(key string) bool

	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/v1/charges" || r.URL.Path == "/v1/wire"):
			key := r.Header.Get("Idempotency-Key")
			targetMu.Lock()
			if opts.TargetKnowsKeys && applied[key] > 0 {
				targetMu.Unlock()
				_, _ = fmt.Fprintf(w, `{"ok":true,"key":%q,"count":1}`, key)
				return
			}
			applied[key]++
			appliedAt[key] = clock()
			count := applied[key]
			noteErr = errors.Join(noteErr, landed(key))
			targetMu.Unlock()
			oracle.RecordEffect(dst.Effect{
				IdempotencyKey: key,
				Value:          r.URL.Path,
			})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"ok":true,"key":%q,"count":%d}`, key, count)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/status/"):
			key := strings.TrimPrefix(r.URL.Path, "/v1/status/")
			targetMu.Lock()
			c := applied[key]
			targetMu.Unlock()
			if opts.Faults != nil && opts.Faults.FalseProbeRate > 0 && falseProbe(key) {
				c = 1 - min(c, 1)
			}
			if c > 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"committed"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/operations":
			key := r.URL.Query().Get("reference")
			list := []map[string]any{}
			targetMu.Lock()
			if applied[key] > 0 {
				list = append(list, map[string]any{"reference": key, "status": "succeeded", "created_at": appliedAt[key].UTC().Format(time.RFC3339Nano)})
			}
			targetMu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": list, "has_more": false})
		case r.URL.Path == "/nothing-here": // where a redirect of dst.ProbeTransport leads
			_, _ = w.Write([]byte(`{"data":[],"has_more":false}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	faultCfg := dst.FaultConfig{
		NetworkDropRate:    0.10,
		NetworkTimeoutRate: 0.08,
		Network5xxRate:     0.05,
	}
	if opts.Faults != nil {
		faultCfg = *opts.Faults
	}
	env, err := dst.NewEnv(seed, faultCfg, targetHandler, nil)
	if err != nil {
		return nil, fmt.Errorf("dst.NewEnv: %w", err)
	}
	clock = env.Clock.Now
	falseProbe = func(key string) bool { return env.Faults.FalseProbe("GET", key) }
	if opts.AllowFaults != nil {
		env.Faults.AllowOnly(opts.AllowFaults...)
	}

	openSQLite := func() (*store.Store, error) {
		return store.Open(dir)
	}
	first := openSQLite
	if opts.Unsynced {
		first = func() (*store.Store, error) { return store.OpenTestCopy(dir) }
		openSQLite = func() (*store.Store, error) { return store.ReopenTestCopy(dir) }
	}
	rawStore, err := first()
	if err != nil {
		return nil, err
	}
	defer func() {
		if rawStore != nil {
			_ = rawStore.Close()
		}
	}()

	if opts.Changes != nil {
		if err := store.WatchRuns(ctx, rawStore); err != nil {
			return nil, err
		}
		landed = func(key string) error { return store.NoteEffect(ctx, rawStore, key) }
	}

	const targetBase = "http://dst-target.internal"
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{},
		Targets: map[string]config.TargetConfig{
			"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: targetBase,
				Effect:  "compensatable",
				// The oracle has to see absent retries to judge them.
				AllowTimedAbsentRetry: !opts.HoldAbsent,
				Reconcile: &config.ReconcileConfig{
					Driver:    "http",
					JSONField: "status", JSONEquals: "committed",
					URL:             targetBase + "/v1/status/{{.idempotency_key}}",
					CommittedStatus: []int{200},
					AbsentStatus:    []int{404},
				},
			},
			"wire": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: targetBase,
				Effect:  "pivot",
				Reconcile: &config.ReconcileConfig{
					Driver:    "http",
					JSONField: "status", JSONEquals: "committed",
					URL:             targetBase + "/v1/status/{{.idempotency_key}}",
					CommittedStatus: []int{200},
					AbsentStatus:    []int{404},
				},
			},
		},
	}

	probeDriver := &reconcile.HTTPDriver{
		URL:             targetBase + "/v1/status/{{.idempotency_key}}",
		CommittedStatus: []int{200},
		AbsentStatus:    []int{404},
		JSONField:       "status",
		JSONEquals:      "committed",
		Timeout:         2 * time.Second,
		Client:          env.HTTP,
	}

	rep := &DSTReport{
		Seed:  seed,
		Steps: steps,
	}
	toTarget := env.HTTP
	var failing *dst.TargetTransport
	if faultCfg.TargetFailureRate > 0 {
		failing = &dst.TargetTransport{Next: env.Transport, Faults: env.Faults}
		toTarget = &http.Client{Transport: failing, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	var driver reconcile.Driver = probeDriver
	var spoiled *dst.ProbeTransport
	if opts.ProbePack {
		spoiled = &dst.ProbeTransport{Next: env.Transport, Faults: env.Faults, Oversize: simPackBody + 1}
		inner, err := simPackDriver(&http.Client{Transport: spoiled}, opts.Mutant)
		if err != nil {
			return nil, err
		}
		rep.Verdicts = map[reconcile.Verdict]int{}
		driver = soundDriver{Driver: inner, seen: func(req reconcile.ProbeRequest, v reconcile.Verdict) {
			rep.Verdicts[v]++
			targetMu.Lock()
			defer targetMu.Unlock()
			if n := applied[req.IdempotencyKey]; v == reconcile.VerdictConfirmedAbsent && n > 0 || v == reconcile.VerdictConfirmedCommitted && n == 0 {
				rep.Violations = append(rep.Violations, fmt.Sprintf("sound_disposition: the probe said %s for key %s, which the target applied %d times", v, req.IdempotencyKey, n))
			}
		}}
	}
	switch opts.Mutant {
	case "":
	case "status_probe":
		if !opts.ProbePack {
			return nil, errors.New("the mutant status_probe needs ProbePack")
		}
	case "probe_always_absent":
		driver = absentDriver{}
	case "trusts_errors":
		for name, target := range cfg.Targets {
			target.AtomicErrors = true
			cfg.Targets[name] = target
		}
	default:
		return nil, fmt.Errorf("unknown mutant %q", opts.Mutant)
	}

	restartNum := 0
	var fb *dst.FaultyBackend
	var srv *server.Server
	buildServer := func() {
		restartNum++
		fb = dst.NewFaultyBackend(rawStore, env.Faults)
		srv = server.New(server.Options{InsecureLocalDev: true,
			Config:     cfg,
			Store:      fb,
			Identity:   env.Identity,
			Version:    "0.6.0-dst",
			HTTPClient: toTarget,
			OwnerID:    fmt.Sprintf("dst-owner-%d", restartNum),
			Now:        env.Clock.Now,
			NewRunID: func() string {
				return fmt.Sprintf("run_%016x", env.RNG.Uint64())
			},
			Drivers: map[string]reconcile.Driver{
				"pay":  driver,
				"wire": driver,
			},
		})
	}
	buildServer()

	traceHash := sha256.New()
	observed := make(map[string]dstObservedRun)
	var knownKeys []string
	keyTarget := make(map[string]string)
	keyBody := make(map[string][]byte)
	nextKeyIdx := 0

	doHTTP := func(method, path, key string, body []byte) (int, map[string]any) {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			req.Header.Set("X-Seigo-Key", key)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	checkInvariants := func(step int) {
		runs, lErr := rawStore.ListRuns(ctx, 500)
		if lErr != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("step %d: ListRuns failed: %v", step, lErr))
			return
		}
		sort.Slice(runs, func(i, j int) bool { return runs[i].IdempotencyKey < runs[j].IdempotencyKey })
		for _, r := range runs {
			if err := store.CheckRunInvariants(r); err != nil {
				rep.Violations = append(rep.Violations, fmt.Sprintf("step %d: run invariant violated run=%s: %v", step, r.ID, err))
			}
			prev, seen := observed[r.ID]
			if seen {
				if r.State != prev.state {
					if !isReachableTransition(prev.state, r.State) {
						rep.Violations = append(rep.Violations, fmt.Sprintf("step %d: illegal transition path run=%s %s->%s", step, r.ID, prev.state, r.State))
					}
				}
				if store.IsTerminal(prev.state) && (r.State != prev.state || r.ReconciliationDisposition != prev.disposition) {
					rep.Violations = append(rep.Violations, fmt.Sprintf("step %d: terminal immutability violated run=%s (%s/%s -> %s/%s)", step, r.ID, prev.state, prev.disposition, r.State, r.ReconciliationDisposition))
				}
				if r.DispatchGeneration < prev.generation {
					rep.Violations = append(rep.Violations, fmt.Sprintf("step %d: non-monotonic dispatch_generation run=%s (%d -> %d)", step, r.ID, prev.generation, r.DispatchGeneration))
				}
			}
			observed[r.ID] = dstObservedRun{
				state:       r.State,
				disposition: r.ReconciliationDisposition,
				generation:  r.DispatchGeneration,
			}
		}
	}

	for step := 1; step <= steps; step++ {
		roll := env.RNG.Intn(100)
		var opName, key string
		var code int

		switch {
		case roll < 35 || len(knownKeys) == 0:
			// Submit a fresh mutating call (compensatable or pivot).
			nextKeyIdx++
			key = fmt.Sprintf("dst-key-%04d", nextKeyIdx)
			oracle.ExpectAtMostOnce(key)
			if env.RNG.Intn(4) == 0 {
				opName = "submit_pivot"
				keyTarget[key] = "wire"
				keyBody[key] = []byte(fmt.Sprintf(`{"amount":%d}`, 10+nextKeyIdx))
				code, _ = doHTTP(http.MethodPost, "/proxy/wire/v1/wire", key, keyBody[key])
			} else {
				opName = "submit_pay"
				keyTarget[key] = "pay"
				keyBody[key] = []byte(fmt.Sprintf(`{"amount":%d}`, 10+nextKeyIdx))
				code, _ = doHTTP(http.MethodPost, "/proxy/pay/v1/charges", key, keyBody[key])
			}
			knownKeys = append(knownKeys, key)

		case roll < 60:
			// Duplicate-submit an existing key.
			opName = "dup_submit"
			key = knownKeys[env.RNG.Intn(len(knownKeys))]
			tgt := keyTarget[key]
			path := "/proxy/pay/v1/charges"
			if tgt == "wire" {
				path = "/proxy/wire/v1/wire"
			}
			// Same key and same payload: a genuine client retry. (Before
			// T15 the payload differed, so every duplicate was a 422
			// mismatch and the retry/reconcile path was never simulated.)
			code, _ = doHTTP(http.MethodPost, path, key, keyBody[key])

		case roll < 75:
			// Approve an AWAITING_APPROVAL run if one exists.
			opName = "approve"
			runs, _ := rawStore.ListRuns(ctx, 200)
			sort.Slice(runs, func(i, j int) bool { return runs[i].IdempotencyKey < runs[j].IdempotencyKey })
			for _, r := range runs {
				if r.State == engine.StateAwaitingApproval {
					key = r.IdempotencyKey
					code, _ = doHTTP(http.MethodPost, "/v1/runs/"+r.ID+"/approve", "", []byte(`{"actor":"dst-operator"}`))
					rep.Approvals++
					break
				}
			}

		case roll < 88:
			// Probe an UNCERTAIN run if one exists.
			opName = "probe"
			runs, _ := rawStore.ListRuns(ctx, 200)
			sort.Slice(runs, func(i, j int) bool { return runs[i].IdempotencyKey < runs[j].IdempotencyKey })
			for _, r := range runs {
				if r.State == engine.StateUncertain {
					key = r.IdempotencyKey
					code, _ = doHTTP(http.MethodPost, "/v1/runs/"+r.ID+"/probe", "", nil)
					rep.Probes++
					break
				}
			}

		case roll < 94:
			// Advance virtual clock.
			opName = "clock_advance"
			env.Clock.Advance(time.Duration(1+env.RNG.Intn(120)) * time.Second)

		case roll < 98:
			// Simulate SIGKILL via FaultyBackend.Kill() and boot fresh Server instance on same store.
			opName = "sigkill_restart"
			fb.Kill()
			buildServer()
			rep.Restarts++

		default:
			// Close and reopen SQLite database from disk.
			opName = "db_reopen"
			_ = rawStore.Close()
			rawStore, err = openSQLite()
			if err != nil {
				return nil, fmt.Errorf("step %d reopen sqlite: %w", step, err)
			}
			buildServer()
			rep.DBReopens++
		}

		// Record deterministic step tuple + latest signed event hash into traceHash (B4).
		var curState, lastEvHash string
		if key != "" {
			if rec, gErr := rawStore.GetRunByIdempotencyKey(ctx, key); gErr == nil {
				curState = rec.State
				if evs, eErr := rawStore.ListEvents(ctx, rec.ID); eErr == nil && len(evs) > 0 {
					lastEvHash = evs[len(evs)-1].EventHash
				}
			}
		}
		_, _ = fmt.Fprintf(traceHash, "%d|%s|%s|%d|%s|%s\n", step, opName, key, code, curState, lastEvHash)
		checkInvariants(step)
	}

	// Heal: stop all faults, restore connectivity, and give recovery a
	// bounded number of logical rounds.
	if opts.HealRounds > 0 {
		env.Faults.Quiesce()
		if fb.IsKilled() {
			buildServer()
		}
		leader, lErr := store.NewLeader(rawStore, "dst-heal", time.Hour)
		if lErr != nil {
			return nil, lErr
		}
		for round := 1; round <= opts.HealRounds; round++ {
			env.Clock.Advance(10 * time.Minute)
			lead, won, sErr := leader.TryAcquire(ctx)
			if sErr == nil && !won {
				sErr = store.ErrLeadershipLost
			}
			if sErr == nil {
				sErr = errors.Join(srv.Sweep(ctx, lead), leader.Release(ctx))
			}
			if sErr != nil {
				rep.Violations = append(rep.Violations, fmt.Sprintf("heal round %d: sweep failed with faults off: %v", round, sErr))
			}
			runs, _ := rawStore.ListRuns(ctx, 500)
			sort.Slice(runs, func(i, j int) bool { return runs[i].IdempotencyKey < runs[j].IdempotencyKey })
			for _, r := range runs {
				if r.State != engine.StateUncertain {
					continue
				}
				// Clients whose calls were in flight retry once connectivity
				// returns, with the same key and payload; then an operator
				// probe runs for anything still uncertain.
				if body, ok := keyBody[r.IdempotencyKey]; ok {
					path := "/proxy/pay/v1/charges"
					if keyTarget[r.IdempotencyKey] == "wire" {
						path = "/proxy/wire/v1/wire"
					}
					doHTTP(http.MethodPost, path, r.IdempotencyKey, body)
				}
				if cur, gErr := rawStore.GetRunByID(ctx, r.ID); gErr == nil && cur.State == engine.StateUncertain {
					doHTTP(http.MethodPost, "/v1/runs/"+r.ID+"/probe", "", nil)
				}
			}
			checkInvariants(steps + round)
		}
		runs, _ := rawStore.ListRuns(ctx, 500)
		rep.FinalStates = map[string]int{}
		for _, r := range runs {
			rep.FinalStates[r.State]++
			switch {
			case store.IsTerminal(r.State), r.State == engine.StateUncertain, r.State == engine.StateAwaitingApproval, r.State == engine.StateRetryableConflict:
			default:
				rep.Unsettled = append(rep.Unsettled, r.IdempotencyKey+"="+r.State)
			}
		}
		sort.Strings(rep.Unsettled)
		for _, u := range rep.Unsettled {
			rep.Violations = append(rep.Violations, "unsettled after heal: "+u)
		}
	}

	// Final oracle checks: EffectOracle (NoDoubleExecution) + Ed25519 proof chain integrity.
	targetMu.Lock()
	for _, c := range applied {
		rep.Applied += c
	}
	targetMu.Unlock()

	if oRep := oracle.Check(); !oRep.OK() {
		for _, v := range oRep.Violations {
			rep.Violations = append(rep.Violations, fmt.Sprintf("effect_oracle: %s (%s)", v.Kind, v.Detail))
		}
	}

	runs, err := rawStore.ListRuns(ctx, 500)
	if err != nil {
		return nil, err
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].IdempotencyKey < runs[j].IdempotencyKey })
	eng := engine.New(cfg, rawStore, env.Identity, dir)
	eng.Now = env.Clock.Now
	for _, r := range runs {
		b, bErr := eng.BuildProof(ctx, r.ID)
		if bErr != nil {
			// Admission commits the run row and its first signed event in one
			// transaction (store.CreateRunWithEventIfNotExists), so a run with
			// no audit record is a violation at every fault point.
			rep.Violations = append(rep.Violations, fmt.Sprintf("build proof key=%s state=%s: %v", r.IdempotencyKey, r.State, bErr))
			continue
		}
		if opts.ProbePack && r.State == store.StateReconciled {
			targetMu.Lock()
			n := applied[r.IdempotencyKey]
			targetMu.Unlock()
			if (r.ReconciliationDisposition == store.DispositionSucceeded) != (n > 0) {
				rep.Violations = append(rep.Violations, fmt.Sprintf("sound_disposition: key %s was reconciled as %s, and the target applied it %d times", r.IdempotencyKey, r.ReconciliationDisposition, n))
			}
		}
		// What a run says without a probe follows from the answer of the target alone.
		targetMu.Lock()
		n := applied[r.IdempotencyKey]
		targetMu.Unlock()
		if r.State == store.StateFailed && n > 0 || (r.State == store.StateReported || r.State == store.StateVerified) && n == 0 {
			rep.Violations = append(rep.Violations, fmt.Sprintf("honest_outcome: key %s is %s, and the target applied it %d times", r.IdempotencyKey, r.State, n))
		}
		if len(b.Events) == 0 || b.Events[0].EventType != proof.EventAdmitted {
			first := "none"
			if len(b.Events) > 0 {
				first = b.Events[0].EventType
			}
			rep.Violations = append(rep.Violations, fmt.Sprintf("run key=%s state=%s: first signed event is %s, want %s", r.IdempotencyKey, r.State, first, proof.EventAdmitted))
			continue
		}
		if len(b.Events) > 0 {
			ver, vErr := proof.VerifyBundle(*b)
			if vErr != nil || !ver.Valid {
				rep.Violations = append(rep.Violations, fmt.Sprintf("proof chain invalid for key=%s: err=%v ver=%+v", r.IdempotencyKey, vErr, ver))
			}
			for _, ev := range b.Events {
				_, _ = fmt.Fprintf(traceHash, "ev|%s|%s|%s\n", r.IdempotencyKey, ev.EventType, ev.EventHash)
			}
		}
	}

	if opts.Changes != nil {
		if *opts.Changes, err = store.RunChanges(ctx, rawStore); err == nil {
			err = noteErr
		}
		if err != nil {
			return nil, fmt.Errorf("the list of changes is not complete: %w", err)
		}
	}

	if failing != nil {
		rep.TargetFailures = failing.Told()
	}
	if spoiled != nil {
		rep.ProbeLies = spoiled.Told()
	}
	for _, d := range env.Transport.Delivered() {
		if d.Late {
			rep.Late++
		}
	}
	rep.TraceHash = hex.EncodeToString(traceHash.Sum(nil))
	rep.Faults = env.Faults.FaultSeqs()
	rep.FaultTraceHash = env.Faults.TraceHash()
	return rep, nil
}

// absentDriver is the "probe_always_absent" mutant: it claims the write did
// not land without consulting the target.
type absentDriver struct{}

func (absentDriver) Name() string { return "mutant-absent" }
func (absentDriver) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: reconcile.VerdictConfirmedAbsent, Driver: "mutant-absent", Reason: "mutant: did not look"}
}
