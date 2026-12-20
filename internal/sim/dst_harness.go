package sim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	oracle := dst.NewEffectOracle()

	targetHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/v1/charges" || r.URL.Path == "/v1/wire"):
			key := r.Header.Get("Idempotency-Key")
			targetMu.Lock()
			applied[key]++
			count := applied[key]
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
			if c > 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"committed"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	faultCfg := dst.FaultConfig{
		NetworkDropRate:    0.10,
		NetworkTimeoutRate: 0.08,
		Network5xxRate:     0.05,
	}
	env, err := dst.NewEnv(seed, faultCfg, targetHandler, nil)
	if err != nil {
		return nil, fmt.Errorf("dst.NewEnv: %w", err)
	}

	openSQLite := func() (*store.Store, error) {
		return store.Open(dir)
	}
	rawStore, err := openSQLite()
	if err != nil {
		return nil, err
	}
	defer func() {
		if rawStore != nil {
			_ = rawStore.Close()
		}
	}()

	const targetBase = "http://dst-target.internal"
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{},
		Targets: map[string]config.TargetConfig{
			"pay": {
				BaseURL: targetBase,
				Effect:  "compensatable",
				Reconcile: &config.ReconcileConfig{
					Driver:          "http",
					URL:             targetBase + "/v1/status/{{.idempotency_key}}",
					CommittedStatus: []int{200},
					AbsentStatus:    []int{404},
				},
			},
			"wire": {
				BaseURL: targetBase,
				Effect:  "pivot",
				Reconcile: &config.ReconcileConfig{
					Driver:          "http",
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
		Timeout:         2 * time.Second,
		Client:          env.HTTP,
	}

	restartNum := 0
	var fb *dst.FaultyBackend
	var srv *server.Server
	buildServer := func() {
		restartNum++
		fb = dst.NewFaultyBackend(rawStore, env.Faults)
		srv = server.New(server.Options{
			Config:     cfg,
			Store:      fb,
			Identity:   env.Identity,
			Version:    "0.6.0-dst",
			HTTPClient: env.HTTP,
			OwnerID:    fmt.Sprintf("dst-owner-%d", restartNum),
			Now:        env.Clock.Now,
			NewRunID: func() string {
				return fmt.Sprintf("run_%016x", env.RNG.Uint64())
			},
			Drivers: map[string]reconcile.Driver{
				"pay":  probeDriver,
				"wire": probeDriver,
			},
		})
	}
	buildServer()

	rep := &DSTReport{
		Seed:  seed,
		Steps: steps,
	}
	traceHash := sha256.New()
	observed := make(map[string]dstObservedRun)
	var knownKeys []string
	keyTarget := make(map[string]string)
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
				code, _ = doHTTP(http.MethodPost, "/proxy/wire/v1/wire", key, []byte(fmt.Sprintf(`{"amount":%d}`, 10+nextKeyIdx)))
			} else {
				opName = "submit_pay"
				keyTarget[key] = "pay"
				code, _ = doHTTP(http.MethodPost, "/proxy/pay/v1/charges", key, []byte(fmt.Sprintf(`{"amount":%d}`, 10+nextKeyIdx)))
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
			code, _ = doHTTP(http.MethodPost, path, key, []byte(`{"amount":10}`))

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
	for _, r := range runs {
		b, bErr := eng.BuildProof(ctx, r.ID)
		if bErr != nil {
			rep.Violations = append(rep.Violations, fmt.Sprintf("build proof key=%s: %v", r.IdempotencyKey, bErr))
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

	rep.TraceHash = hex.EncodeToString(traceHash.Sum(nil))
	return rep, nil
}
