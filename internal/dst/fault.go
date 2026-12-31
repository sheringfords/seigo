package dst

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"sync"
	"time"
)

// FaultKind names one injected fault (or its absence).
type FaultKind string

const (
	FaultNone         FaultKind = "none"
	FaultNetDrop      FaultKind = "net_drop"      // request lost; caller sees a connection error
	FaultNetTimeout   FaultKind = "net_timeout"   // caller times out; the effect may or may not have happened
	FaultNet5xx       FaultKind = "net_5xx"       // server answers 500/502/503
	FaultStorageBusy  FaultKind = "storage_busy"  // SQLITE_BUSY / lock contention
	FaultStorageCrash FaultKind = "storage_crash" // process crash before the write is durable
	FaultClockSkew    FaultKind = "clock_skew"    // node clock jumps by ±MaxClockSkew
	// FaultNetDelay: the caller gives up (timeout) but the request is
	// delivered later, after Delay, possibly after the caller retried.
	FaultNetDelay FaultKind = "net_delayed_delivery"
	// FaultProcessKill: SIGKILL at a storage operation. Phase "before" kills
	// before the write is applied, "after" kills after it is durable but
	// before the caller learns of it. The instance is frozen: no further
	// operation, including cleanup/finalization, runs.
	FaultProcessKill FaultKind = "process_kill"
	// FaultStaleRead: a reconciliation probe is served by a stale replica.
	FaultStaleRead FaultKind = "stale_replica_read"
	// FaultProbeLie: the answer to a probe is spoiled; Phase names how (ProbeLies).
	FaultProbeLie FaultKind = "probe_lie"
	// FaultTargetFailure: the target applied a write, and its answer is an error or
	// cannot be read; Phase names how (TargetFailures).
	FaultTargetFailure FaultKind = "target_failure"
	// FaultFalseProbe: a probe gets an answer that is well formed and not true.
	FaultFalseProbe FaultKind = "false_probe"
	// FaultDedupeExpiry: the target has forgotten (expired) an idempotency key.
	FaultDedupeExpiry FaultKind = "dedupe_key_expired"
	// FaultExecCrash: a subprocess is killed (phase before/after its effect).
	FaultExecCrash FaultKind = "exec_crash"
)

// Kill / crash phases.
const (
	PhaseBefore = "before"
	PhaseAfter  = "after"
)

// Fault domains.
const (
	DomainNetwork = "network"
	DomainStorage = "storage"
	DomainClock   = "clock"
	DomainProbe   = "probe"
	DomainDedupe  = "dedupe"
	DomainTarget  = "target"
	DomainExec    = "exec"
)

// Injected fault errors.
var (
	ErrNetworkDrop    = errors.New("dst: injected network drop (connection reset)")
	ErrNetworkTimeout = errors.New("dst: injected network timeout")
	ErrSQLiteBusy     = errors.New("dst: injected SQLITE_BUSY (database is locked)")
	ErrStorageCrash   = errors.New("dst: injected storage crash before durable commit")
	ErrInvalidConfig  = errors.New("dst: invalid fault config")
	ErrReplayDiverged = errors.New("dst: replay diverged from recorded trace")
	ErrProcessKilled  = errors.New("dst: process killed (SIGKILL); instance frozen")
)

// FaultConfig sets per-decision fault probabilities. Rates within one domain
// must sum to at most 1.
type FaultConfig struct {
	NetworkDropRate    float64 `json:"network_drop_rate"`
	NetworkTimeoutRate float64 `json:"network_timeout_rate"`
	Network5xxRate     float64 `json:"network_5xx_rate"`
	StorageBusyRate    float64 `json:"storage_busy_rate"`
	StorageCrashRate   float64 `json:"storage_crash_rate"`
	ClockSkewRate      float64 `json:"clock_skew_rate"`
	NetworkDelayRate   float64 `json:"network_delay_rate"`
	StorageKillRate    float64 `json:"storage_kill_rate"`
	StaleReadRate      float64 `json:"stale_read_rate"`
	DedupeExpiryRate   float64 `json:"dedupe_expiry_rate"`
	ExecCrashRate      float64 `json:"exec_crash_rate"`
	ProbeLieRate       float64 `json:"probe_lie_rate"`
	TargetFailureRate  float64 `json:"target_failure_rate"`
	FalseProbeRate     float64 `json:"false_probe_rate"`
	// DelayedDelivery is how late every FaultNetDelay request lands. 0 takes a
	// delay from a distribution with a heavy tail for each one (lateDelivery).
	DelayedDelivery time.Duration `json:"delayed_delivery"`
	// MaxClockSkew bounds the magnitude of an injected skew (default 5s).
	MaxClockSkew time.Duration `json:"max_clock_skew"`
	// TimeoutDelay is the simulated time a timed-out caller waits (default 30s).
	TimeoutDelay time.Duration `json:"timeout_delay"`
	// MaxFaults caps the number of injected faults per run (0 = unlimited).
	MaxFaults int `json:"max_faults"`
}

// Bounds of a late delivery. TCP sends a lost segment again after a time that
// doubles, up to a limit that RFC 6298 allows to be 60 seconds or more, and Linux
// gives up only after about 15 minutes.
const (
	MinLateDelivery = 5 * time.Second
	MaxLateDelivery = 15 * time.Minute
)

// lateDelivery maps a uniform draw to a delay with a heavy tail (Pareto, shape 1):
// one delivery in k comes later than k times MinLateDelivery, up to MaxLateDelivery.
// It is integer arithmetic, so a seed gives the same delay on every machine.
func lateDelivery(draw uint64) time.Duration {
	u := draw>>11 + 1 // 1 to 2^53
	hi, lo := bits.Mul64(uint64(MinLateDelivery), rollScale)
	if hi >= u {
		return MaxLateDelivery
	}
	d, _ := bits.Div64(hi, lo, u)
	return time.Duration(min(d, uint64(MaxLateDelivery)))
}

// WirelessProfile is the network of a client that moves between Wi-Fi and 5G. Most
// faults leave the outcome open, and a request can land long after its caller gave
// up, also after the quiescence window.
func WirelessProfile() FaultConfig {
	return FaultConfig{NetworkDropRate: 0.05, NetworkTimeoutRate: 0.05, Network5xxRate: 0.02, NetworkDelayRate: 0.40}
}

// Validate checks rates and bounds.
func (c FaultConfig) Validate() error {
	rates := map[string]float64{
		"network_drop_rate": c.NetworkDropRate, "network_timeout_rate": c.NetworkTimeoutRate,
		"network_5xx_rate": c.Network5xxRate, "storage_busy_rate": c.StorageBusyRate,
		"storage_crash_rate": c.StorageCrashRate, "clock_skew_rate": c.ClockSkewRate,
		"network_delay_rate": c.NetworkDelayRate, "storage_kill_rate": c.StorageKillRate,
		"stale_read_rate": c.StaleReadRate, "dedupe_expiry_rate": c.DedupeExpiryRate,
		"exec_crash_rate": c.ExecCrashRate, "probe_lie_rate": c.ProbeLieRate,
		"target_failure_rate": c.TargetFailureRate, "false_probe_rate": c.FalseProbeRate,
	}
	for name, r := range rates {
		if math.IsNaN(r) || r < 0 || r > 1 {
			return fmt.Errorf("%w: %s=%v must be within [0,1]", ErrInvalidConfig, name, r)
		}
	}
	if s := c.NetworkDropRate + c.NetworkTimeoutRate + c.Network5xxRate + c.NetworkDelayRate; s > 1 {
		return fmt.Errorf("%w: network rates sum to %v > 1", ErrInvalidConfig, s)
	}
	if s := c.StorageBusyRate + c.StorageCrashRate + c.StorageKillRate; s > 1 {
		return fmt.Errorf("%w: storage rates sum to %v > 1", ErrInvalidConfig, s)
	}
	if c.MaxClockSkew < 0 || c.TimeoutDelay < 0 || c.DelayedDelivery < 0 || c.MaxFaults < 0 {
		return fmt.Errorf("%w: durations and max_faults must be non-negative", ErrInvalidConfig)
	}
	return nil
}

// FaultEvent is one recorded fault decision. The full sequence of events is
// the run's fault trace; it is sufficient to replay the run (NewReplayInjector)
// and to shrink a failing run (Shrink).
type FaultEvent struct {
	Seq        uint64        `json:"seq"`
	Domain     string        `json:"domain"`
	Op         string        `json:"op"`
	Target     string        `json:"target"`
	Kind       FaultKind     `json:"kind"`
	Status     int           `json:"status,omitempty"`
	Skew       time.Duration `json:"skew_ns,omitempty"`
	Delay      time.Duration `json:"delay_ns,omitempty"`
	Phase      string        `json:"phase,omitempty"`
	AtUnixNano int64         `json:"at_unix_nano"`
	Suppressed bool          `json:"suppressed,omitempty"`
}

// Injected reports whether the event is an actual (non-suppressed) fault.
func (e FaultEvent) Injected() bool { return e.Kind != FaultNone }

// NetworkFault is the injector's decision for one network call.
type NetworkFault struct {
	Seq    uint64
	Kind   FaultKind
	Status int           // HTTP status for FaultNet5xx
	Delay  time.Duration // caller wait (timeout) or late-delivery delay (delayed)
}

// Delivered reports whether the request reaches the server now.
func (n NetworkFault) Delivered() bool { return n.Kind == FaultNone || n.Kind == FaultNetTimeout }

// Err returns the transport error the caller should observe (nil for none
// and for 5xx, which is a delivered response).
func (n NetworkFault) Err() error {
	switch n.Kind {
	case FaultNetDrop:
		return ErrNetworkDrop
	case FaultNetTimeout, FaultNetDelay:
		return ErrNetworkTimeout
	}
	return nil
}

// probability scale: decisions compare 53-bit integer rolls against integer
// thresholds so results never depend on floating-point evaluation order.
const rollScale = 1 << 53

func threshold(rate float64) uint64 { return uint64(rate * rollScale) }

// FaultInjector makes deterministic fault decisions from a seed. Every
// decision consumes exactly two RNG draws whatever its outcome, so
// suppressing a fault (for shrinking) or exhausting MaxFaults never shifts
// later decisions.
type FaultInjector struct {
	mu         sync.Mutex
	cfg        FaultConfig
	seed       uint64
	rng        *SimRNG
	clock      Clock
	seq        uint64
	injected   int
	trace      []FaultEvent
	suppressed map[uint64]bool
	allowOnly  map[uint64]bool
	replay     []FaultEvent
	diverged   error
	quiesced   bool

	netDrop, netTimeout, net5xx, netDelay uint64
	stBusy, stCrash, stKill               uint64
	skew, stale, dedupe, execCrash, lie   uint64
	targetFails, falseProbe               uint64
}

// NewFaultInjector returns an injector seeded with seed. clock (may be nil)
// timestamps trace events.
func NewFaultInjector(seed uint64, cfg FaultConfig, clock Clock) (*FaultInjector, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.MaxClockSkew == 0 {
		cfg.MaxClockSkew = 5 * time.Second
	}
	if cfg.TimeoutDelay == 0 {
		cfg.TimeoutDelay = 30 * time.Second
	}
	f := &FaultInjector{
		cfg:        cfg,
		seed:       seed,
		rng:        NewSimRNG(seed).Fork("dst.faults"),
		clock:      clock,
		suppressed: make(map[uint64]bool),
	}
	f.netDrop = threshold(cfg.NetworkDropRate)
	f.netTimeout = f.netDrop + threshold(cfg.NetworkTimeoutRate)
	f.net5xx = f.netTimeout + threshold(cfg.Network5xxRate)
	f.netDelay = f.net5xx + threshold(cfg.NetworkDelayRate)
	f.stBusy = threshold(cfg.StorageBusyRate)
	f.stCrash = f.stBusy + threshold(cfg.StorageCrashRate)
	f.stKill = f.stCrash + threshold(cfg.StorageKillRate)
	f.skew = threshold(cfg.ClockSkewRate)
	f.stale = threshold(cfg.StaleReadRate)
	f.dedupe = threshold(cfg.DedupeExpiryRate)
	f.execCrash = threshold(cfg.ExecCrashRate)
	f.lie = threshold(cfg.ProbeLieRate)
	f.targetFails = threshold(cfg.TargetFailureRate)
	f.falseProbe = threshold(cfg.FalseProbeRate)
	return f, nil
}

// NewReplayInjector returns an injector that replays a recorded trace exactly:
// each decision returns the recorded outcome. If the program under test asks
// for a decision whose domain/op/target differs from the recording, or asks
// for more decisions than were recorded, it receives FaultNone and
// Divergence() reports ErrReplayDiverged.
func NewReplayInjector(trace []FaultEvent, clock Clock) *FaultInjector {
	return &FaultInjector{
		clock:      clock,
		replay:     slices.Clone(trace),
		suppressed: make(map[uint64]bool),
	}
}

// Seed returns the injector's seed (0 for replay injectors).
func (f *FaultInjector) Seed() uint64 { return f.seed }

// Suppress turns the decisions with the given sequence numbers into FaultNone
// (recorded with Suppressed=true). Call it before the run starts.
func (f *FaultInjector) Suppress(seqs ...uint64) *FaultInjector {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range seqs {
		f.suppressed[s] = true
	}
	return f
}

// AllowOnly restricts fault injection to the decisions with the given
// sequence numbers; every other fault is suppressed. Shrink uses it so a
// reduced run can only fault where the candidate set allows. Call it before
// the run starts.
func (f *FaultInjector) AllowOnly(seqs ...uint64) *FaultInjector {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowOnly = make(map[uint64]bool, len(seqs))
	for _, s := range seqs {
		f.allowOnly[s] = true
	}
	return f
}

// Quiesce stops all fault injection from now on (the "heal" phase: faults
// stop and connectivity is restored). Later decisions still consume their
// RNG draws and are recorded as suppressed, so traces stay aligned.
func (f *FaultInjector) Quiesce() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.quiesced = true
}

func (f *FaultInjector) nowLocked() int64 {
	if f.clock == nil {
		return 0
	}
	return f.clock.Now().UnixNano()
}

// decide records one decision. choose maps (roll, aux) to an outcome.
func (f *FaultInjector) decide(domain, op, target string, choose func(roll, aux uint64) FaultEvent) FaultEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	var ev FaultEvent
	if f.replay != nil {
		idx := int(f.seq - 1)
		if idx < len(f.replay) && f.replay[idx].Domain == domain && f.replay[idx].Op == op && f.replay[idx].Target == target {
			ev = f.replay[idx]
		} else {
			if f.diverged == nil {
				f.diverged = fmt.Errorf("%w at decision %d (%s %s %s)", ErrReplayDiverged, f.seq, domain, op, target)
			}
			ev = FaultEvent{Kind: FaultNone}
		}
	} else {
		roll := f.rng.Uint64() >> 11
		aux := f.rng.Uint64()
		ev = choose(roll, aux)
		if ev.Kind != FaultNone && f.cfg.MaxFaults > 0 && f.injected >= f.cfg.MaxFaults {
			ev = FaultEvent{Kind: FaultNone}
		}
		if ev.Kind != FaultNone && (f.quiesced || f.suppressed[f.seq] || (f.allowOnly != nil && !f.allowOnly[f.seq])) {
			ev = FaultEvent{Kind: FaultNone, Suppressed: true}
		}
	}
	ev.Seq, ev.Domain, ev.Op, ev.Target = f.seq, domain, op, target
	ev.AtUnixNano = f.nowLocked()
	if ev.Kind != FaultNone {
		f.injected++
	}
	f.trace = append(f.trace, ev)
	return ev
}

// Network decides the fate of one network call (op e.g. "POST", target e.g.
// a host or endpoint).
func (f *FaultInjector) Network(op, target string) NetworkFault {
	ev := f.decide(DomainNetwork, op, target, func(roll, aux uint64) FaultEvent {
		switch {
		case roll < f.netDrop:
			return FaultEvent{Kind: FaultNetDrop}
		case roll < f.netTimeout:
			return FaultEvent{Kind: FaultNetTimeout, Delay: f.cfg.TimeoutDelay}
		case roll < f.net5xx:
			return FaultEvent{Kind: FaultNet5xx, Status: []int{500, 502, 503}[aux%3]}
		case roll < f.netDelay:
			return FaultEvent{Kind: FaultNetDelay, Delay: cmp.Or(f.cfg.DelayedDelivery, lateDelivery(aux))}
		}
		return FaultEvent{Kind: FaultNone}
	})
	return NetworkFault{Seq: ev.Seq, Kind: ev.Kind, Status: ev.Status, Delay: ev.Delay}
}

// StorageFault is the injector's decision for one storage operation.
type StorageFault struct {
	Seq   uint64
	Kind  FaultKind
	Phase string // PhaseBefore / PhaseAfter for FaultProcessKill
}

// Err returns the error the storage caller observes.
func (s StorageFault) Err() error {
	switch s.Kind {
	case FaultStorageBusy:
		return ErrSQLiteBusy
	case FaultStorageCrash:
		return ErrStorageCrash
	case FaultProcessKill:
		return ErrProcessKilled
	}
	return nil
}

// StorageDecision decides the fate of one storage operation.
func (f *FaultInjector) StorageDecision(op, key string) StorageFault {
	ev := f.decide(DomainStorage, op, key, func(roll, aux uint64) FaultEvent {
		switch {
		case roll < f.stBusy:
			return FaultEvent{Kind: FaultStorageBusy}
		case roll < f.stCrash:
			return FaultEvent{Kind: FaultStorageCrash}
		case roll < f.stKill:
			return FaultEvent{Kind: FaultProcessKill, Phase: []string{PhaseBefore, PhaseAfter}[aux%2]}
		}
		return FaultEvent{Kind: FaultNone}
	})
	return StorageFault{Seq: ev.Seq, Kind: ev.Kind, Phase: ev.Phase}
}

// Storage decides the fate of one storage operation; it returns nil,
// ErrSQLiteBusy, ErrStorageCrash or ErrProcessKilled.
func (f *FaultInjector) Storage(op, key string) error { return f.StorageDecision(op, key).Err() }

// StaleRead decides whether a reconciliation probe of target is answered by
// a stale replica (one that has not yet seen recent writes).
func (f *FaultInjector) StaleRead(op, target string) bool {
	return f.decide(DomainProbe, op, target, func(roll, _ uint64) FaultEvent {
		if roll < f.stale {
			return FaultEvent{Kind: FaultStaleRead}
		}
		return FaultEvent{Kind: FaultNone}
	}).Kind == FaultStaleRead
}

// ProbeLie decides whether the answer to a probe is spoiled, and returns one of
// ProbeLies, or "" for an honest answer.
func (f *FaultInjector) ProbeLie(op, target string) string {
	return f.decide(DomainProbe, op, target, func(roll, aux uint64) FaultEvent {
		if roll < f.lie {
			return FaultEvent{Kind: FaultProbeLie, Phase: ProbeLies[aux%uint64(len(ProbeLies))]}
		}
		return FaultEvent{Kind: FaultNone}
	}).Phase
}

// TargetFailure decides how the target spoils its answer to a write that it applied, and
// returns one of TargetFailures, or "" for a good answer.
func (f *FaultInjector) TargetFailure(op, target string) string {
	return f.decide(DomainTarget, op, target, func(roll, aux uint64) FaultEvent {
		if roll < f.targetFails {
			return FaultEvent{Kind: FaultTargetFailure, Phase: TargetFailures[aux%uint64(len(TargetFailures))]}
		}
		return FaultEvent{Kind: FaultNone}
	}).Phase
}

// FalseProbe decides whether a probe is told the opposite of what is true.
func (f *FaultInjector) FalseProbe(op, target string) bool {
	return f.decide(DomainProbe, op, target, func(roll, _ uint64) FaultEvent {
		if roll < f.falseProbe {
			return FaultEvent{Kind: FaultFalseProbe}
		}
		return FaultEvent{Kind: FaultNone}
	}).Kind == FaultFalseProbe
}

// DedupeExpired decides whether the target has expired the idempotency key.
func (f *FaultInjector) DedupeExpired(key string) bool {
	return f.decide(DomainDedupe, "lookup", key, func(roll, _ uint64) FaultEvent {
		if roll < f.dedupe {
			return FaultEvent{Kind: FaultDedupeExpiry}
		}
		return FaultEvent{Kind: FaultNone}
	}).Kind == FaultDedupeExpiry
}

// ExecFault is the injector's decision for one subprocess execution.
type ExecFault struct {
	Seq   uint64
	Kind  FaultKind
	Phase string
}

// Exec decides whether a subprocess named name is killed, and in which phase.
func (f *FaultInjector) Exec(name string) ExecFault {
	ev := f.decide(DomainExec, "run", name, func(roll, aux uint64) FaultEvent {
		if roll < f.execCrash {
			return FaultEvent{Kind: FaultExecCrash, Phase: []string{PhaseBefore, PhaseAfter}[aux%2]}
		}
		return FaultEvent{Kind: FaultNone}
	})
	return ExecFault{Seq: ev.Seq, Kind: ev.Kind, Phase: ev.Phase}
}

// LeaseExpiry returns node's (possibly skewed) view of a lease expiry: a
// clock-skew fault shifts the instant the node believes the lease ends.
func (f *FaultInjector) LeaseExpiry(node string, expires time.Time) time.Time {
	return expires.Add(-f.ClockSkew(node))
}

// ClockSkew decides whether node's clock jumps, returning the skew to apply
// (0 when no fault). Magnitude is uniform in [-MaxClockSkew, +MaxClockSkew].
func (f *FaultInjector) ClockSkew(node string) time.Duration {
	ev := f.decide(DomainClock, "skew", node, func(roll, aux uint64) FaultEvent {
		if roll >= f.skew {
			return FaultEvent{Kind: FaultNone}
		}
		span := uint64(2*f.cfg.MaxClockSkew) + 1
		d := time.Duration(aux%span) - f.cfg.MaxClockSkew
		if d == 0 {
			d = 1
		}
		return FaultEvent{Kind: FaultClockSkew, Skew: d}
	})
	return ev.Skew
}

// Trace returns a copy of every decision made so far.
func (f *FaultInjector) Trace() []FaultEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.trace)
}

// TraceJSON returns the canonical JSON encoding of the trace.
func (f *FaultInjector) TraceJSON() []byte {
	b, _ := json.Marshal(f.Trace()) // FaultEvent has only JSON-safe fields
	return b
}

// TraceHash returns the hex SHA-256 of TraceJSON; equal hashes mean
// bit-for-bit identical fault histories.
func (f *FaultInjector) TraceHash() string {
	sum := sha256.Sum256(f.TraceJSON())
	return hex.EncodeToString(sum[:])
}

// FaultSeqs returns the sequence numbers of decisions that injected a fault.
func (f *FaultInjector) FaultSeqs() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []uint64
	for _, e := range f.trace {
		if e.Injected() {
			out = append(out, e.Seq)
		}
	}
	return out
}

// Counts returns the number of decisions per fault kind.
func (f *FaultInjector) Counts() map[FaultKind]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(map[FaultKind]int)
	for _, e := range f.trace {
		out[e.Kind]++
	}
	return out
}

// Divergence reports whether a replay injector saw a decision that did not
// match its recording.
func (f *FaultInjector) Divergence() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.diverged == nil && f.replay != nil && int(f.seq) < len(f.replay) {
		return fmt.Errorf("%w: run ended after %d of %d recorded decisions", ErrReplayDiverged, f.seq, len(f.replay))
	}
	return f.diverged
}

// Shrink greedily minimizes the set of faults needed to reproduce a failure.
// faults is the FaultSeqs() of a failing run; reproduces re-runs the
// simulation from the same seed allowing faults only at the given decision
// sequence numbers (build a fresh injector and call AllowOnly) and reports
// whether the failure still occurs. The result is 1-minimal: removing any one
// remaining fault makes the failure disappear. If the full set does not
// reproduce, it is returned unchanged.
func Shrink(faults []uint64, reproduces func(allowed []uint64) bool) []uint64 {
	kept := slices.Clone(faults)
	if !reproduces(kept) {
		return kept
	}
	// A fault that was needed can stop being needed when a later one is gone,
	// so it is done only after a whole pass that removed nothing.
	for tried, i := 0, 0; tried < len(kept); tried++ {
		i %= len(kept)
		trial := slices.Delete(slices.Clone(kept), i, i+1)
		if reproduces(trial) {
			kept, tried = trial, -1
			continue
		}
		i++
	}
	return kept
}
