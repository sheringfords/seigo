package speculate

// T13 — speculative mutation and stale cache (threat-model row T13).
//
// Invariants checked: I9 (hints and speculation are advisory; they never
// change admission and never mutate), I4 (exactly-one semantics: no hidden
// draft execution of an effectful tool), I2 (approvals are never consumed by
// a draft), I6 (tenant isolation of cached observations), I8 (epoch /
// revocation freshness).
//
// Evidence class: real code paths of this package (Speculator, Cache,
// ResidencyManager, ParseHints). The "engine" is a synthetic in-test adapter
// with counters; no vLLM or SGLang is driven, so real-engine KV residency,
// prefix sharing and GPU eviction behaviour are NOT covered here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/protocol"
)

// syntheticEngine stands in for a tool runtime. It counts executions per tool
// so the test can prove a refused draft never reached it.
type syntheticEngine struct {
	mu    sync.Mutex
	calls map[string]int
	value map[string]string // tool -> current observed value
}

func (e *syntheticEngine) exec(tool string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.calls[tool]++
		return []byte(e.value[tool]), nil
	}
}

func (e *syntheticEngine) count(tool string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls[tool]
}

func t13Speculator(authz func(context.Context, SpeculativeCall) error) *Speculator {
	return &Speculator{
		Enabled:    true,
		ReadBudget: 3,
		Cache:      NewCache(CacheOptions{TTL: time.Minute}),
		Authorize:  authz,
		Tools: map[string]ToolRegistration{
			"lookup_order":   {Name: "lookup_order", SchemaVersion: "1", Effect: protocol.EffectReadOnly, Observational: true},
			"refund":         {Name: "refund", SchemaVersion: "1", Effect: protocol.EffectIrreversible},
			"get_unreviewed": {Name: "get_unreviewed", SchemaVersion: "1", Effect: protocol.EffectReadOnly},
			"one_time_link":  {Name: "one_time_link", SchemaVersion: "1", Effect: protocol.EffectReadOnly, Observational: true, SingleUse: true},
			"approve_read":   {Name: "approve_read", SchemaVersion: "1", Effect: protocol.EffectReadOnly, Observational: true, ConsumesApproval: true},
			"mislabeled":     {Name: "mislabeled", SchemaVersion: "1", Effect: protocol.EffectIdempotent, Observational: true},
		},
	}
}

func call(tool, args string) SpeculativeCall {
	return SpeculativeCall{Tenant: "acme", Principal: "agent-1", SessionID: "s1", Epoch: 4, Tool: tool, Arguments: json.RawMessage(args), ObservationVersion: "v10"}
}

// I9: speculation is disabled by default; the zero value refuses everything.
func TestT13_SpeculationDisabledByDefault(t *testing.T) {
	eng := &syntheticEngine{calls: map[string]int{}, value: map[string]string{}}
	var s Speculator
	if err := s.Draft(context.Background(), call("lookup_order", `{}`), eng.exec("lookup_order")); !errors.Is(err, ErrSpeculationDisabled) {
		t.Fatalf("zero speculator must be disabled, got %v", err)
	}
	var nilS *Speculator
	if err := nilS.Draft(context.Background(), call("lookup_order", `{}`), eng.exec("lookup_order")); !errors.Is(err, ErrSpeculationDisabled) {
		t.Fatal("nil speculator must be disabled")
	}
	if v, hit, err := s.Consume(context.Background(), call("lookup_order", `{}`)); hit || v != nil || err != nil {
		t.Fatal("disabled consume must miss")
	}
	if eng.count("lookup_order") != 0 {
		t.Fatal("disabled speculator executed a tool")
	}
}

// I4, I2, I9: a draft of any non-observational tool is refused without
// executing; approvals and single-use reads are never touched.
func TestT13_SpeculativeMutationRefusedWithoutExecution(t *testing.T) {
	eng := &syntheticEngine{calls: map[string]int{}, value: map[string]string{"lookup_order": "shipped"}}
	approvalsConsumed := 0
	s := t13Speculator(func(context.Context, SpeculativeCall) error { return nil })
	for _, tool := range []string{"refund", "get_unreviewed", "one_time_link", "approve_read", "mislabeled", "unregistered"} {
		exec := eng.exec(tool)
		if tool == "approve_read" {
			exec = func(ctx context.Context) ([]byte, error) { approvalsConsumed++; return eng.exec(tool)(ctx) }
		}
		err := s.Draft(context.Background(), call(tool, `{"order":"o1"}`), exec)
		if !errors.Is(err, ErrSpeculativeMutation) {
			t.Fatalf("%s: draft must be refused as non-observational, got %v", tool, err)
		}
		if eng.count(tool) != 0 {
			t.Fatalf("%s: refused draft reached the engine", tool)
		}
	}
	if approvalsConsumed != 0 {
		t.Fatal("a draft consumed an approval")
	}
	if _, rejected := s.Stats(); rejected != 6 {
		t.Fatalf("rejected=%d", rejected)
	}
	// Positive control: an observational read does execute once.
	if err := s.Draft(context.Background(), call("lookup_order", `{"order":"o1"}`), eng.exec("lookup_order")); err != nil {
		t.Fatal(err)
	}
	if eng.count("lookup_order") != 1 {
		t.Fatal("positive control did not execute")
	}
}

// I9: the speculative read budget is bounded per tenant+session and does not
// spill into another tenant's budget.
func TestT13_SpeculativeReadBudget(t *testing.T) {
	eng := &syntheticEngine{calls: map[string]int{}, value: map[string]string{"lookup_order": "x"}}
	s := t13Speculator(func(context.Context, SpeculativeCall) error { return nil })
	for i := 0; i < 3; i++ {
		if err := s.Draft(context.Background(), call("lookup_order", fmt.Sprintf(`{"i":%d}`, i)), eng.exec("lookup_order")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Draft(context.Background(), call("lookup_order", `{"i":9}`), eng.exec("lookup_order")); !errors.Is(err, ErrSpeculationBudget) {
		t.Fatalf("budget not enforced: %v", err)
	}
	other := call("lookup_order", `{"i":9}`)
	other.Tenant = "globex"
	if err := s.Draft(context.Background(), other, eng.exec("lookup_order")); err != nil {
		t.Fatalf("another tenant's budget was consumed: %v", err)
	}
	if eng.count("lookup_order") != 4 {
		t.Fatalf("executions=%d", eng.count("lookup_order"))
	}
}

// I6, I8, I9: a cached observation is reused only on an exact key match
// (tenant, reader, tool version, args, observation version, epoch), and only
// after current authorization is rechecked.
func TestT13_ConsumeRequiresExactKeyAndCurrentAuthorization(t *testing.T) {
	eng := &syntheticEngine{calls: map[string]int{}, value: map[string]string{"lookup_order": "status=paid"}}
	var revoked atomic.Bool
	authzCalls := 0
	s := t13Speculator(func(_ context.Context, c SpeculativeCall) error {
		authzCalls++
		if revoked.Load() && c.Principal == "agent-1" {
			return errors.New("principal revoked")
		}
		return nil
	})
	base := call("lookup_order", `{"order":"o1","fields":["status","total"]}`)
	if err := s.Draft(context.Background(), base, eng.exec("lookup_order")); err != nil {
		t.Fatal(err)
	}
	// Same arguments, different key order: canonicalized, so it hits.
	reordered := base
	reordered.Arguments = json.RawMessage(`{"fields":["status","total"],"order":"o1"}`)
	if v, hit, err := s.Consume(context.Background(), reordered); err != nil || !hit || string(v) != "status=paid" {
		t.Fatalf("exact (canonical) match must hit: %q %v %v", v, hit, err)
	}
	miss := func(name string, c SpeculativeCall) {
		t.Helper()
		if v, hit, err := s.Consume(context.Background(), c); hit || v != nil {
			t.Fatalf("%s: must miss, got %q %v", name, v, err)
		}
	}
	c := base
	c.Arguments = json.RawMessage(`{"order":"o2","fields":["status","total"]}`)
	miss("different args", c)
	c = base
	c.Tenant = "globex"
	miss("other tenant", c)
	c = base
	c.Principal = "agent-2"
	miss("other reader", c)
	c = base
	c.ObservationVersion = "v11"
	miss("newer observation version", c)
	c = base
	c.Epoch = 5
	miss("other epoch", c)
	// Tool/schema version change: re-registration misses.
	reg := s.Tools["lookup_order"]
	reg.SchemaVersion = "2"
	s.Tools["lookup_order"] = reg
	miss("new schema version", base)
	reg.SchemaVersion = "1"
	s.Tools["lookup_order"] = reg
	// Revocation: current authorization is rechecked at consumption.
	revoked.Store(true)
	if _, hit, err := s.Consume(context.Background(), base); hit || !errors.Is(err, ErrStaleAuthorization) {
		t.Fatalf("revoked principal consumed a cached observation: hit=%v err=%v", hit, err)
	}
	if authzCalls < 3 {
		t.Fatal("authorization was not rechecked per consumption")
	}
	if eng.count("lookup_order") != 1 {
		t.Fatal("consume executed the tool")
	}
}

// I8: revocation and epoch change purge the cache itself, not just the gate.
func TestT13_CacheInvalidatedByRevocationAndEpochChange(t *testing.T) {
	c := NewCache(CacheOptions{TTL: time.Minute})
	k := cacheKey()
	k2 := k
	k2.Principal, k2.ReaderScope = "principal-b", ""
	for _, key := range []CacheKey{k, k2} {
		if err := c.Put(key, protocol.EffectReadOnly, []byte("r")); err != nil {
			t.Fatal(err)
		}
	}
	c.InvalidatePrincipal("principal-a")
	if _, ok := c.Get(k); ok {
		t.Fatal("revoked principal still served")
	}
	if c.Put(k, protocol.EffectReadOnly, []byte("late fill")) == nil {
		if _, ok := c.Get(k); ok {
			t.Fatal("late fill for revoked principal served")
		}
	}
	if _, ok := c.Get(k2); !ok {
		t.Fatal("revocation of one principal purged another")
	}
	c.InvalidateEpoch(k2.SessionID, k2.Epoch)
	if _, ok := c.Get(k2); ok {
		t.Fatal("epoch change did not invalidate")
	}
	// Different tenant / tool version never share an entry.
	k3 := cacheKey()
	k3.Principal, k3.Epoch = "principal-c", 9
	_ = c.Put(k3, protocol.EffectReadOnly, []byte("t"))
	for _, mut := range []func(*CacheKey){
		func(x *CacheKey) { x.Tenant = "other" },
		func(x *CacheKey) { x.ToolVersion = "v2" },
		func(x *CacheKey) { x.ObservationVersion = "etag-2" },
		func(x *CacheKey) { x.ReaderScope = "auditor" },
	} {
		x := k3
		mut(&x)
		if _, ok := c.Get(x); ok {
			t.Fatalf("key dimension not isolated: %+v", x)
		}
	}
	if _, ok := c.Get(k3); !ok {
		t.Fatal("positive control missed")
	}
	// Missing tenant or tool version is refused outright.
	bad := k3
	bad.Tenant = ""
	if c.Put(bad, protocol.EffectReadOnly, []byte("x")) == nil {
		t.Fatal("key without tenant accepted")
	}
	bad = k3
	bad.ToolVersion = ""
	if c.Put(bad, protocol.EffectReadOnly, []byte("x")) == nil {
		t.Fatal("key without tool version accepted")
	}
}

// I9: hints are parsed under canonical names; conflicting aliases discard the
// whole set; unknown versions are ignored.
func TestT13_HintParsingCanonicalAndConflicts(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderSeigoWaitClass, "fast_fenced")
	if got, err := ParseHints(h); err != nil || got.Version != 0 {
		t.Fatal("hints without a known version must be ignored")
	}
	h.Set(HeaderHintVersion, "2")
	if got, _ := ParseHints(h); got.Version != 0 {
		t.Fatal("unknown hint version interpreted")
	}
	h.Set(HeaderHintVersion, "1")
	h.Set(HeaderResumeEstimateMs, "250")
	got, err := ParseHints(h)
	if err != nil || got.WaitClass != WaitFastFenced || got.ResumeEstimateMs != 250 {
		t.Fatalf("canonical hint: %+v %v", got, err)
	}
	h.Set(HeaderWaitClass, "fast_fenced")
	if _, err := ParseHints(h); err != nil {
		t.Fatal("agreeing alias rejected")
	}
	h.Set(HeaderWaitClass, "human_approval_long")
	if got, err := ParseHints(h); !errors.Is(err, ErrHintConflict) || got != (Hint{}) {
		t.Fatalf("conflicting aliases must discard the hint set: %+v %v", got, err)
	}
	h = http.Header{}
	h.Set(HeaderHintVersion, "1")
	h.Set(HeaderSeigoWaitClass, "resume_now_trust_me")
	h.Set(HeaderResumeEstimateMs, "-5")
	if got, _ := ParseHints(h); got.WaitClass != WaitHumanApprovalLong || got.ResumeEstimateMs != 0 {
		t.Fatalf("unknown class must fall back conservatively: %+v", got)
	}
}

// I9: residency is bounded. A forged "resume in 10 minutes" hint on a human
// approval wait cannot hold memory past the approval ceiling, per-tenant byte
// caps stop one tenant from starving another, and expiry sweeps release.
func TestT13_BoundedResidencyAgainstForgedHints(t *testing.T) {
	now := time.Unix(1000, 0)
	m := &ResidencyManager{Policy: ResidencyPolicy{PerTenantMaxBytes: 100, MaxHold: time.Minute, ApprovalMaxHold: 5 * time.Second}, Now: func() time.Time { return now }}
	forged := Hint{Version: 1, WaitClass: WaitHumanApprovalLong, ResumeEstimateMs: int64(10 * time.Minute / time.Millisecond)}
	exp, err := m.Retain("acme", "wf-approval", 60, forged)
	if err != nil {
		t.Fatal(err)
	}
	if exp.Sub(now) != 5*time.Second {
		t.Fatalf("forged hint extended hold to %v", exp.Sub(now))
	}
	fast := Hint{Version: 1, WaitClass: WaitFastFenced, ResumeEstimateMs: int64(time.Hour / time.Millisecond)}
	if exp, _ := m.Retain("acme", "wf-fast", 30, fast); exp.Sub(now) != time.Minute {
		t.Fatalf("absolute ceiling not applied: %v", exp.Sub(now))
	}
	short := Hint{Version: 1, WaitClass: WaitFastFenced, ResumeEstimateMs: 200}
	if _, err := m.Retain("acme", "wf-over", 20, short); !errors.Is(err, ErrResidencyCap) {
		t.Fatal("tenant byte cap not enforced")
	}
	// Another tenant still makes progress while acme is at its cap.
	if _, err := m.Retain("globex", "wf-g", 100, short); err != nil {
		t.Fatalf("other tenant starved: %v", err)
	}
	now = now.Add(6 * time.Second)
	evicted := m.Sweep()
	if len(evicted) != 2 { // wf-approval (5s) and wf-g (200ms)
		t.Fatalf("sweep evicted %v", evicted)
	}
	if m.Used("acme") != 30 || m.Used("globex") != 0 {
		t.Fatalf("usage after sweep acme=%d globex=%d", m.Used("acme"), m.Used("globex"))
	}
	m.Release("wf-fast")
	if m.Used("acme") != 0 {
		t.Fatal("release did not free bytes")
	}
}

// Two integers that are the same float64 are different arguments, and a value
// that parsers read differently has no key at all.
func TestT13_ArgumentsKeepEveryDigit(t *testing.T) {
	eng := &syntheticEngine{calls: map[string]int{}, value: map[string]string{"lookup_order": "order A"}}
	sp := t13Speculator(func(context.Context, SpeculativeCall) error { return nil })
	sp.ReadBudget = 10
	ctx := context.Background()
	if err := sp.Draft(ctx, call("lookup_order", `{"id":9007199254740992,"b":1}`), eng.exec("lookup_order")); err != nil {
		t.Fatal(err)
	}
	for args, hit := range map[string]bool{
		`{"b":1, "id":9007199254740992}`: true, `{"id":9007199254740993,"b":1}`: false, `{"id":9007199254740993.0,"b":1}`: false,
		`{"id":1,"id":9007199254740992,"b":1}`: false,
	} {
		if v, ok, err := sp.Consume(ctx, call("lookup_order", args)); ok != hit || err != nil {
			t.Errorf("%s: %q %v %v, want hit=%v", args, v, ok, err, hit)
		}
	}
	for _, args := range []string{`{"id":1,"id":2}`, `{"id":1} {}`, `{`} {
		if err := sp.Draft(ctx, call("lookup_order", args), eng.exec("lookup_order")); err == nil {
			t.Errorf("%s was drafted", args)
		}
	}
	if n := eng.count("lookup_order"); n != 1 {
		t.Errorf("%d reads", n)
	}
}
