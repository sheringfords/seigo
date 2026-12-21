package reconcile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

// sandboxFencedTarget simulates a downstream provider enforcing both a bounded
// idempotency dedupe window and a monotonic fencing token boundary.
type sandboxFencedTarget struct {
	mu              sync.Mutex
	maxFenceSeen    uint64
	dedupeRetention time.Duration
	committed       map[string]time.Time // key -> committedAt
	applyCount      int
}

func (s *sandboxFencedTarget) apply(key string, fence uint64, now time.Time) (applied bool, rejectedStaleFence bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fence <= s.maxFenceSeen {
		return false, true
	}
	if ts, exists := s.committed[key]; exists && now.Sub(ts) < s.dedupeRetention {
		// Within provider dedupe retention: idempotently deduplicated.
		return false, false
	}
	s.maxFenceSeen = fence
	s.committed[key] = now
	s.applyCount++
	return true, false
}

func TestProviderContractDedupeRetentionAndFencingBoundary(t *testing.T) {
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	retention := 24 * time.Hour
	rules := config.RulesFor(config.EffectIdempotent)

	// 1. Within Stripe-like 24h dedupe retention safety window -> probe-free same-key retry allowed.
	if !config.ProbeFreeRetryAllowed(config.EffectIdempotent, rules, retention, base.Format(time.RFC3339Nano), base.Add(time.Hour)) {
		t.Fatal("expected probe-free retry within dedupe retention window")
	}
	// 2. Past 24h dedupe retention window -> probe-free retry MUST be refused (fail-closed).
	if config.ProbeFreeRetryAllowed(config.EffectIdempotent, rules, retention, base.Format(time.RFC3339Nano), base.Add(25*time.Hour)) {
		t.Fatal("expected probe-free retry to be refused after dedupe retention expiry")
	}
	// 3. Pivot effects NEVER allow probe-free retry regardless of retention.
	pivotRules := config.RulesFor(config.EffectPivot)
	if config.ProbeFreeRetryAllowed(config.EffectPivot, pivotRules, retention, base.Format(time.RFC3339Nano), base.Add(time.Minute)) {
		t.Fatal("pivot effect must never permit probe-free retry")
	}

	// 4. Sandboxed downstream target enforces monotonic fencing + dedupe window.
	target := &sandboxFencedTarget{
		dedupeRetention: retention,
		committed:       make(map[string]time.Time),
	}
	applied, stale := target.apply("op:order-1", 10, base)
	if !applied || stale {
		t.Fatalf("initial fenced write should apply: applied=%v stale=%v", applied, stale)
	}
	// Delayed delivery from paused owner carrying stale fence token 9 -> rejected.
	applied, stale = target.apply("op:order-2", 9, base.Add(time.Second))
	if applied || !stale {
		t.Fatalf("stale fence token must be rejected: applied=%v stale=%v", applied, stale)
	}
	// Higher fence token with same key inside retention window -> deduplicated (applyCount stays 1).
	applied, stale = target.apply("op:order-1", 11, base.Add(2*time.Hour))
	if applied || stale || target.applyCount != 1 {
		t.Fatalf("expected idempotent dedupe within retention: applied=%v stale=%v count=%d", applied, stale, target.applyCount)
	}

	// 5. Sandboxed HTTP adapter probe: fail-closed INCONCLUSIVE vs run-bound CONFIRMED_COMMITTED.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Query().Get("key")
		target.mu.Lock()
		_, ok := target.committed[key]
		fence := target.maxFenceSeen
		target.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"` + key + `","fence":` + strconv.FormatUint(fence, 10) + `,"ready":true}`))
	}))
	defer srv.Close()

	drv := &DeployDriver{URL: srv.URL + "?key={{.idempotency_key}}", DeploymentID: "{{.idempotency_key}}"}
	if got := drv.Probe(context.Background(), ProbeRequest{RunID: "r1", IdempotencyKey: "op:order-1"}); got.Verdict != VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED for committed key, got %+v", got)
	}
	if got := drv.Probe(context.Background(), ProbeRequest{RunID: "r2", IdempotencyKey: "op:missing"}); got.Verdict != VerdictInconclusive {
		t.Fatalf("expected fail-closed INCONCLUSIVE for missing key, got %+v", got)
	}
}
