package policy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/store"
)

func TestPolicyThresholdsDenyApproveAutoApprove(t *testing.T) {
	pol := &config.PolicyConfig{
		DenyIf:            config.StringList{"amount > 100000", "env == forbidden"},
		RequireApprovalIf: config.StringList{"amount >= 5000"},
		AutoApproveIf:     config.StringList{"amount < 5000"},
	}
	ctx := context.Background()

	// 1. amount=150000 -> DENY
	res, err := policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": 150000, "env": "prod"}, false)
	if !errors.Is(err, policy.ErrPolicyDenied) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected DENY, got res=%+v err=%v", res, err)
	}

	// 2. amount=10000 -> REQUIRE_APPROVAL
	res, err = policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": 10000, "env": "prod"}, false)
	if err != nil || res.Decision != policy.DecisionRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL, got res=%+v err=%v", res, err)
	}

	// 3. amount=2500 -> ALLOW (auto-approved even when defaultRequireApproval=true)
	res, err = policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": 2500, "env": "prod"}, true)
	if err != nil || res.Decision != policy.DecisionAllow {
		t.Fatalf("expected ALLOW via auto_approve_if, got res=%+v err=%v", res, err)
	}

	// 4. String equality deny
	res, err = policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": 100, "env": "forbidden"}, false)
	if !errors.Is(err, policy.ErrPolicyDenied) {
		t.Fatalf("expected string deny_if to block, got res=%+v err=%v", res, err)
	}

	// 5. H7 fail-closed: missing or non-numeric operand on deny_if MUST fail closed (DENY)!
	res, err = policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": "not-a-number", "env": "prod"}, false)
	if !errors.Is(err, policy.ErrPolicyDenied) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected fail-closed DENY on non-numeric amount, got res=%+v err=%v", res, err)
	}
	res, err = policy.EvaluateAt(ctx, time.Now(), nil, "refund", pol, map[string]any{"amount": 100}, false)
	if !errors.Is(err, policy.ErrPolicyDenied) || res.Decision != policy.DecisionDeny {
		t.Fatalf("expected fail-closed DENY on missing env field in deny_if, got res=%+v err=%v", res, err)
	}
}

func TestCircuitBreakerAndSlidingWindowRateLimit(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")

	// Seed 2 UNCERTAIN runs for action "billing.refund".
	for i, id := range []string{"run_u1", "run_u2"} {
		if err := st.CreateRun(ctx, store.RunRecord{
			ID: id, ActionName: "billing.refund", IdempotencyKey: "k-u-" + id,
			Inputs: map[string]string{}, InputHash: "h", State: "UNCERTAIN",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}

	// Circuit breaker trips at max_open_uncertain=2.
	pol := &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 2}
	res, err := policy.EvaluateAt(ctx, time.Now(), st, "billing.refund", pol, map[string]any{}, false)
	if !errors.Is(err, policy.ErrCircuitBreakerOpen) || res.Decision != policy.DecisionCircuitOpen {
		t.Fatalf("expected circuit breaker open, got res=%+v err=%v", res, err)
	}

	// Sliding-window rate limit trips at max_runs_per_window=2 in 1m.
	ratePol := &config.PolicyConfig{Default: config.DefaultAllow, MaxRunsPerWindow: 2, Window: "1m"}
	res, err = policy.EvaluateAt(ctx, time.Now(), st, "billing.refund", ratePol, map[string]any{}, false)
	if !errors.Is(err, policy.ErrCircuitBreakerOpen) || res.Decision != policy.DecisionCircuitOpen {
		t.Fatalf("expected rate limit trip, got res=%+v err=%v", res, err)
	}
}

// B5-1/B5-2: the window follows the caller's clock and compares times, not
// text. As RFC 3339 text without trailing zeros, "...:00Z" sorts after
// "...:00.5Z", so a call made half a second after another could fall on the
// wrong side of the window.
func TestRateWindowComparesTimes(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	pol := &config.PolicyConfig{Default: config.DefaultAllow, MaxRunsPerWindow: 1, Window: "10s"}
	base := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	admitted := func(scope string, at time.Time) bool {
		t.Helper()
		_, err := policy.EvaluateAt(ctx, at, st, scope, pol, nil, false)
		if err != nil && !errors.Is(err, policy.ErrCircuitBreakerOpen) {
			t.Fatal(err)
		}
		return err == nil
	}
	for i, c := range []struct {
		first, second time.Duration
		ok            bool
	}{
		{0, 10*time.Second + 500*time.Millisecond, true}, // 10.5 s later: outside
		{0, 10 * time.Second, false},                     // exactly on the edge: inside
		{500 * time.Millisecond, 10 * time.Second, false},
		{100 * time.Millisecond, 10*time.Second + 100*time.Millisecond + 1, true},
		{120 * time.Millisecond, 10*time.Second + 100*time.Millisecond, false},
	} {
		scope := "edge" + string(rune('a'+i))
		if !admitted(scope, base.Add(c.first)) {
			t.Fatalf("%+v: the first call was refused", c)
		}
		if got := admitted(scope, base.Add(c.second)); got != c.ok {
			t.Errorf("%+v: admitted = %v", c, got)
		}
	}

	// Times written by an older version still count.
	old := func(at time.Time) {
		if err := st.UpdateKV(ctx, "rate_limits", "old", func([]byte, bool) ([]byte, error) {
			return []byte(`["` + at.Format(time.RFC3339Nano) + `"]`), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	old(base)
	if admitted("old", base.Add(9*time.Second)) {
		t.Error("an old stamp inside the window was ignored")
	}
	if !admitted("old", base.Add(10*time.Second+time.Millisecond)) {
		t.Error("an old stamp outside the window still counts")
	}
}
