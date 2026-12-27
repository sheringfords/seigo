package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
)

type fixedDriver struct{ verdict reconcile.Verdict }

func (d fixedDriver) Name() string { return "fixed" }
func (d fixedDriver) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: d.verdict, Driver: "fixed", Reason: "test verdict"}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

func hasEvent(t *testing.T, eng *engine.Engine, runID, eventType string) bool {
	t.Helper()
	evs, err := eng.Store.ListEvents(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.EventType == eventType {
			return true
		}
	}
	return false
}

// RFC-002: pivot actions always require approval, even when policy auto-approves.
func TestPivotActionAlwaysRequiresApprovalAndFence(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "wire.log")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"wire.send": {
			Command:   "echo sent >> " + log,
			VerifyCmd: "test -f " + log,
			Timeout:   "5s",
			Effect:    "pivot",
			Policy:    &config.PolicyConfig{Default: config.DefaultAllow, AutoApproveIf: config.StringList{"amount < 1000000"}},
		},
	})
	ctx := context.Background()
	res, err := eng.Run(ctx, engine.RunRequest{ActionName: "wire.send", IdempotencyKey: "w1", Inputs: map[string]string{"amount": "5"}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.AwaitingApproval || res.Run.State != engine.StateAwaitingApproval || countLines(t, log) != 0 {
		t.Fatalf("pivot must await approval despite auto_approve_if: %+v", res.Run)
	}
	res, err = eng.Run(ctx, engine.RunRequest{ActionName: "wire.send", IdempotencyKey: "w1", Inputs: map[string]string{"amount": "5"}, Approve: true, Actor: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.State != engine.StateVerified || countLines(t, log) != 1 {
		t.Fatalf("approved pivot must dispatch exactly once: %+v", res.Run)
	}
	if !hasEvent(t, eng, res.Run.ID, proof.EventApproved) {
		t.Fatal("approved event missing")
	}
}

// RFC-002: an idempotent UNCERTAIN run is re-dispatched once with the SAME key
// without a probe; the retry budget is bounded.
func TestIdempotentActionRetriesWithoutProbeOnce(t *testing.T) {
	dir := t.TempDir()
	attempts := filepath.Join(dir, "attempts.log")
	keys := filepath.Join(dir, "keys.log")
	eng, _ := newTestEngine(t, map[string]config.Action{
		// First attempt "times out" (exit 1 => UNCERTAIN); second succeeds.
		"refund.issue": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command: `echo "$SEIGO_IDEMPOTENCY_KEY" >> ` + keys + ` && echo x >> ` + attempts + ` && test "$(wc -l < ` + attempts + `)" -ge 2`,
			Timeout: "5s",
			Effect:  "idempotent",
			// Long retention: the retry lands inside IdempotentRetryWindow.
			DedupeRetention: "24h",
		},
		"flaky.idem": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "exit 1", Timeout: "5s", Effect: "idempotent", DedupeRetention: "24h"},
		// Retention so short the probe-free window has always elapsed.
		"stale.idem": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo x >> " + filepath.Join(dir, "stale.log") + " && exit 1", Timeout: "5s", Effect: "idempotent", DedupeRetention: "1ns"},
	})
	ctx := context.Background()
	res, err := eng.Run(ctx, engine.RunRequest{ActionName: "refund.issue", IdempotencyKey: "rf-1"})
	if err != nil || res.Run.State != engine.StateUncertain {
		t.Fatalf("first attempt: %+v err=%v", res, err)
	}
	res, err = eng.Run(ctx, engine.RunRequest{ActionName: "refund.issue", IdempotencyKey: "rf-1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Run.State != engine.StateReported || !res.RetriedAfterAbsent || res.ProbeResult != nil {
		t.Fatalf("idempotent retry: %+v", res)
	}
	if !hasEvent(t, eng, res.Run.ID, proof.EventEffectRetryAuthorized) || hasEvent(t, eng, res.Run.ID, proof.EventProbeConfirmedAbsent) {
		t.Fatal("retry must be recorded as effect_retry_authorized, never as a probe verdict")
	}
	b, _ := os.ReadFile(keys)
	if got := strings.Fields(string(b)); len(got) != 2 || got[0] != "rf-1" || got[1] != "rf-1" {
		t.Fatalf("retry must reuse the same idempotency key, got %v", got)
	}

	// Budget: a second UNCERTAIN outcome is blocked, not retried again.
	if r1, _ := eng.Run(ctx, engine.RunRequest{ActionName: "flaky.idem", IdempotencyKey: "f1"}); r1.Run.State != engine.StateUncertain {
		t.Fatalf("flaky first: %s", r1.Run.State)
	}
	if r2, _ := eng.Run(ctx, engine.RunRequest{ActionName: "flaky.idem", IdempotencyKey: "f1"}); r2.Run.State != engine.StateUncertain || r2.Run.RetryCount != 1 {
		t.Fatalf("flaky retry: %+v", r2.Run)
	}

	// RFC-002 §4.3: past IdempotentRetryWindow the target may have forgotten the
	// key, so a probe-free retry is refused (no driver -> blind replay blocked).
	if r1, _ := eng.Run(ctx, engine.RunRequest{ActionName: "stale.idem", IdempotencyKey: "s1"}); r1.Run.State != engine.StateUncertain {
		t.Fatalf("stale first: %s", r1.Run.State)
	}
	r3, err := eng.Run(ctx, engine.RunRequest{ActionName: "stale.idem", IdempotencyKey: "s1"})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) || r3.Run.RetryCount != 0 || countLines(t, filepath.Join(dir, "stale.log")) != 1 {
		t.Fatalf("stale idempotent run must not be re-dispatched without a probe: err=%v run=%+v", err, r3.Run)
	}
	if _, err := eng.Run(ctx, engine.RunRequest{ActionName: "flaky.idem", IdempotencyKey: "f1"}); !errors.Is(err, engine.ErrBlindReplayBlocked) {
		t.Fatalf("exhausted budget must block blind replay, got %v", err)
	}
}

// RFC-002: a pivot UNCERTAIN run is never auto-retried, even on CONFIRMED_ABSENT.
func TestPivotNeverAutoRetriesOnConfirmedAbsent(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "pivot.log")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"wire.send": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:   "echo x >> " + log + " && exit 9",
			VerifyCmd: "true",
			Timeout:   "5s",
			Effect:    "pivot",
		},
		"user.create": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
			Command:          "echo y >> " + log + ".comp && exit 9",
			VerifyCmd:        "true",
			Timeout:          "5s",
			Effect:           "compensatable",
			CompensateAction: "user.delete",

			AllowTimedAbsentRetry: true,
		},
		"user.delete": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true", Timeout: "5s"},
	})
	eng.Drivers = map[string]reconcile.Driver{
		"wire.send":   fixedDriver{reconcile.VerdictConfirmedAbsent},
		"user.create": fixedDriver{reconcile.VerdictConfirmedAbsent},
	}
	ctx := context.Background()
	res, err := eng.Run(ctx, engine.RunRequest{ActionName: "wire.send", IdempotencyKey: "p1", Approve: true, Actor: "op"})
	if err != nil || res.Run.State != engine.StateUncertain {
		t.Fatalf("pivot first attempt: %+v %v", res, err)
	}
	res, err = eng.Run(ctx, engine.RunRequest{ActionName: "wire.send", IdempotencyKey: "p1", Approve: true, Actor: "op"})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) || !strings.Contains(err.Error(), "pivot") {
		t.Fatalf("pivot absent must escalate, got %v", err)
	}
	if countLines(t, log) != 1 || res.Run.State != engine.StateUncertain {
		t.Fatalf("pivot effect re-executed: lines=%d state=%s", countLines(t, log), res.Run.State)
	}
	if !hasEvent(t, eng, res.Run.ID, proof.EventProbeConfirmedAbsent) {
		t.Fatal("pivot escalation must still record the signed probe evidence")
	}
	// Contrast: compensatable keeps the probe-gated single controlled retry (after quiescence).
	r1, _ := eng.Run(ctx, engine.RunRequest{ActionName: "user.create", IdempotencyKey: "c1"})
	if r1.Run.State != engine.StateUncertain {
		t.Fatalf("compensatable first: %s", r1.Run.State)
	}
	r1.Run.UpdatedAt = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
	if err := eng.Store.UpdateRun(ctx, r1.Run); err != nil {
		t.Fatalf("backdate compensatable run: %v", err)
	}
	r, _ := eng.Run(ctx, engine.RunRequest{ActionName: "user.create", IdempotencyKey: "c1"})
	if r == nil || !r.RetriedAfterAbsent || countLines(t, log+".comp") != 2 {
		t.Fatalf("compensatable must allow one probe-gated retry: %+v", r)
	}
}

// Round 5 B1-H3 (RFC-001 NoPolicyBypass): a probe-authorised retry is a new
// dispatch, so it must satisfy the policy in force at retry time.
func TestAbsentRetryReevaluatesPolicy(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "sent.log")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"payout.send": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo x >> " + log + " && exit 1", Timeout: "5s", VerifyCmd: "true", AllowTimedAbsentRetry: true},
	})
	eng.Drivers = map[string]reconcile.Driver{"payout.send": fixedDriver{reconcile.VerdictConfirmedAbsent}}
	ctx := context.Background()
	in := map[string]string{"amount": "5000"}
	if r1, _ := eng.Run(ctx, engine.RunRequest{ActionName: "payout.send", IdempotencyKey: "po-1", Inputs: in}); r1.Run.State != engine.StateUncertain {
		t.Fatalf("first attempt: %s", r1.Run.State)
	}
	// The operator tightens policy while the run is UNCERTAIN.
	act := eng.Config.Actions["payout.send"]
	act.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000"}}
	eng.Config.Actions["payout.send"] = act
	eng.Now = func() time.Time { return time.Now().Add(time.Minute) } // past the quiescence window
	r2, err := eng.Run(ctx, engine.RunRequest{ActionName: "payout.send", IdempotencyKey: "po-1", Inputs: in})
	if !errors.Is(err, engine.ErrBlindReplayBlocked) || !strings.Contains(err.Error(), "current policy") || r2.Run.State != engine.StateUncertain || countLines(t, log) != 1 {
		t.Fatalf("retry under a now-denying policy must be refused: err=%v state=%v sends=%d", err, r2.Run.State, countLines(t, log))
	}
}
