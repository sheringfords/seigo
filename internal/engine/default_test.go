package engine_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/policy"
)

// An action without a policy does not run, and neither does one whose effect
// class asks for an approval: nobody is asked about what is refused.
func TestActionWithoutPolicyIsRefused(t *testing.T) {
	log := filepath.Join(t.TempDir(), "ran")
	eng, _ := newTestEngine(t, map[string]config.Action{
		"open":  {Command: "echo x >> " + log, Timeout: "5s"},
		"empty": {Command: "echo x >> " + log, Timeout: "5s", Policy: &config.PolicyConfig{}},
		"pivot": {Command: "echo x >> " + log, Timeout: "5s", Effect: "pivot", VerifyCmd: "true",
			Reconcile: &config.ReconcileConfig{Driver: "cmd", ProbeCmd: "true"}},
	})
	for _, name := range []string{"open", "empty", "pivot"} {
		for _, approve := range []bool{false, true} {
			if res, err := eng.Run(t.Context(), engine.RunRequest{ActionName: name, IdempotencyKey: name, Approve: approve, Actor: "operator"}); err == nil && (res.Run.State != engine.StateFailed || res.AwaitingApproval) {
				t.Errorf("%s, approve=%v: %+v", name, approve, res.Run)
			}
		}
	}
	if n := countLines(t, log); n != 0 {
		t.Errorf("%d commands ran", n)
	}
}

// An approval answers a question of the policy. It does not override a refusal
// that the operator wrote after the question was asked.
func TestApprovalDoesNotOverrideALaterRefusal(t *testing.T) {
	log := filepath.Join(t.TempDir(), "ran")
	act := config.Action{Command: "echo x >> " + log, Timeout: "5s", RequireApproval: true}
	eng, _ := newTestEngine(t, map[string]config.Action{"pay": act})
	ask := func(key string) engine.RunRequest {
		req := engine.RunRequest{ActionName: "pay", IdempotencyKey: key, Inputs: map[string]string{"amount": "50"}}
		if res, err := eng.Run(t.Context(), req); err != nil || !res.AwaitingApproval {
			t.Fatalf("%+v %v", res, err)
		}
		req.Approve, req.Actor = true, "operator"
		return req
	}
	for name, pol := range map[string]*config.PolicyConfig{
		"deny_if": {DenyIf: config.StringList{"amount > 10"}},
		"default": {Default: config.DefaultDeny},
	} {
		req := ask(name)
		refusing := act
		refusing.Policy = pol
		eng.Config.Actions["pay"] = refusing
		if _, err := eng.Run(t.Context(), req); !errors.Is(err, policy.ErrPolicyDenied) || countLines(t, log) != 0 {
			t.Errorf("%s: %v, %d commands ran", name, err, countLines(t, log))
		}
		// The refusal ends the run, as it does on every surface.
		eng.Config.Actions["pay"] = act
		if res, err := eng.Run(t.Context(), req); err != nil || res.Run.State != engine.StateFailed || countLines(t, log) != 0 {
			t.Errorf("%s, once more: %+v %v, %d commands ran", name, res, err, countLines(t, log))
		}
	}
	if _, err := eng.Run(t.Context(), ask("control")); err != nil || countLines(t, log) != 1 {
		t.Errorf("control: %v, %d commands ran", err, countLines(t, log))
	}
}
