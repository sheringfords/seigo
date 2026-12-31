package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// effects is a server with worker targets: "db" with two agents of one tenant and one
// of another.
type effects struct {
	*grantWorld
	clock *clock
	be    store.Backend
}

func effectsConfig(target config.TargetConfig) *config.Config {
	target.Worker = true
	if target.Policy == nil {
		target.Policy = &config.PolicyConfig{Default: config.DefaultAllow}
	}
	return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"db": target,
		"web": {BaseURL: "http://127.0.0.1:1", Policy: &config.PolicyConfig{Default: config.DefaultAllow}}},
		AgentTargets: config.Grants{"alice": {"db", "web"}, "bob": {"db"}, "eve": {"db"}}}
}

func newEffects(t *testing.T, target config.TargetConfig, be store.Backend) *effects {
	t.Helper()
	e := &effects{grantWorld: &grantWorld{t: t}, clock: &clock{at: time.Now().UTC()}, be: be}
	e.cfg = effectsConfig(target)
	e.srv = v07Server(t, Options{Config: e.cfg, Store: be, Now: e.clock.now, Auth: AuthConfig{
		AgentTokens:      map[string]string{"tok-alice": "alice", "tok-bob": "bob", "tok-eve": "eve"},
		OperatorTokens:   map[string]string{"tok-op": "op", "tok-op2": "op2"},
		PrincipalTenants: map[string]string{"alice": "one", "bob": "one", "op": "one", "eve": "two", "op2": "two"}}})
	return e
}

func (e *effects) pass(d time.Duration) {
	e.t.Helper()
	e.clock.add(d)
	store.PassTime(e.t, e.be, d)
}

func (e *effects) prepare(token, key, more string) (int, map[string]any) {
	e.t.Helper()
	return e.do(token, "POST", "/v1/effects/prepare", fmt.Sprintf(`{"idempotency_key":%q,"target":"db","action":"transfer","input":{"amount":5}%s}`, key, more))
}

// ready prepares an effect that may be claimed at once and returns its run.
func (e *effects) ready(key, more string) string {
	e.t.Helper()
	code, out := e.prepare("tok-alice", key, more)
	if code != http.StatusOK || out["decision"] != "claim" {
		e.t.Fatalf("prepare: %d %v", code, out)
	}
	return out["run_id"].(string)
}

func (e *effects) claim(token, run string) (int, map[string]any) {
	e.t.Helper()
	return e.do(token, "POST", "/v1/effects/"+run+"/claim", "")
}

func (e *effects) claimed(run string) map[string]any {
	e.t.Helper()
	code, out := e.claim("tok-alice", run)
	if code != http.StatusOK || out["dispatch_owner"] == "" || out["state"] != store.StateDispatched {
		e.t.Fatalf("claim: %d %v", code, out)
	}
	return out
}

func settlement(claim map[string]any, outcome, more string) string {
	return fmt.Sprintf(`{"dispatch_owner":%q,"dispatch_generation":%v,"outcome":%q%s}`, claim["dispatch_owner"], claim["dispatch_generation"], outcome, more)
}

func (e *effects) settle(token, run string, claim map[string]any, outcome, more string) (int, map[string]any) {
	e.t.Helper()
	return e.do(token, "POST", "/v1/effects/"+run+"/settle", settlement(claim, outcome, more))
}

func (e *effects) reconcile(token, run, body string) (int, map[string]any) {
	e.t.Helper()
	return e.do(token, "POST", "/v1/effects/"+run+"/reconcile", body)
}

func (e *effects) run(id string) store.RunRecord {
	e.t.Helper()
	run, err := e.be.GetRunByID(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return *run
}

func (e *effects) count(run, event string) (n int) {
	e.t.Helper()
	events, err := e.be.ListEvents(context.Background(), run)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, ev := range events {
		if ev.EventType == event {
			n++
		}
	}
	return n
}

// checkReceipt verifies the receipt of an answer without the server.
func (e *effects) checkReceipt(out map[string]any) {
	e.t.Helper()
	text, _ := out["receipt"].(string)
	raw := []byte(text)
	id := e.srv.identity
	_, err := protocol.VerifyReceiptJSON(raw, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey})
	if err != nil {
		e.t.Fatalf("the receipt does not verify: %v", err)
	}
	var r struct {
		Finality string `json:"finality"`
	}
	if _ = json.Unmarshal(raw, &r); r.Finality != protocol.FinalityTerminal {
		e.t.Errorf("the receipt says %q", r.Finality)
	}
	forged := bytes.Replace(raw, []byte("transfer"), []byte("transmit"), 1)
	if _, err := protocol.VerifyReceiptJSON(forged, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err == nil {
		e.t.Error("an altered receipt verifies")
	}
}

// expect fails unless the answer has the status and the error code.
func (e *effects) expect(what string, code int, out map[string]any, status int, errorCode string) {
	e.t.Helper()
	if got, _ := out["error"].(string); code != status || got != errorCode {
		e.t.Errorf("%s: %d %v, want %d %q", what, code, out, status, errorCode)
	}
}

func onEffects(t *testing.T, target config.TargetConfig, test func(t *testing.T, e *effects)) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) { test(t, newEffects(t, target, open())) })
}

func TestEffectFullStory(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		id := e.ready("k1", `,"resource_key":"account:7"`)
		if run := e.run(id); run.State != store.StateRetryableConflict || run.DispatchGeneration != 0 {
			t.Errorf("the preparation left %s, generation %d", run.State, run.DispatchGeneration)
		}
		claim := e.claimed(id)
		if claim["dispatch_generation"] != float64(1) || !strings.HasPrefix(claim["fence_token"].(string), "ft2.") || claim["lease_expires_at"] == "" || claim["timeout_ms"] != float64(30000) {
			t.Errorf("the claim: %v", claim)
		}
		code, done := e.settle("tok-alice", id, claim, "succeeded", `,"result":{"rows": 1}`)
		if code != http.StatusOK || done["state"] != store.StateReported || done["outcome"] != "succeeded" {
			t.Fatalf("settle: %d %v", code, done)
		}
		e.checkReceipt(done)
		// The key gives the same outcome from now on, and no claim.
		code, again := e.prepare("tok-alice", "k1", `,"resource_key":"account:7"`)
		if code != http.StatusOK || again["decision"] != "settled" || again["outcome"] != "succeeded" || again["run_id"] != id {
			t.Errorf("prepare again: %d %v", code, again)
		}
		if r, _ := again["result"].(map[string]any); r["rows"] != float64(1) {
			t.Errorf("the stored result: %v", again["result"])
		}
		e.checkReceipt(again)
		code, out := e.claim("tok-alice", id)
		e.expect("claim after the end", code, out, http.StatusConflict, "already_settled")
		if v := e.srv.guards.Concurrency.Version(t.Context(), lockOf(t, claim)); v != 1 {
			t.Errorf("the lock was committed %d times", v)
		}
	})
}

func lockOf(t *testing.T, claim map[string]any) string {
	t.Helper()
	tok, err := protocol.ParseFenceToken(claim["fence_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return tok.ResourceKey
}

// Of many claims at once, on two servers, one is granted.
func TestEffectClaimIsSingleUse(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		one := newEffects(t, config.TargetConfig{}, open())
		id := one.ready("k", "")
		var wg sync.WaitGroup
		var mu sync.Mutex
		granted := 0
		for range 16 {
			wg.Go(func() {
				code, out := one.claim("tok-alice", id)
				mu.Lock()
				defer mu.Unlock()
				if code == http.StatusOK {
					granted++
				} else if code != http.StatusConflict || out["error"] != feedback.CodeInFlight {
					t.Errorf("a claim that lost: %d %v", code, out)
				}
			})
		}
		wg.Wait()
		if granted != 1 || one.count(id, proof.EventDispatched) != 1 || one.run(id).DispatchGeneration != 1 {
			t.Errorf("%d claims were granted, %d used, generation %d", granted, one.count(id, proof.EventDispatched), one.run(id).DispatchGeneration)
		}
	})
}

// A claim settles its own generation, once, and nobody else's word counts.
func TestEffectSettleIsFenced(t *testing.T) {
	onEffects(t, config.TargetConfig{Effect: "idempotent", DedupeRetention: "24h", Reconcile: nil}, func(t *testing.T, e *effects) {
		id := e.ready("k", "")
		first := e.claimed(id)
		for name, c := range map[string]struct{ owner, gen any }{
			"another owner": {"effect-worker:00", 1}, "a later generation": {first["dispatch_owner"], 2},
		} {
			code, out := e.settle("tok-alice", id, map[string]any{"dispatch_owner": c.owner, "dispatch_generation": c.gen}, "succeeded", "")
			e.expect(name, code, out, http.StatusConflict, "lease_lost")
		}
		e.pass(5 * time.Minute) // the worker is gone
		second := e.claimed(id) // the target knows the key, so it is tried again
		if second["dispatch_generation"] != float64(2) || second["dispatch_owner"] == first["dispatch_owner"] || second["retried"] != true {
			t.Errorf("the second claim: %v", second)
		}
		code, out := e.settle("tok-alice", id, first, "succeeded", "")
		e.expect("the first worker comes back", code, out, http.StatusConflict, "lease_lost")
		// With the generation of now, but the owner of before.
		code, out = e.settle("tok-alice", id, map[string]any{"dispatch_owner": first["dispatch_owner"], "dispatch_generation": 2}, "succeeded", "")
		e.expect("the first worker guesses", code, out, http.StatusConflict, "lease_lost")
		if e.run(id).State != store.StateDispatched {
			t.Fatalf("the run is %s", e.run(id).State)
		}
		if code, out := e.settle("tok-alice", id, second, "succeeded", `,"result":1`); code != http.StatusOK || out["repeated"] != nil {
			t.Fatalf("settle: %d %v", code, out)
		}
		// The answer was lost, so the worker says it again.
		if code, out := e.settle("tok-alice", id, second, "succeeded", `,"result": 1`); code != http.StatusOK || out["repeated"] != true {
			t.Errorf("the same settlement again: %d %v", code, out)
		}
		// Nobody else gets that answer, not even with the same words.
		for name, c := range map[string]struct{ owner, gen any }{
			"the first worker": {first["dispatch_owner"], 1}, "another owner at the end": {"effect-worker:00", 2}, "the owner of before": {first["dispatch_owner"], 2},
		} {
			code, out = e.settle("tok-alice", id, map[string]any{"dispatch_owner": c.owner, "dispatch_generation": c.gen}, "succeeded", `,"result":1`)
			e.expect(name, code, out, http.StatusConflict, "lease_lost")
		}
		code, out = e.settle("tok-alice", id, second, "failed", `,"reason":"no"`)
		e.expect("another outcome", code, out, http.StatusConflict, "lease_lost")
		code, out = e.settle("tok-alice", id, second, "succeeded", `,"result":2`)
		e.expect("another result", code, out, http.StatusConflict, "lease_lost")
		if n := e.count(id, proof.EventTargetReported); n != 1 {
			t.Errorf("%d outcomes are recorded", n)
		}
	})
}

// The fence token of a resource grows from claim to claim, across runs.
func TestEffectFenceTokensGrow(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		var last protocol.FenceToken
		for i := range 3 {
			id := e.ready(fmt.Sprint("k", i), `,"resource_key":"account:7"`)
			claim := e.claimed(id)
			tok, err := protocol.ParseFenceToken(claim["fence_token"].(string))
			if err != nil || tok.Epoch <= last.Epoch || i > 0 && tok.ResourceKey != last.ResourceKey {
				t.Errorf("claim %d: %+v after %+v, %v", i, tok, last, err)
			}
			last = tok
			other := e.ready(fmt.Sprint("other", i), `,"resource_key":"account:7"`)
			code, out := e.claim("tok-alice", other)
			e.expect("the resource is held", code, out, http.StatusConflict, "resource_conflict")
			outcome := []string{"succeeded", "failed", "succeeded"}[i]
			if code, out := e.settle("tok-alice", id, claim, outcome, `,"reason":"r"`); code != http.StatusOK {
				t.Fatalf("settle: %d %v", code, out)
			}
		}
		if v := e.srv.guards.Concurrency.Version(t.Context(), last.ResourceKey); v != 2 {
			t.Errorf("the version is %d after two successes and a failure", v)
		}
		// Without a resource the token grows with the attempts of the run.
		id := e.ready("plain", "")
		if tok, err := protocol.ParseFenceToken(e.claimed(id)["fence_token"].(string)); err != nil || tok.ResourceKey != "run:"+id || tok.Epoch != 1 {
			t.Errorf("the token without a lock: %+v, %v", tok, err)
		}
	})
}

// An unknown outcome keeps the lock: the write may still arrive.
func TestEffectUncertainKeepsTheLock(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		id := e.ready("k", `,"resource_key":"r"`)
		if code, out := e.settle("tok-alice", id, e.claimed(id), "uncertain", `,"reason":"no answer"`); code != http.StatusOK || out["outcome"] != "uncertain" || out["receipt"] != nil {
			t.Fatalf("settle: %d %v", code, out)
		}
		code, out := e.claim("tok-alice", e.ready("k2", `,"resource_key":"r"`))
		e.expect("the lock", code, out, http.StatusConflict, "resource_conflict")
	})
}

func TestEffectTenantsAndAgents(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		id := e.ready("k", "")
		claim := map[string]any{"dispatch_owner": "effect-worker:x", "dispatch_generation": 1}
		ask := func(token, id string) map[string]int {
			out := map[string]int{}
			out["claim"], _ = e.claim(token, id)
			out["settle"], _ = e.settle(token, id, claim, "succeeded", "")
			out["reconcile"], _ = e.reconcile(token, id, `{"verdict":"succeeded","reason":"r"}`)
			return out
		}
		check := func(when string) {
			for token, want := range map[string]int{"tok-eve": http.StatusNotFound, "tok-op2": http.StatusNotFound, "tok-bob": http.StatusForbidden, "": http.StatusUnauthorized} {
				for what, code := range ask(token, id) {
					if code != want {
						t.Errorf("%s, %s by %q: %d, want %d", when, what, token, code, want)
					}
				}
			}
		}
		check("prepared")
		if run := e.run(id); run.State != store.StateRetryableConflict || run.DispatchGeneration != 0 {
			t.Errorf("somebody else changed the run: %s", run.State)
		}
		claim = e.claimed(id)
		check("claimed") // even with the owner and the generation in hand
		if run := e.run(id); run.State != store.StateDispatched {
			t.Errorf("somebody else changed the run: %s", run.State)
		}
		// The same key is another operation for another agent, and in another tenant.
		for _, token := range []string{"tok-bob", "tok-eve"} {
			if code, out := e.prepare(token, "k", ""); code != http.StatusOK || out["run_id"] == id || out["decision"] != "claim" {
				t.Errorf("%s with the same key: %d %v", token, code, out)
			}
		}
	})
}

// The worker crashed: nobody carries the effect out again before the target was asked.
func TestEffectCrashAndReconcile(t *testing.T) {
	onEffects(t, config.TargetConfig{AllowTimedAbsentRetry: true}, func(t *testing.T, e *effects) {
		crash := func(key string) (string, string) {
			id := e.ready(key, "")
			e.claimed(id)
			if code, out := e.prepare("tok-alice", key, ""); code != http.StatusOK || out["decision"] != "in_flight" {
				t.Errorf("while the claim holds: %d %v", code, out)
			}
			e.pass(61 * time.Second)
			code, out := e.prepare("tok-alice", key, "")
			if code != http.StatusOK || out["decision"] != "uncertain" || out["quiet_at"] == "" {
				t.Fatalf("after the claim: %d %v", code, out)
			}
			code, blocked := e.claim("tok-alice", id)
			e.expect("a blind retry", code, blocked, http.StatusConflict, "blocked_blind_replay")
			return id, out["server_time"].(string)
		}
		say := func(id, verdict, after string) (int, map[string]any) {
			return e.reconcile("tok-alice", id, fmt.Sprintf(`{"verdict":%q,"reason":"read the ledger","evidence":{"row":7},"observed_after":%q}`, verdict, after))
		}

		id, at := crash("there")
		if code, out := say(id, "inconclusive", at); code != http.StatusOK || out["state"] != store.StateUncertain || out["decision"] != "uncertain" {
			t.Errorf("inconclusive: %d %v", code, out)
		}
		code, out := say(id, "succeeded", at)
		if code != http.StatusOK || out["state"] != store.StateReconciled || out["outcome"] != "succeeded" {
			t.Fatalf("succeeded: %d %v", code, out)
		}
		e.checkReceipt(out)
		if e.count(id, proof.EventProbeConfirmedCommitted) != 0 || e.count(id, proof.EventOutcomeClaimed) != 2 {
			t.Error("the word of the caller is recorded as a probe of Seigo")
		}
		code, out = e.claim("tok-alice", id)
		e.expect("claim", code, out, http.StatusConflict, "already_settled")

		id, early := crash("absent")
		code, out = say(id, "confirmed_absent", early)
		e.expect("absent too early", code, out, http.StatusConflict, "quiescence_pending")
		e.pass(time.Minute)
		// Late now, but what was seen was seen early.
		code, out = say(id, "confirmed_absent", early)
		e.expect("an old observation", code, out, http.StatusConflict, "quiescence_pending")
		_, now := e.prepare("tok-alice", "absent", "")
		if code, out = say(id, "confirmed_absent", now["server_time"].(string)); code != http.StatusOK || out["decision"] != "claim" || out["state"] != store.StateUncertain {
			t.Fatalf("absent: %d %v", code, out)
		}
		again := e.claimed(id)
		if again["dispatch_generation"] != float64(2) {
			t.Errorf("the retry: %v", again)
		}
		e.pass(3 * time.Minute) // it crashes as well
		_, now = e.prepare("tok-alice", "absent", "")
		code, out = e.claim("tok-alice", id)
		e.expect("the finding of the first attempt", code, out, http.StatusConflict, "blocked_blind_replay")
		e.pass(time.Minute)
		_, now = e.prepare("tok-alice", "absent", "")
		if code, out = say(id, "confirmed_absent", now["server_time"].(string)); code != http.StatusOK || out["state"] != store.StateReconciled || out["outcome"] != "failed" {
			t.Errorf("absent without a retry left: %d %v", code, out)
		}
		e.checkReceipt(out)
	})
}

// Without allow_timed_absent_retry an absent effect ends the run, and a pivot is left
// to an operator.
func TestEffectAbsentWithoutRetry(t *testing.T) {
	probe := &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: "http://127.0.0.1:1/{{.run_id}}"}
	for _, c := range []struct {
		name   string
		target config.TargetConfig
		state  string
		driver bool
	}{
		{"plain", config.TargetConfig{}, store.StateReconciled, false},
		{"pivot", config.TargetConfig{Effect: "pivot", Reconcile: probe}, store.StateUncertain, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, err := store.OpenTestCopy(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			e := newEffects(t, c.target, st)
			_, out := e.prepare("tok-alice", "k", "")
			id := out["run_id"].(string)
			if c.driver { // a pivot always waits for a person
				e.srv.drivers = map[string]reconcile.Driver{"db": verdictOf(func() reconcile.Verdict { return reconcile.VerdictConfirmedAbsent })}
				if code, out := e.do("tok-op", "POST", "/v1/runs/"+id+"/approve", "{}"); code != http.StatusOK {
					t.Fatalf("approve: %d %v", code, out)
				}
			}
			if code, out := e.settle("tok-alice", id, e.claimed(id), "uncertain", `,"reason":"no answer"`); code != http.StatusOK {
				t.Fatalf("settle: %d %v", code, out)
			}
			e.pass(time.Minute)
			_, now := e.prepare("tok-alice", "k", "")
			body := fmt.Sprintf(`{"verdict":"confirmed_absent","reason":"r","observed_after":%q}`, now["server_time"])
			if code, out := e.reconcile("tok-alice", id, body); code != http.StatusOK || out["state"] != c.state {
				t.Errorf("reconcile: %d %v", code, out)
			}
			if c.driver {
				if code, out := e.reconcile("tok-op", id, body); code != http.StatusOK || out["outcome"] != "failed" {
					t.Errorf("reconcile by the operator: %d %v", code, out)
				}
			}
		})
	}
}

// When Seigo can ask the target itself, the word of the caller does not count.
func TestEffectProbeOverrulesTheCaller(t *testing.T) {
	onEffects(t, config.TargetConfig{Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: "http://127.0.0.1:1/{{.run_id}}"}}, func(t *testing.T, e *effects) {
		verdict := reconcile.VerdictInconclusive
		e.srv.drivers = map[string]reconcile.Driver{"db": verdictOf(func() reconcile.Verdict { return verdict })}
		id := e.ready("k", "")
		e.settle("tok-alice", id, e.claimed(id), "uncertain", `,"reason":"no answer"`)
		if code, out := e.reconcile("tok-alice", id, `{"verdict":"succeeded","reason":"trust me"}`); code != http.StatusOK || out["state"] != store.StateUncertain {
			t.Errorf("the probe does not know: %d %v", code, out)
		}
		verdict = reconcile.VerdictConfirmedCommitted
		code, out := e.reconcile("tok-alice", id, `{"verdict":"failed","reason":"trust me"}`)
		if code != http.StatusOK || out["outcome"] != "succeeded" || !strings.HasPrefix(e.run(id).ReconciliationActor, "seigo-auto:") {
			t.Errorf("the probe knows: %d %v", code, out)
		}
	})
}

func TestEffectApproval(t *testing.T) {
	onEffects(t, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: config.StringList{"amount > 1"}, DenyIf: config.StringList{"amount > 100"}}}, func(t *testing.T, e *effects) {
		code, out := e.prepare("tok-alice", "k", "")
		if code != http.StatusAccepted || out["decision"] != "approval_required" || out["state"] != store.StateAwaitingApproval {
			t.Fatalf("prepare: %d %v", code, out)
		}
		id := out["run_id"].(string)
		code, out = e.claim("tok-alice", id)
		e.expect("claim before the approval", code, out, http.StatusConflict, "approval_required")
		if code, _ := e.do("tok-alice", "POST", "/v1/runs/"+id+"/approve", "{}"); code != http.StatusForbidden {
			t.Errorf("the agent approves: %d", code)
		}
		if code, out := e.do("tok-op", "POST", "/v1/runs/"+id+"/approve", "{}"); code != http.StatusOK || e.run(id).State != store.StateAwaitingApproval {
			t.Fatalf("approve: %d %v", code, out)
		}
		if code, _ := e.do("tok-op", "POST", "/v1/runs/"+id+"/approve", "{}"); code != http.StatusConflict {
			t.Errorf("approve again: %d", code)
		}
		if code, out := e.prepare("tok-alice", "k", ""); code != http.StatusOK || out["decision"] != "claim" {
			t.Errorf("prepare after the approval: %d %v", code, out)
		}
		if code, out := e.settle("tok-alice", id, e.claimed(id), "succeeded", ""); code != http.StatusOK {
			t.Errorf("settle: %d %v", code, out)
		}

		code, out = e.do("tok-alice", "POST", "/v1/effects/prepare", `{"idempotency_key":"big","target":"db","action":"transfer","input":{"amount":500}}`)
		e.expect("denied", code, out, http.StatusForbidden, "policy_denied")
		code, out = e.claim("tok-alice", out["run_id"].(string))
		e.expect("claim of a denied effect", code, out, http.StatusConflict, "already_settled")

		// An operator who says no ends it.
		_, out = e.prepare("tok-alice", "no", "")
		id = out["run_id"].(string)
		e.do("tok-op", "POST", "/v1/runs/"+id+"/approve", "{}")
		if code, _ := e.do("tok-op", "POST", "/v1/runs/"+id+"/deny", "{}"); code != http.StatusOK {
			t.Errorf("deny: %d", code)
		}
		code, out = e.claim("tok-alice", id)
		e.expect("claim after the denial", code, out, http.StatusConflict, "already_settled")
	})
}

// An approval counts only with its signature, and only for the input it was given for.
func TestEffectApprovalIsVerified(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := newEffects(t, config.TargetConfig{RequireApproval: true}, st)
	_, out := e.prepare("tok-alice", "k", "")
	run := e.run(out["run_id"].(string))
	ev := proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventApproved, TimestampUTC: e.srv.nowUTC(), Actor: "op"}
	ev.Details = map[string]any{"input_hash": "of something else"}
	if _, err := st.AppendEvent(context.Background(), e.srv.identity, ev); err != nil {
		t.Fatal(err)
	}
	code, out := e.claim("tok-alice", run.ID)
	e.expect("approval of another input", code, out, http.StatusConflict, "approval_required")
	stranger, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ev.Details = map[string]any{"input_hash": run.InputHash}
	if _, err := st.AppendEvent(context.Background(), stranger, ev); err != nil {
		t.Fatal(err)
	}
	if code, out := e.claim("tok-alice", run.ID); code == http.StatusOK || e.run(run.ID).DispatchGeneration != 0 {
		t.Errorf("approval with another key: %d %v", code, out)
	}
}

func TestEffectRequests(t *testing.T) {
	onEffects(t, config.TargetConfig{AllowTools: config.AllowList{"transfer"}}, func(t *testing.T, e *effects) {
		for name, c := range map[string]struct {
			body string
			code int
			err  string
		}{
			"no key":         {`{"target":"db","action":"transfer"}`, 400, "invalid_request"},
			"no action":      {`{"idempotency_key":"a","target":"db"}`, 400, "invalid_request"},
			"unknown field":  {`{"idempotency_key":"a","target":"db","action":"transfer","force":true}`, 400, "invalid_request"},
			"double field":   {`{"idempotency_key":"a","target":"db","action":"transfer","input":{"a":1,"a":2}}`, 400, "invalid_request"},
			"a list":         {`{"idempotency_key":"a","target":"db","action":"transfer","input":[1]}`, 400, "invalid_request"},
			"space":          {`{"idempotency_key":"a","target":"db","action":"trans fer"}`, 400, "invalid_request"},
			"attribute":      {`{"idempotency_key":"a","target":"db","action":"transfer","search_attributes":{"x":"1"}}`, 400, "invalid_search_attribute"},
			"callback":       {`{"idempotency_key":"a","target":"db","action":"transfer","callback_url":"http://10.0.0.1/"}`, 400, "invalid_callback_url"},
			"unknown target": {`{"idempotency_key":"a","target":"dbx","action":"transfer"}`, 404, "unknown_target"},
			"other action":   {`{"idempotency_key":"a","target":"db","action":"drop"}`, 403, "tool_not_allowed"},
			"http target":    {`{"idempotency_key":"a","target":"web","action":"transfer"}`, 400, "not_a_worker_target"},
		} {
			code, out := e.do("tok-alice", "POST", "/v1/effects/prepare", c.body)
			e.expect(name, code, out, c.code, c.err)
		}
		code, out := e.do("tok-bob", "POST", "/v1/effects/prepare", `{"idempotency_key":"a","target":"web","action":"transfer"}`)
		e.expect("not granted", code, out, http.StatusForbidden, "target_not_granted")
		id := e.ready("k", "")
		code, out = e.do("tok-alice", "POST", "/v1/effects/prepare", `{"idempotency_key":"k","target":"db","action":"transfer","input":{"amount":6}}`)
		e.expect("the key of another effect", code, out, http.StatusUnprocessableEntity, "idempotency_conflict")
		code, out = e.do("tok-alice", "POST", "/v1/effects/"+id+"/claim", `{"force":true}`)
		e.expect("claim with a field", code, out, 400, "invalid_request")
		claim := e.claimed(id)
		for _, body := range []string{settlement(claim, "done", ""), settlement(claim, "failed", ""), `{"outcome":"succeeded"}`, settlement(claim, "succeeded", `,"x":1`)} {
			code, out = e.do("tok-alice", "POST", "/v1/effects/"+id+"/settle", body)
			e.expect(body, code, out, 400, "invalid_request")
		}
		e.settle("tok-alice", id, claim, "uncertain", `,"reason":"r"`)
		future := e.clock.now().Add(time.Hour).Format(time.RFC3339Nano)
		for _, body := range []string{`{"verdict":"maybe","reason":"r"}`, `{"verdict":"succeeded"}`, `{"verdict":"confirmed_absent","reason":"r"}`,
			`{"verdict":"confirmed_absent","reason":"r","observed_after":"` + future + `"}`} {
			code, out = e.reconcile("tok-alice", id, body)
			e.expect(body, code, out, 400, "invalid_request")
		}
	})
}

// Runs of the proxy and runs of workers do not mix: neither is ever handled by the
// routes of the other.
func TestEffectsAndProxyRunsDoNotMix(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		for _, path := range []string{"/proxy/db/x", "/mcp/db"} {
			if code, _ := e.do("tok-alice", "POST", path, callTool("transfer")); code != http.StatusNotFound {
				t.Errorf("%s: %d", path, code)
			}
		}
		e.do("tok-alice", "POST", "/proxy/web/x", `{"a":1}`)
		sent := theRun(t, e.be)
		code, out := e.claim("tok-alice", sent.ID)
		e.expect("claim of a proxy run", code, out, http.StatusConflict, "not_an_effect")
		// The target was made an HTTP target after the effect was prepared.
		id := e.ready("k", "")
		e.srv.cfg = effectsConfig(config.TargetConfig{})
		e.srv.cfg.Targets["db"] = config.TargetConfig{BaseURL: "http://127.0.0.1:1", Policy: &config.PolicyConfig{Default: config.DefaultAllow}}
		code, out = e.claim("tok-alice", id)
		e.expect("claim after the change", code, out, http.StatusConflict, "not_a_worker_target")
	})
}

// A new server finds the claim of a worker, which runs on elsewhere, and its lock.
func TestEffectClaimOutlivesTheServer(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		e := newEffects(t, config.TargetConfig{}, be)
		id := e.ready("k", `,"resource_key":"r"`)
		claim := e.claimed(id)
		e.srv.guards.Concurrency = concurrency.NewControllerWithBackend(be)
		if _, out := e.prepare("tok-alice", "k", `,"resource_key":"r"`); out["decision"] != "in_flight" {
			t.Fatalf("the worker is taken for dead: %v", out)
		}
		if code, out := e.settle("tok-alice", id, claim, "succeeded", ""); code != http.StatusOK || out["fence_warning"] != nil {
			t.Errorf("settle: %d %v", code, out)
		}
		if v := e.srv.guards.Concurrency.Version(t.Context(), lockOf(t, claim)); v != 1 {
			t.Errorf("the version is %d", v)
		}
	})
}

// verdictOf is a probe that answers with what it is told.
type verdictOf func() reconcile.Verdict

func (verdictOf) Name() string { return "test" }

func (f verdictOf) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Driver: "test", Verdict: f(), Reason: "as the test says"}
}

func TestEffectHeartbeat(t *testing.T) {
	onEffects(t, config.TargetConfig{Timeouts: config.Timeouts{AttemptTimeout: "60s", HeartbeatTimeout: "5s"}}, func(t *testing.T, e *effects) {
		id := e.ready("k", "")
		claim := e.claimed(id)
		beat := fmt.Sprintf(`{"dispatch_owner":%q,"dispatch_generation":1}`, claim["dispatch_owner"])
		for range 3 {
			e.pass(4 * time.Second)
			if code, out := e.do("tok-alice", "POST", "/v1/runs/"+id+"/heartbeat", beat); code != http.StatusOK {
				t.Fatalf("heartbeat: %d %v", code, out)
			}
		}
		e.pass(6 * time.Second)
		if _, out := e.prepare("tok-alice", "k", ""); out["decision"] != "uncertain" {
			t.Errorf("after the silence: %v", out)
		}
		code, out := e.settle("tok-alice", id, claim, "failed", `,"reason":"declined"`)
		e.expect("the worker is late", code, out, http.StatusConflict, "lease_lost")
		if detail, _ := out["detail"].(string); !strings.Contains(detail, "not recorded") || strings.Contains(detail, "settled without") || !strings.Contains(detail, store.StateUncertain) {
			t.Errorf("the answer to a worker that is late: %q", detail)
		}
		// A success is what the run waits for, and somebody else cannot claim it.
		code, out = e.settle("tok-alice", id, map[string]any{"dispatch_owner": "effect-worker:00", "dispatch_generation": 1}, "succeeded", "")
		e.expect("another owner", code, out, http.StatusConflict, "lease_lost")
		for _, repeated := range []bool{false, true} { // the answer to the first can be lost
			code, out = e.settle("tok-alice", id, claim, "succeeded", `,"result":{"written":true}`)
			if code != http.StatusOK || out["state"] != store.StateReconciled || out["outcome"] != "succeeded" {
				t.Errorf("the worker is late with a success (repeated: %v): %d %v", repeated, code, out)
			}
			e.checkReceipt(out)
		}
		if run := e.run(id); run.TargetOutput != `{"written":true}` || e.count(id, proof.EventReconciled) != 1 {
			t.Errorf("%+v", run)
		}
	})
}

// Every check of a claim is made when it is claimed.
func TestEffectClaimChecksAgain(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		id := e.ready("k", "")
		e.cfg.AgentTargets["alice"] = []string{"web"}
		code, out := e.claim("tok-alice", id)
		e.expect("the grant is gone", code, out, http.StatusForbidden, "target_not_granted")
		if e.count(id, proof.EventDispatched) != 0 {
			t.Error("the claim was used")
		}
	})
}

func TestEffectAnswersCarryNoOwnerAfterwards(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		id := e.ready("k", "")
		claim := e.claimed(id)
		r := httptest.NewRequest("POST", "/v1/effects/"+id+"/claim", nil)
		r.Header.Set("Authorization", "Bearer tok-alice")
		rec := httptest.NewRecorder()
		testintent.Add(r)
		e.srv.ServeHTTP(rec, r)
		if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), claim["dispatch_owner"].(string)) {
			t.Errorf("a claim that lost learns the owner: %d %s", rec.Code, rec.Body)
		}
	})
}

// With concurrency_mode fifo a claim waits in line for its resource, and the settlement
// of the one before it lets it in.
func TestEffectClaimsWaitInLine(t *testing.T) {
	onEffects(t, config.TargetConfig{}, func(t *testing.T, e *effects) {
		cfg := effectsConfig(config.TargetConfig{})
		cfg.ConcurrencyMode = "fifo"
		e.srv = v07Server(t, Options{Config: cfg, Store: e.be, Auth: AuthConfig{AgentTokens: map[string]string{"tok-alice": "alice"}}})
		first, second := e.ready("a", `,"resource_key":"r"`), e.ready("b", `,"resource_key":"r"`)
		held := e.claimed(first)
		type answer struct {
			code int
			out  map[string]any
		}
		got := make(chan answer, 1)
		go func() {
			code, out := e.claim("tok-alice", second)
			got <- answer{code, out}
		}()
		select {
		case a := <-got:
			t.Fatalf("the second claim did not wait: %d %v", a.code, a.out)
		case <-time.After(200 * time.Millisecond):
		}
		if code, out := e.settle("tok-alice", first, held, "succeeded", ""); code != http.StatusOK {
			t.Fatalf("settle: %d %v", code, out)
		}
		a := <-got
		if a.code != http.StatusOK || a.out["fence_token"] == held["fence_token"] {
			t.Errorf("the second claim: %d %v", a.code, a.out)
		}
	})
}
