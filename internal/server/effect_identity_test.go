package server

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func payTarget(base string) config.TargetConfig {
	return config.TargetConfig{BaseURL: base, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"customer_id", "invoice_id"}}
}

func openPay(t *testing.T, now *clock) *phaseCEnv {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.Config.Targets = map[string]config.TargetConfig{"pay": payTarget(base)}
		if now != nil {
			o.Now = now.now
		}
	})
	return e
}

func (e *phaseCEnv) pay(t *testing.T, token, key, body string) (int, map[string]any) {
	t.Helper()
	return e.req(t, "POST", "/proxy/pay/refunds", token, body, map[string]string{"X-Seigo-Key": key})
}

// An agent is restored from a checkpoint. It does not know that it paid, so it makes a
// new key, and writes the note in other words. The payment waits for an operator.
func TestNearDuplicateAfterACheckpointRestoreIsHeld(t *testing.T) {
	e := openPay(t, nil)
	const agent, other, op = "agent-test-token", "agent2-token", "operator-test-token"
	code, first := e.pay(t, agent, "before", `{"customer_id":"cus_1","invoice_id":42,"amount":10,"note":"refund"}`)
	if code != http.StatusOK || e.applied.Load() != 1 {
		t.Fatalf("the first call: %d %v", code, first)
	}
	runs, err := e.st.ListRuns(t.Context(), 100)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs: %v", len(runs), err)
	}
	run1 := runs[0]

	code, held := e.pay(t, agent, "after", `{"customer_id":"cus_1","invoice_id":"42","amount":10.00,"note":"Refund for the customer"}`)
	if code != http.StatusAccepted || held["approval_required"] != true || held["limit_class"] != "effect_identity" || e.applied.Load() != 1 {
		t.Fatalf("the second call: %d %v, %d payments", code, held, e.applied.Load())
	}
	if strings.Contains(fmt.Sprint(held), run1.ID) {
		t.Errorf("the answer names the other run: %v", held)
	}
	events, err := e.st.ListEvents(t.Context(), held["run_id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(events, func(ev proof.Event) bool { return ev.EventType == effectkernel.EventNearDuplicate })
	if i < 0 || events[i].Details["same_effect_as"] != run1.ID {
		t.Errorf("no event for the operator names %s: %+v", run1.ID, events)
	}
	// The key that is known already gets the answer of its own run.
	if code, _ := e.pay(t, agent, "before", `{"customer_id":"cus_1","invoice_id":42,"amount":10,"note":"refund"}`); code != http.StatusOK || e.applied.Load() != 1 {
		t.Errorf("the first call again: %d", code)
	}
	// Another agent of the tenant does not get around it.
	if code, _ := e.pay(t, other, "colleague", `{"customer_id":"cus_1","invoice_id":42,"amount":10}`); code != http.StatusAccepted {
		t.Errorf("another agent: %d", code)
	}
	if code, _ := e.pay(t, agent, "next", `{"customer_id":"cus_1","invoice_id":43,"amount":10}`); code != http.StatusOK || e.applied.Load() != 2 {
		t.Errorf("another invoice: %d", code)
	}
	if code, out := e.pay(t, agent, "unclear", `{"customer_id":"cus_1","amount":10}`); code != http.StatusAccepted || e.applied.Load() != 2 {
		t.Errorf("a call that does not say which invoice: %d %v", code, out)
	}
	// An operator who knows better sends it.
	if code, out := e.req(t, "POST", "/v1/runs/"+held["run_id"].(string)+"/approve", op, "{}", nil); code != http.StatusOK || e.applied.Load() != 3 {
		t.Errorf("approve: %d %v, %d payments", code, out, e.applied.Load())
	}
}

func TestNearDuplicateAfterTheWindow(t *testing.T) {
	now := &clock{at: time.Now().UTC()}
	e := openPay(t, now)
	body := `{"customer_id":"cus_1","invoice_id":42}`
	for i, c := range []struct {
		later time.Duration
		want  int
	}{{0, http.StatusOK}, {23 * time.Hour, http.StatusAccepted}} {
		now.add(c.later)
		if code, out := e.pay(t, "agent-test-token", fmt.Sprint("k", i), body); code != c.want {
			t.Fatalf("call %d: %d %v", i, code, out)
		}
	}
	// The second one waits, so it still stands in the way when the first is long over.
	now.add(48 * time.Hour)
	if code, _ := e.pay(t, "agent-test-token", "k2", body); code != http.StatusAccepted {
		t.Fatalf("while another one waits: %d", code)
	}
}

// Twelve sessions with one memory make twelve keys at the same time.
func TestNearDuplicatesAtTheSameTime(t *testing.T) {
	e := openPay(t, nil)
	var sent, held atomic.Int32
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			switch code, out := e.pay(t, "agent-test-token", fmt.Sprint("k", i), fmt.Sprintf(`{"customer_id":"cus_1","invoice_id":42,"n":%d}`, i)); code {
			case http.StatusOK:
				sent.Add(1)
			case http.StatusAccepted:
				held.Add(1)
			default:
				t.Errorf("%d %v", code, out)
			}
		})
	}
	wg.Wait()
	if sent.Load() != 1 || held.Load() != 11 || e.applied.Load() != 1 {
		t.Fatalf("%d sent, %d held, %d payments", sent.Load(), held.Load(), e.applied.Load())
	}
}

// A call that the policy refuses is no payment, and does not stand in the way of one.
// A target in another currency than the policy names is one of these.
func TestRefusedCallIsNoDuplicate(t *testing.T) {
	e := openPay(t, nil)
	tgt := e.s.cfg.Targets["pay"]
	tgt.Policy = &config.PolicyConfig{Default: config.DefaultAllow, Currency: "EUR", DenyIf: []string{"amount > 0.3"}}
	e.s.cfg.Targets["pay"] = tgt
	for i, c := range []struct {
		amount, currency string
		want             int
	}{
		{"0.30000000000000001", "EUR", http.StatusForbidden}, // as a float64 this is 0.3
		{"0.3", "USD", http.StatusForbidden},
		{"0.3", "euro", http.StatusForbidden},
		{"0.3", "", http.StatusForbidden},
		{"0.3", "eur", http.StatusOK},
	} {
		body := fmt.Sprintf(`{"customer_id":"cus_1","invoice_id":42,"amount":%s,"currency":%q}`, c.amount, c.currency)
		if c.currency == "" {
			body = fmt.Sprintf(`{"customer_id":"cus_1","invoice_id":42,"amount":%s}`, c.amount)
		}
		if code, out := e.pay(t, "agent-test-token", fmt.Sprint("k", i), body); code != c.want {
			t.Errorf("%+v: %d %v", c, code, out)
		}
	}
	if e.applied.Load() != 1 {
		t.Errorf("%d payments", e.applied.Load())
	}
}

// What the policy judges is what the worker sent, and not its canonical form, which
// has 0.1 for both of these amounts.
func TestWorkerAmountIsExact(t *testing.T) {
	e := newEffects(t, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 0.1"}}}, nil)
	for amount, want := range map[string]int{"0.1": http.StatusOK, "0.10000000000000001": http.StatusForbidden} {
		if code, out := e.do("tok-bob", "POST", "/v1/effects/prepare", `{"idempotency_key":"k`+amount+`","target":"db","action":"transfer","input":{"amount":`+amount+`}}`); code != want {
			t.Errorf("%s: %d %v, want %d", amount, code, out, want)
		}
	}
}

// The same for an effect that a worker carries out, and for a new tool call.
func TestNearDuplicateOfAWorkerEffect(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		e := newEffects(t, config.TargetConfig{ToolEffectIdentity: map[string]config.IdentityFields{"transfer": {"amount"}}}, open())
		e.claimed(e.ready("one", ""))
		if code, out := e.prepare("tok-bob", "two", ""); code != http.StatusAccepted || out["state"] != store.StateAwaitingApproval {
			t.Fatalf("the same effect from another worker: %d %v", code, out)
		}
		if code, out := e.do("tok-eve", "POST", "/v1/effects/prepare", `{"idempotency_key":"one","target":"db","action":"transfer","input":{"amount":5}}`); code != http.StatusOK {
			t.Fatalf("another tenant: %d %v", code, out)
		}
	})
}
