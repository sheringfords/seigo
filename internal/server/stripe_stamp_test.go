package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// fakeStripe keeps the objects it creates with their metadata, like Stripe.
type fakeStripe struct {
	mu      sync.Mutex
	bodies  []string
	objects []map[string]any
	drop    string // "before" or "after" the write; "" answers
	account string
}

func (f *fakeStripe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet {
		if r.Header.Get("Stripe-Account") != f.account {
			_, _ = w.Write([]byte(`{"has_more":false,"data":[]}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"has_more": false, "data": append([]map[string]any{}, f.objects...)})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	f.bodies = append(f.bodies, string(raw))
	if f.drop == "before" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	form, _ := url.ParseQuery(string(raw))
	meta := map[string]string{}
	for k, v := range form {
		if name, ok := strings.CutPrefix(k, "metadata["); ok {
			meta[strings.TrimSuffix(name, "]")] = v[0]
		}
	}
	f.account = r.Header.Get("Stripe-Account")
	f.objects = append(f.objects, map[string]any{"id": "re_1", "status": "succeeded", "metadata": meta})
	if f.drop == "after" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte(`{"id":"re_1"}`))
}

func TestStripeStampMakesAbsenceProvable(t *testing.T) {
	stripe := &fakeStripe{}
	up := httptest.NewServer(stripe)
	defer up.Close()
	target := func(stamp bool, effect string) config.TargetConfig {
		return config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, AllowTools: []string{}, Effect: effect, DedupeRetention: map[string]string{"idempotent": "24h"}[effect],
			Reconcile: &config.ReconcileConfig{Driver: "stripe", BaseURL: up.URL, Resource: "refunds", StampMetadata: stamp}}
	}
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{"on": target(true, ""), "off": target(false, ""), "idem": target(true, "idempotent")}, nil)
	verdict := func(runID string) string {
		_, _, out := send(t, ts.URL+"/v1/runs/"+runID+"/probe", "application/json", `{}`)
		probe, _ := out["probe"].(map[string]any)
		v, _ := probe["verdict"].(string)
		return v
	}
	const account = "acct_shop"
	call := func(target, path, body string) (int, http.Header, map[string]any) {
		return send(t, ts.URL+"/proxy/"+target+path, formType, body, "Stripe-Account", account)
	}

	stripe.drop = "before"
	_, h, _ := call("on", "/v1/refunds", "charge=ch_1")
	sent, _ := url.ParseQuery(stripe.bodies[0])
	if sent.Get("metadata[seigo_run_id]") != h.Get("X-Seigo-Run-Id") || sent.Get("metadata[seigo_key]") == "" || sent.Get("charge") != "ch_1" {
		t.Fatalf("not stamped: %v", sent)
	}
	if v := verdict(h.Get("X-Seigo-Run-Id")); v != "CONFIRMED_ABSENT" {
		t.Errorf("a stamped call that never arrived: %q", v)
	}
	if _, h, _ = call("off", "/v1/refunds", "charge=ch_2"); strings.Contains(stripe.bodies[1], "seigo") {
		t.Errorf("stamped without being asked: %s", stripe.bodies[1])
	}
	if v := verdict(h.Get("X-Seigo-Run-Id")); v != "INCONCLUSIVE" {
		t.Errorf("an unstamped call: %q", v)
	}
	// The probe lists refunds; a charge would never be found there.
	if _, h, _ = call("on", "/v1/charges", "amount=1"); strings.Contains(stripe.bodies[2], "seigo") {
		t.Errorf("a call to another resource was stamped: %s", stripe.bodies[2])
	}
	if v := verdict(h.Get("X-Seigo-Run-Id")); v != "INCONCLUSIVE" {
		t.Errorf("a call to another resource: %q", v)
	}
	// Stripe refuses a repeated idempotency key with another body.
	call("idem", "/v1/refunds", "charge=ch_3")
	call("idem", "/v1/refunds", "charge=ch_3")
	if n := len(stripe.bodies); n != 5 || stripe.bodies[3] != stripe.bodies[4] || !strings.Contains(stripe.bodies[4], "seigo_run_id") {
		t.Errorf("the retry sent other bytes: %q", stripe.bodies[3:])
	}

	stripe.drop = "after"
	_, h, _ = call("on", "/v1/refunds", "charge=ch_4")
	if v := verdict(h.Get("X-Seigo-Run-Id")); v != "CONFIRMED_COMMITTED" {
		t.Errorf("the refund exists: %q", v)
	}
	n := len(stripe.bodies)
	for _, body := range []string{"charge=ch_5&metadata[seigo_key]=x", "charge=ch_5&metadata[seigo_run_id]=x"} {
		if code, _, out := call("on", "/v1/refunds", body); code != http.StatusBadRequest || len(stripe.bodies) != n {
			t.Errorf("%s: %d %v", body, code, out)
		}
	}
}

// TestStripeStampCannotBeErasedOrForged: no write to a target with the Stripe
// probe can touch the fields by which the probe recognises a run. Otherwise an
// update of the refund would make it look absent, and it would be sent again.
func TestStripeStampCannotBeErasedOrForged(t *testing.T) {
	stripe := &fakeStripe{}
	up := httptest.NewServer(stripe)
	defer up.Close()
	target := func(stamp bool, key string) config.TargetConfig {
		return config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, Reconcile: &config.ReconcileConfig{Driver: "stripe", BaseURL: up.URL, Resource: "refunds", StampMetadata: stamp, MetadataKey: key}}
	}
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{"on": target(true, ""), "off": target(false, ""), "named": target(true, "op_key"), "other": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}}, nil)
	for _, c := range []struct{ target, path, contentType, body string }{
		{"on", "/v1/refunds/re_1", formType, "metadata[seigo_key]="},
		{"on", "/v1/refunds/re_1", formType, "metadata[seigo_key]=sk1_other"},
		{"on", "/v1/refunds/re_1", formType, "metadata[seigo_run_id]=run_other"},
		{"on", "/v1/refunds/re_1", formType, "metadata="}, // erases every field
		{"on", "/v1/refunds/re_1", formType, "metadata[seigo_key][x]=1"},
		{"on", "/v1/refunds/re_1?metadata[seigo_key]=", formType, "reason=x"},
		{"on", "/v1/refunds/re_1", "application/json", `{"metadata":{"seigo_key":null}}`},
		{"on", "/v1/refunds/re_1", "application/json", `{"metadata":null}`},
		{"on", "/v1/charges", formType, "refund_data[metadata][seigo_key]=x"},
		{"on", "/v1/charges", "application/json", `{"items":[{"metadata":{"seigo_run_id":"x"}}]}`},
		{"off", "/v1/refunds/re_1", formType, "metadata[seigo_key]=x"},
		{"named", "/v1/refunds/re_1", formType, "metadata[op_key]="},
	} {
		if code, _, out := send(t, ts.URL+"/proxy/"+c.target+c.path, c.contentType, c.body); code != http.StatusBadRequest || len(stripe.bodies) != 0 {
			t.Errorf("%s %s %s: %d %v", c.target, c.path, c.body, code, out)
		}
		rpc, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "update", "arguments": map[string]any{"metadata": map[string]any{"seigo_run_id": "x"}}}})
		if code, _, out := send(t, ts.URL+"/mcp/"+c.target, "application/json", string(rpc)); code != http.StatusBadRequest || len(stripe.bodies) != 0 {
			t.Errorf("over MCP: %d %v", code, out)
		}
	}
	for i, c := range [][2]string{{"on", "metadata[order]=7"}, {"named", "metadata[seigo_key]=mine"}, {"other", "metadata[seigo_key]=mine"}} {
		if code, _, out := send(t, ts.URL+"/proxy/"+c[0]+"/v1/refunds/re_1", formType, c[1]); code != http.StatusOK || len(stripe.bodies) != i+1 {
			t.Errorf("%v: %d %v", c, code, out)
		}
	}
}
