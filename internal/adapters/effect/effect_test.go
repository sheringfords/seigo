package effect_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/adapters/livetest"
	"github.com/sheringfords/seigo/internal/config"
)

// Real server and store; the target is a stub.
func TestOutcomesLive(t *testing.T) {
	srv, world, _ := livetest.Start(t, map[string]config.TargetConfig{
		"tools":   {AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		"partial": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}},
		"bank":    {RequireApproval: true},
		"denied":  {Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: []string{"amount > 10"}}},
	})
	c := livetest.Client(t, srv, livetest.AgentToken)
	do := func(key string, call effect.Call) effect.Result {
		t.Helper()
		r, err := c.Do(context.Background(), key, call, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	want := func(r effect.Result, o effect.Outcome) {
		t.Helper()
		if r.Outcome != o {
			t.Fatalf("outcome %s, want %s: %+v", r.Outcome, o, r)
		}
	}
	post := func(target, path, body string) effect.Call {
		return effect.Call{Target: target, Method: "POST", Path: path, Body: json.RawMessage(body)}
	}

	ok := do("k1", effect.Call{Target: "tools", Tool: "send", Arguments: json.RawMessage(`{"to":"a"}`)})
	want(ok, effect.Done)
	if !ok.Durable || ok.RunID == "" || string(ok.Value) == "" {
		t.Fatalf("no run or value: %+v", ok)
	}
	again := do("k1", effect.Call{Target: "tools", Tool: "send", Arguments: json.RawMessage(`{"to":"a"}`)})
	want(again, effect.Done)
	if !again.Deduplicated || again.RunID != ok.RunID || len(world.Effects()) != 1 {
		t.Fatalf("the effect was repeated: %+v %v", again, world.Effects())
	}
	diverged := do("k1", effect.Call{Target: "tools", Tool: "send", Arguments: json.RawMessage(`{"to":"b"}`)})
	want(diverged, effect.Refused)
	if diverged.Code != "idempotency_conflict" {
		t.Fatalf("code %q", diverged.Code)
	}

	want(do("k2", effect.Call{Target: "tools", Tool: "broken"}), effect.Failed)
	want(do("k2b", effect.Call{Target: "partial", Tool: "broken"}), effect.Uncertain)

	// The target's own claims are its answer, not a state.
	liar := do("k3", post("tools", "/liar", `{}`))
	want(liar, effect.Failed)
	if liar.State != "FAILED" {
		t.Fatalf("the target set the state: %+v", liar)
	}

	world.Lose(1)
	before := len(world.Effects())
	want(do("k4", post("tools", "/pay", `{}`)), effect.Uncertain)
	want(do("k4", post("tools", "/pay", `{}`)), effect.Uncertain)
	if got := len(world.Effects()) - before; got != 1 {
		t.Fatalf("an uncertain effect was sent %d times", got)
	}

	pending := do("k5", post("bank", "/wire", `{"amount":1}`))
	want(pending, effect.AwaitingApproval)
	livetest.Approve(t, srv, pending.RunID)
	want(do("k5", post("bank", "/wire", `{"amount":1}`)), effect.Done)

	refused := do("k6", post("denied", "/x", `{"amount":11}`))
	want(refused, effect.Refused)
	if refused.Code != "policy_denied" {
		t.Fatalf("code %q", refused.Code)
	}
	want(do("k7", post("nowhere", "/x", `{}`)), effect.Refused)

	read := do("k8", effect.Call{Target: "tools", Method: "GET", Path: "/items?q=1"})
	want(read, effect.Done)
	if read.Durable {
		t.Fatal("a read claims a run")
	}

	// Seigo is gone: that says nothing about the effect.
	srv.Close()
	want(do("k9", post("tools", "/pay", `{}`)), effect.Retry)
}

func TestCallValidation(t *testing.T) {
	for _, c := range []effect.Call{
		{Target: "../v1", Tool: "x"}, {Target: "a/b", Tool: "x"}, {Target: "t"},
		{Target: "t", Tool: "x", Method: "POST"}, {Target: "t", Tool: "x", Arguments: json.RawMessage(`[1]`)},
		{Target: "t", Method: "POST", Path: "/a/../../v1/runs"}, {Target: "t", Method: "POST", Path: "/a/%2e%2e/b"},
		{Target: "t", Method: "POST", Path: "//evil"}, {Target: "t", Method: "POST", Path: "a"},
		{Target: "t", Method: "CONNECT", Path: "/"}, {Target: "t", Method: "POST", Path: "/a", Body: json.RawMessage(`{`)},
	} {
		if err := c.Validate(); !errors.Is(err, effect.ErrCall) {
			t.Errorf("accepted %+v", c)
		}
	}
	for _, a := range []effect.Authority{{"X-Seigo-Key": "k"}, {"Authorization": "Bearer x"}, {"X-Seigo-Leese": "l"}, {"X-Seigo-Lease": " "}, {"X-Seigo-Tx-Id": "t"}} {
		if a.Validate() == nil {
			t.Errorf("accepted %v", a)
		}
	}
	for _, base := range []string{"http://example.com", "http://localhost:7700", "https://u:p@example.com", "https://example.com/x", "ftp://127.0.0.1"} {
		if _, err := effect.NewClient(base, "t", 0); err == nil {
			t.Errorf("accepted %s", base)
		}
	}
}

func TestRedirectDoesNotCarryTheToken(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := effect.NewClient(srv.URL, "secret", 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Do(context.Background(), "k", effect.Call{Target: "t", Method: "POST", Path: "/a"}, nil)
	if err != nil || r.Outcome == effect.Done || leaked {
		t.Fatalf("followed a redirect: %+v %v", r, err)
	}
}
