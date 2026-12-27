package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
)

var riskDecisions = []policy.Decision{policy.DecisionAllow, policy.DecisionRequireApproval, policy.DecisionDeny}

// Every combination: the outcome is never less strict than the policy's.
func TestTightenNeverLoosens(t *testing.T) {
	all := append([]policy.Decision{policy.DecisionCircuitOpen, "", "SOMETHING"}, riskDecisions...)
	for _, was := range all {
		for _, opinion := range all {
			got := tighten(policy.Result{Decision: was, Reason: "policy"}, opinion, "x").Decision
			want := was
			if strictness(opinion) > strictness(was) {
				want = opinion
			}
			if got != want || strictness(got) < strictness(was) {
				t.Errorf("policy %q, classifier %q: %q, want %q", was, opinion, got, want)
			}
		}
	}
	// The order itself, spelled out.
	for _, was := range []policy.Decision{policy.DecisionDeny, policy.DecisionCircuitOpen, "SOMETHING"} {
		for _, opinion := range []policy.Decision{policy.DecisionAllow, policy.DecisionRequireApproval} {
			if got := tighten(policy.Result{Decision: was}, opinion, "").Decision; got != was {
				t.Errorf("%q became %q", was, got)
			}
		}
	}
	if got := tighten(policy.Result{Decision: policy.DecisionRequireApproval}, policy.DecisionAllow, "").Decision; got != policy.DecisionRequireApproval {
		t.Errorf("an approval was dropped: %q", got)
	}
}

func riskServer(t *testing.T, h http.HandlerFunc) *config.Config {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &config.Config{RiskClassifierURL: srv.URL + "/classify", RiskClassifierTimeout: "2s"}
}

// The same over HTTP, with what a lenient or strict classifier really answers.
func TestTightenRiskOverHTTP(t *testing.T) {
	var asked RiskRequest
	answer := ""
	cfg := riskServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = RiskRequest{}
		_ = json.NewDecoder(r.Body).Decode(&asked)
		fmt.Fprintf(w, `{"decision":%q,"reason":"because\u001b[2J"}`, answer)
	})
	for word, opinion := range map[string]policy.Decision{"allow": policy.DecisionAllow, "require_approval": policy.DecisionRequireApproval, "deny": policy.DecisionDeny} {
		for _, was := range riskDecisions {
			answer, asked = word, RiskRequest{}
			res, err := TightenRisk(context.Background(), cfg, RiskRequest{Transport: "http", Target: "pay", Operation: "POST /x", Arguments: map[string]any{"amount": 7}}, policy.Result{Decision: was, Reason: "policy"})
			want := was
			if strictness(opinion) > strictness(was) {
				want = opinion
			}
			if res.Decision != want {
				t.Errorf("policy %s, classifier %s: %s, want %s", was, word, res.Decision, want)
			}
			// A new refusal is an error; an old one is the caller's already.
			if (err != nil) != (want == policy.DecisionDeny && was != policy.DecisionDeny) || err != nil && !errors.Is(err, policy.ErrPolicyDenied) {
				t.Errorf("policy %s, classifier %s: error %v", was, word, err)
			}
			if was == policy.DecisionDeny {
				if asked.Target != "" {
					t.Error("asked about a call that is already denied")
				}
			} else if asked.Target != "pay" || asked.Decision != strings.ToLower(string(was)) || fmt.Sprint(asked.Arguments["amount"]) != "7" {
				t.Errorf("the classifier saw %+v", asked)
			}
			if res.Decision != was && (res.MatchedRule != RiskRule || strings.ContainsRune(res.Reason, 0x1b)) {
				t.Errorf("%+v", res)
			}
		}
	}
}

func TestTightenRiskFailsClosed(t *testing.T) {
	broken := map[string]*config.Config{
		"status": riskServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"decision":"allow"}`)
		}),
		"not json": riskServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "allow") }),
		"unknown":  riskServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"decision":"ALLOW"}`) }),
		"empty":    riskServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{}`) }),
		"too large": riskServer(t, func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"decision":"allow","x":"`+strings.Repeat("x", maxRiskAnswer)+`"}`)
		}),
		"redirect": riskServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ok" {
				fmt.Fprint(w, `{"decision":"allow"}`)
				return
			}
			http.Redirect(w, r, "/ok", http.StatusTemporaryRedirect)
		}),
		"slow": riskServer(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			fmt.Fprint(w, `{"decision":"allow"}`)
		}),
		"down":       {RiskClassifierURL: "http://127.0.0.1:1/"},
		"not local":  {RiskClassifierURL: "http://192.0.2.1/"},
		"localhost?": riskServer(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"decision":"allow"}`) }),
	}
	broken["slow"].RiskClassifierTimeout = "50ms"
	broken["localhost?"].RiskClassifierURL = strings.Replace(broken["localhost?"].RiskClassifierURL, "127.0.0.1", "localhost", 1) // a name, not an address
	for name, cfg := range broken {
		start := time.Now()
		res, err := TightenRisk(context.Background(), cfg, RiskRequest{}, policy.Result{Decision: policy.DecisionAllow})
		if res.Decision != policy.DecisionRequireApproval || err != nil {
			t.Errorf("%s: %s, %v", name, res.Decision, err)
		}
		strict := *cfg
		strict.RiskClassifierFailMode = "deny"
		for _, was := range []policy.Decision{policy.DecisionAllow, policy.DecisionRequireApproval} {
			if res, err := TightenRisk(context.Background(), &strict, RiskRequest{}, policy.Result{Decision: was}); res.Decision != policy.DecisionDeny || !errors.Is(err, policy.ErrPolicyDenied) {
				t.Errorf("%s with fail mode deny: %s, %v", name, res.Decision, err)
			}
		}
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s took %s", name, d)
		}
	}
	// Off by default.
	for _, cfg := range []*config.Config{nil, {}} {
		if res, err := TightenRisk(context.Background(), cfg, RiskRequest{}, policy.Result{Decision: policy.DecisionAllow}); res.Decision != policy.DecisionAllow || err != nil {
			t.Errorf("%+v %v", res, err)
		}
	}
}

func TestRiskClassifierConfig(t *testing.T) {
	for url, ok := range map[string]bool{"http://127.0.0.1:9/x": true, "http://[::1]:9": true, "http://localhost:9": false, "https://example.com": false,
		"http://10.0.0.1": false, "http://u:p@127.0.0.1": false, "file:///x": false} {
		c := &config.Config{Version: 1, Actions: map[string]config.Action{"act": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "true"}}, RiskClassifierURL: url}
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", url, err)
		}
		c.RiskClassifierFailMode = "allow"
		if c.Validate() == nil {
			t.Error("fail mode allow was accepted")
		}
	}
}
