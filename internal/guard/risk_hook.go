package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
)

// The risk hook asks a classifier on this machine, which may be a model, for
// an opinion on a call that the deterministic policy did not deny. The opinion
// can only make the outcome stricter. A classifier that is wrong, compromised
// or talked into something can therefore cost an approval or a refusal, and
// never grant anything: without it, the same call would have been let through
// at least as easily.

// RiskRequest is what the classifier sees. Arguments may hold sensitive data,
// which is why the classifier must be on a loopback address.
type RiskRequest struct {
	Transport string         `json:"transport"` // http, mcp or cli
	Target    string         `json:"target"`
	Operation string         `json:"operation"` // a tool, "METHOD /path?query" or an action
	Effect    string         `json:"effect,omitempty"`
	Decision  string         `json:"decision"` // so far: allow or require_approval
	Arguments map[string]any `json:"arguments"`
}

// RiskRule is the matched_rule of a decision that the hook made stricter.
const RiskRule = "risk_classifier"

const maxRiskAnswer = 64 << 10

var riskClient = &http.Client{
	Transport:     &http.Transport{}, // no proxy from the environment
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// TightenRisk returns res, or a stricter decision. A refusal comes with an
// error that wraps policy.ErrPolicyDenied, as from policy.Evaluate. Call it
// only when the policy did not refuse.
func TightenRisk(ctx context.Context, cfg *config.Config, req RiskRequest, res policy.Result) (policy.Result, error) {
	if cfg == nil || cfg.RiskClassifierURL == "" || strictness(res.Decision) >= strictness(policy.DecisionDeny) {
		return res, nil
	}
	req.Decision = strings.ToLower(string(res.Decision))
	opinion, reason, err := askRisk(ctx, cfg, req)
	if err != nil {
		opinion, reason = policy.DecisionRequireApproval, "the risk classifier gave no usable answer: "+err.Error()
		if cfg.RiskClassifierFailMode == config.RiskFailDeny {
			opinion = policy.DecisionDeny
		}
	}
	out := tighten(res, opinion, reason)
	if out.Decision == policy.DecisionDeny {
		return out, fmt.Errorf("%w: %s", policy.ErrPolicyDenied, out.Reason)
	}
	return out, nil
}

// tighten is the invariant: the stricter of the two decisions counts, and on a
// tie the policy's own stands.
func tighten(res policy.Result, opinion policy.Decision, reason string) policy.Result {
	if strictness(opinion) <= strictness(res.Decision) {
		return res
	}
	res.Decision, res.MatchedRule = opinion, RiskRule
	if res.Reason = "risk classifier"; reason != "" {
		res.Reason += ": " + reason
	}
	return res
}

// strictness orders the decisions. One that it does not know is the strictest.
func strictness(d policy.Decision) int {
	switch d {
	case policy.DecisionAllow:
		return 0
	case policy.DecisionRequireApproval:
		return 1
	case policy.DecisionDeny:
		return 2
	}
	return 3
}

func askRisk(ctx context.Context, cfg *config.Config, req RiskRequest) (policy.Decision, string, error) {
	u, err := url.Parse(cfg.RiskClassifierURL)
	if err != nil || !config.LoopbackHost(u.Hostname()) {
		return "", "", errors.New("its address is not a loopback IP address")
	}
	timeout, err := cfg.RiskTimeout()
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return "", "", errors.New("the arguments cannot be sent")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.RiskClassifierURL, bytes.NewReader(raw))
	if err != nil {
		return "", "", errors.New("its address is invalid")
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := riskClient.Do(hr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", "", fmt.Errorf("no answer within %s", timeout.Round(time.Millisecond))
		}
		return "", "", errors.New("it cannot be reached")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRiskAnswer+1))
	if err != nil || len(body) > maxRiskAnswer || resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("status %d or an unreadable body", resp.StatusCode)
	}
	var a struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if json.Unmarshal(body, &a) != nil {
		return "", "", errors.New("it did not answer with JSON")
	}
	reason := strings.Map(func(c rune) rune {
		if c < ' ' || c >= 0x7f && c < 0xa0 {
			return ' '
		}
		return c
	}, a.Reason)
	if r := []rune(reason); len(r) > 300 {
		reason = string(r[:300])
	}
	switch a.Decision {
	case "allow":
		return policy.DecisionAllow, reason, nil
	case "require_approval":
		return policy.DecisionRequireApproval, reason, nil
	case "deny":
		return policy.DecisionDeny, reason, nil
	}
	return "", "", errors.New("its decision is not allow, require_approval or deny")
}
