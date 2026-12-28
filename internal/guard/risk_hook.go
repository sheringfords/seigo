package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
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
// error that wraps policy.ErrPolicyDenied, as from policy.EvaluateAt. Call it
// only when the policy did not refuse.
func TightenRisk(ctx context.Context, cfg *config.Config, req RiskRequest, res policy.Result) (policy.Result, error) {
	if cfg == nil || cfg.RiskClassifierURL == "" || strictness(res.Decision) >= strictness(policy.DecisionDeny) {
		return res, nil
	}
	req.Decision = strings.ToLower(string(res.Decision))
	url := sha256.Sum256([]byte(cfg.RiskClassifierURL))
	verdict := &policy.ClassifierVerdict{URLDigest: hex.EncodeToString(url[:]), PolicyDecision: res.Decision}
	opinion, reason, err := askRisk(ctx, cfg, req)
	if err != nil {
		opinion, reason = policy.DecisionRequireApproval, "the risk classifier gave no usable answer: "+err.Error()
		if cfg.RiskClassifierFailMode == config.RiskFailDeny {
			opinion = policy.DecisionDeny
		}
	}
	verdict.Opinion, verdict.Usable, verdict.Reason = opinion, err == nil, reason
	out := tighten(res, opinion, reason)
	out.Classifier = verdict
	if out.Decision == policy.DecisionDeny {
		return out, fmt.Errorf("%w: %s", policy.ErrPolicyDenied, out.Reason)
	}
	return out, nil
}

// EventRiskClassified records what the classifier said about a run. An auditor
// can recompute the decision from it without asking the classifier again: it
// is the stricter of policy_decision and opinion.
const EventRiskClassified = "risk_classified"

// DecideRisk is TightenRisk for a stored run: it also appends the verdict to
// the run's signed events, for a refusal too. A verdict that cannot be recorded
// is a refusal.
func DecideRisk(ctx context.Context, cfg *config.Config, be store.Backend, id *proof.Identity, run store.RunRecord, at time.Time, req RiskRequest, res policy.Result) (policy.Result, error) {
	out, err := TightenRisk(ctx, cfg, req, res)
	v := out.Classifier
	if v == nil {
		return out, err
	}
	if _, aErr := be.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: EventRiskClassified,
		TimestampUTC: at.UTC().Format("2006-01-02T15:04:05.000000Z"), Actor: RiskRule,
		Summary: fmt.Sprintf("Risk classifier: %s, policy: %s, decision: %s", v.Opinion, v.PolicyDecision, out.Decision),
		Details: map[string]any{"classifier_url_digest": v.URLDigest, "policy_decision": string(v.PolicyDecision), "opinion": string(v.Opinion),
			"usable": v.Usable, "reason": v.Reason, "decision": string(out.Decision)},
	}); aErr != nil {
		out.Decision, out.MatchedRule, out.Reason = policy.DecisionDeny, RiskRule, "the risk classifier's verdict cannot be recorded"
		return out, fmt.Errorf("%w: %s: %v", policy.ErrPolicyDenied, out.Reason, aErr)
	}
	return out, err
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
