package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
)

// The modes, the MCP rules and the counters of rules. Only stewards change
// anything here.

func checkMode(kind, mode string) error {
	switch {
	case !rules.ValidMode(mode):
		return fmt.Errorf("%w: mode must be observe or enforce", ErrInvalid)
	case mode == rules.ModeObserve && kind == KindReplay:
		// The replay decides as a whole whether the candidate answers as recorded.
		return fmt.Errorf("%w: a replay rule cannot be observed; it is always enforced", ErrInvalid)
	}
	return nil
}

func compileMCP(spec *MCPRule, app config.ShadowApp, tried []Intent) (*MCPRule, error) {
	r := &MCPRule{}
	if spec != nil {
		*r = *spec
		r.Args = slices.Clone(spec.Args)
	}
	type made struct {
		target string
		rules.ToolCall
	}
	var calls []made
	for _, in := range tried {
		tools, err := rules.ToolCalls(in.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: the recorded call cannot be read: %v", ErrInvalid, err)
		}
		for _, t := range tools {
			calls = append(calls, made{in.Target, t})
		}
	}
	if len(calls) == 0 {
		return nil, fmt.Errorf("%w: the disengagement holds no MCP tool call to check the rule against", ErrInvalid)
	}
	if r.Target == "" && r.Tool == "" {
		if len(calls) > 1 {
			return nil, fmt.Errorf("%w: the disengagement holds several tool calls; name target and tool", ErrInvalid)
		}
		r.Target, r.Tool = calls[0].target, calls[0].Tool
	}
	if !slices.ContainsFunc(app.API, func(a config.ShadowAPI) bool { return a.Target == r.Target }) {
		return nil, fmt.Errorf("%w: an MCP rule needs a target of the app", ErrInvalid)
	}
	if err := r.Check(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for _, in := range tried {
		if ok, err := r.Decide(in.call(), false); ok && err == nil {
			return r, nil
		}
	}
	return nil, fmt.Errorf("%w: the rule would not have stopped the recorded tool call", ErrInvalid)
}

// redactCall scrubs a request body for storage. The tool of an MCP call stays
// readable, also if name is a sensitive field of the app: rules are made of it.
func redactCall(body string, secret func(string) bool) string {
	out := redactBody(body, secret)
	calls, err := rules.ToolCalls(body)
	if out == body || err != nil || len(calls) != 1 {
		return out
	}
	var msg map[string]any
	if json.Unmarshal([]byte(out), &msg) != nil {
		return out
	}
	params, ok := msg["params"].(map[string]any)
	if !ok || params["name"] != redacted {
		return out
	}
	params["name"] = calls[0].Tool
	raw, err := json.Marshal(msg)
	if err != nil {
		return out
	}
	return string(raw)
}

// caught hands the rules that matched in a session to the counters. A session
// counts once for each rule.
func (m *Manager) caught(s *Session, matched []Rule) {
	if m.Caught == nil || len(matched) == 0 {
		return
	}
	base := make([]rules.Rule, len(matched))
	for i, r := range matched {
		base[i] = r.Rule
	}
	m.Caught(rules.Catches(base, SessionSubject(s.ID), rules.SurfaceShadow, s.CreatedBy, m.Now().UTC().Format(fixedWidthMicros)))
}

// SessionSubject is the name of a session among the catches of a rule.
func SessionSubject(id string) string { return "session:" + id }

// Origin says for which session a promotion sends a call.
type Origin struct{ Session string }

type originKey struct{}

// WithOrigin marks the calls that a promotion sends.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// OriginOf returns the origin of a call that Options.Dispatch was given.
func OriginOf(ctx context.Context) (Origin, bool) {
	o, ok := ctx.Value(originKey{}).(Origin)
	return o, ok
}

// stewardRule returns a rule of the caller's tenant if the caller is a steward
// of its app.
func (m *Manager) stewardRule(ctx context.Context, c Caller, id string) (*Rule, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	row, err := m.Guards.GetShadowRule(ctx, c.Tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := m.stewardApp(c, row.App); err != nil {
		return nil, err
	}
	return readRule(row)
}

// SetRuleMode changes whether a rule refuses what it matches.
func (m *Manager) SetRuleMode(ctx context.Context, c Caller, id, mode string) (*Rule, error) {
	r, err := m.stewardRule(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if err := checkMode(r.Kind, mode); err != nil {
		return nil, err
	}
	if r.Mode == mode && r.RetiredAt == "" {
		return r, nil
	}
	changed, err := m.Guards.SetShadowRuleMode(ctx, c.Tenant, id, mode, c.Principal, m.timestamp())
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, fmt.Errorf("%w: the rule is retired", ErrState)
	}
	row, err := m.Guards.GetShadowRule(ctx, c.Tenant, id)
	if err != nil {
		return nil, err
	}
	return readRule(row)
}

// shownCatches is how many catches a list holds.
const shownCatches = 200

// RuleCatches lists what a rule matched, newest first, for operators.
func (m *Manager) RuleCatches(ctx context.Context, c Caller, id string) ([]store.RuleCatch, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	row, err := m.Guards.GetShadowRule(ctx, c.Tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := m.app(row.App, c.Tenant); err != nil {
		return nil, err
	}
	out, err := m.Guards.ListRuleCatches(ctx, c.Tenant, id, shownCatches)
	return append([]store.RuleCatch{}, out...), err
}

// MarkFalseReject records that a rule should not have matched something. It
// sends nothing and changes neither the rule nor what it refused.
func (m *Manager) MarkFalseReject(ctx context.Context, c Caller, id, catch string) (*Rule, error) {
	r, err := m.stewardRule(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if _, err := m.Guards.MarkRuleFalseReject(ctx, c.Tenant, id, catch, c.Principal, m.timestamp()); errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	stats, err := m.Guards.ListRuleStats(ctx, c.Tenant, r.App)
	for i := range stats {
		if stats[i].RuleID == id {
			r.Stats = &stats[i]
		}
	}
	return r, err
}

// Efficacy says how often people had to step in for an app, and what the rules
// made from that have caught since.
type Efficacy struct {
	App string `json:"app"`
	EfficacyCount
	Months []EfficacyMonth `json:"months"` // oldest first
	// Rules that are active, by mode, and those that ended.
	Enforcing int `json:"rules_enforcing"`
	Observing int `json:"rules_observing"`
	Retired   int `json:"rules_retired"`
	// Totals over all rules.
	Blocked      int64 `json:"blocked"`
	Observed     int64 `json:"observed"`
	CatchCount   int64 `json:"catch_count"`
	FalseRejects int64 `json:"false_reject_count"`
}

// EfficacyCount relates interventions to promotions. Per100 is null while
// nothing was promoted: there is no rate then, which is not a rate of 0.
type EfficacyCount struct {
	Interventions int      `json:"interventions"`
	Promotions    int      `json:"promotions"`
	Per100        *float64 `json:"interventions_per_100_promotions"`
}

func (e *EfficacyCount) rate() {
	if e.Promotions > 0 {
		v := float64(e.Interventions) * 100 / float64(e.Promotions)
		e.Per100 = &v
	}
}

// EfficacyMonth is one calendar month in UTC.
type EfficacyMonth struct {
	Month string `json:"month"` // 2026-01
	EfficacyCount
}

// Efficacy summarizes one app of the caller's tenant.
func (m *Manager) Efficacy(ctx context.Context, c Caller, app string) (*Efficacy, error) {
	all, err := m.Rules(ctx, c, app)
	if err != nil {
		return nil, err
	}
	out := &Efficacy{App: app, Months: []EfficacyMonth{}}
	for _, r := range all {
		switch {
		case r.RetiredAt != "":
			out.Retired++
		case r.Enforced():
			out.Enforcing++
		default:
			out.Observing++
		}
		out.Blocked, out.Observed, out.FalseRejects = out.Blocked+r.Stats.Blocked, out.Observed+r.Stats.Observed, out.FalseRejects+r.Stats.FalseRejects
	}
	out.CatchCount = out.Blocked + out.Observed
	months := map[string]*EfficacyMonth{}
	month := func(at string) *EfficacyMonth {
		at = at[:min(7, len(at))]
		if months[at] == nil {
			months[at] = &EfficacyMonth{Month: at}
		}
		return months[at]
	}
	filed, err := m.Guards.ListShadowDisengagements(ctx, c.Tenant, app)
	if err != nil {
		return nil, err
	}
	for _, d := range filed {
		out.Interventions++
		month(d.CreatedAt).Interventions++
	}
	sessions, err := m.Store.ListKV(ctx, kvNamespace)
	if err != nil {
		return nil, err
	}
	for id, raw := range sessions {
		var s struct {
			App, Tenant, State string
			Receipt            *struct {
				At string `json:"promoted_at"`
			}
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("shadow: session %s is unreadable", id)
		}
		if s.App != app || s.Tenant != c.Tenant || s.Receipt == nil || s.State != StatePromoted && s.State != StatePartial {
			continue
		}
		out.Promotions++
		month(s.Receipt.At).Promotions++
	}
	out.rate()
	for _, name := range slices.Sorted(maps.Keys(months)) {
		months[name].rate()
		out.Months = append(out.Months, *months[name])
	}
	return out, nil
}

// caughtByReplay returns the replay rules whose recorded answer changed.
func caughtByReplay(active []Rule, r *Report) []Rule {
	var out []Rule
	if r.Replay == nil {
		return nil
	}
	for _, rule := range active {
		if rule.Fixture != nil && slices.ContainsFunc(r.Replay.Regressions, func(g Regression) bool { return strings.EqualFold(g.RuleID, rule.ID) }) {
			out = append(out, rule)
		}
	}
	return out
}
