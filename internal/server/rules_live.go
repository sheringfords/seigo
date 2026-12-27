package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// The rules that stewards make from their interventions, on live traffic. Like
// grants, they are asked when a call arrives and again right before its bytes
// leave, so a rule also stops a call that was held, or that is sent again.
// Reads have no run and are asked once.
//
// A rule can only refuse or take note. It is asked before the policy, whose
// answer it never changes.

const (
	problemTypeRuleDenied       = "https://seigo.dev/problems/rule-denied"
	problemTypeRulesUnavailable = "https://seigo.dev/problems/rules-unavailable"
)

// Inputs of a run that a promotion sent. Only dispatchShadowIntent leads here;
// a caller cannot set them.
const (
	inputShadowApp     = "_seigo_shadow_app"
	inputShadowSession = "_seigo_shadow_session"
)

// bindShadowOrigin notes for which session a promotion sends the call.
func bindShadowOrigin(ctx context.Context, inputs map[string]string) {
	if ctx.Value(shadowDispatchKey{}) == nil {
		return
	}
	if o, ok := shadow.OriginOf(ctx); ok {
		inputs[inputShadowApp], inputs[inputShadowSession] = o.App, o.Session
	}
}

// ruleTenant reports whether the tenant can have rules in force: those of its
// apps. Nobody else pays for the question.
func (s *Server) ruleTenant(tenant string) bool {
	return s.rules != nil && s.cfg.Shadow.HasTenant(tenant)
}

// judge asks the rules of tenant about a call and counts what matched. app, if
// it is set, is the only app whose rules count.
func (s *Server) judge(ctx context.Context, tenant, app, subject, surface, principal string, c rules.Call) *gateError {
	if !s.ruleTenant(tenant) {
		return nil
	}
	v, err := s.rules.Judge(ctx, tenant, app, c)
	if err != nil {
		fmt.Fprintf(s.warnings, "seigo: a call is refused because the rules cannot be read: %v\n", err)
		return &gateError{status: http.StatusServiceUnavailable, problemType: problemTypeRulesUnavailable, title: "Rules Unavailable",
			code: feedback.CodeRulesUnavailable, detail: "the rules in force cannot be read"}
	}
	s.countCatches(rules.Catches(v.Matched, subject, surface, principal, s.now().UTC().Format(ruleTime)))
	if v.Denied == nil {
		return nil
	}
	g := &gateError{status: http.StatusForbidden, problemType: problemTypeRuleDenied, title: "Denied by a Rule",
		code: feedback.CodeRuleDenied, detail: "a steward's rule forbids this call", extras: map[string]any{}}
	switch s.cfg.Targets[c.Target].Disclosure() {
	case config.DiscloseRuleID, config.DiscloseRuleText: // what the rule looks for stays with operators
		g.extras["rule"] = "rule/" + v.Denied.ID
	}
	return g
}

// ruleTime sorts as text.
const ruleTime = "2006-01-02T15:04:05.000000Z"

// ruleGate judges a stored proxy run by the rules in force now.
func (s *Server) ruleGate(ctx context.Context, run store.RunRecord) *gateError {
	in := run.Inputs
	surface, subject := rules.SurfaceProxy, run.ID
	if in["_seigo_is_mcp"] == "true" {
		surface = rules.SurfaceMCP
	}
	if id := in[inputShadowSession]; id != "" {
		surface, subject = rules.SurfaceShadow, shadow.SessionSubject(id)
	}
	return s.judge(ctx, runTenant(run), in[inputShadowApp], subject, surface, run.PrincipalID, runCall(run))
}

// runCall is the stored request as rules see it. An MCP call goes to the
// target's base URL, which is the path / of the target.
func runCall(run store.RunRecord) rules.Call {
	in := run.Inputs
	c := rules.Call{Target: in["_seigo_target"], Method: in["_http_method"], Path: in["_http_path"], ContentType: in["_content_type"], Body: in["_http_body"]}
	if in["_seigo_is_mcp"] == "true" {
		c.Path = "/"
	} else if u, err := url.Parse(in["_http_url"]); err == nil {
		c.Query = u.RawQuery
	}
	return c
}

// mcpCall is an MCP message to a target as rules see it.
func mcpCall(target string, body []byte) rules.Call {
	return rules.Call{Target: target, Method: http.MethodPost, Path: "/", ContentType: "application/json", Body: string(body)}
}

// admitByRules asks the rules about a new run before the policy. It writes the
// answer and returns false if the call must not go on.
func (s *Server) admitByRules(w http.ResponseWriter, r *http.Request, run store.RunRecord, gc *guardContext) bool {
	g := s.ruleGate(r.Context(), run)
	if g == nil {
		return true
	}
	_ = s.finalizeFencing(gc, false, true)
	if g.code == feedback.CodeRulesUnavailable {
		// Nothing is decided about this call: the same one may try again.
		_, err := s.store.TransitionRunState(r.Context(), run.ID, store.StatePending, store.StateRetryableConflict, g.code+": "+g.detail, s.nowUTC())
		if err != nil {
			g.detail = "the refusal could not be recorded"
		}
		s.writeRuleRefusal(w, g, run.ID)
		return false
	}
	if err := s.failPolicyRun(r.Context(), run, g.code+" (not dispatched): "+g.detail); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the refusal could not be recorded", "run_id": run.ID})
		return false
	}
	s.writeRuleRefusal(w, g, run.ID)
	return false
}

// refusedByRules asks the rules about a call that is forwarded without a run.
// It writes the answer and returns true if the call must not go on.
func (s *Server) refusedByRules(w http.ResponseWriter, r *http.Request, p authPrincipal, surface string, c rules.Call) bool {
	tenant := s.boundTenant(p)
	if !s.ruleTenant(tenant) {
		return false
	}
	g := s.judge(r.Context(), tenant, "", "read:"+s.newRunID(), surface, p.Principal, c)
	if g == nil {
		return false
	}
	s.writeRuleRefusal(w, g, "")
	return true
}

func (s *Server) writeRuleRefusal(w http.ResponseWriter, g *gateError, runID string) {
	if g.code == feedback.CodeRulesUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	body := map[string]any{"error": g.code}
	for k, v := range g.extras {
		body[k] = v
	}
	if runID != "" {
		body["run_id"] = runID
	}
	writeJSON(w, g.status, body)
}

// countCatches counts in the background. A caller never waits for a counter,
// and no counter that fails changes the answer to a call.
func (s *Server) countCatches(catches []store.RuleCatch) {
	for _, c := range catches {
		s.ruleCatches.add(0, func(ctx context.Context) error { return s.rules.Store.RecordRuleCatch(ctx, c, rules.KeepCatches) })
	}
}

// --- /v1/shadow/rules ---

func (s *Server) registerRuleRoutes() {
	s.mux.HandleFunc("GET /v1/shadow/rules/summary", s.handleRuleEfficacy)
	s.mux.HandleFunc("GET /v1/shadow/rules/{id}/catches", s.handleRuleCatches)
	s.mux.HandleFunc("POST /v1/shadow/rules/{id}/mode", s.handleRuleMode)
	s.mux.HandleFunc("POST /v1/shadow/rules/{id}/false-rejects", s.handleRuleFalseReject)
}

func (s *Server) handleRuleEfficacy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	sum, err := s.shadow.Efficacy(r.Context(), s.shadowCaller(p), r.URL.Query().Get("app"))
	if err != nil {
		s.writeShadow(w, 0, nil, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		*shadow.Efficacy
		// Lost counts catches that this server could not count since it started.
		Lost int `json:"catches_not_counted"`
	}{sum, s.ruleCatches.lost()})
}

func (s *Server) handleRuleCatches(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	out, err := s.shadow.RuleCatches(r.Context(), s.shadowCaller(p), r.PathValue("id"))
	s.writeShadowValue(w, http.StatusOK, map[string]any{"catches": out}, err)
}

func (s *Server) handleRuleMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
	}
	p, ok := s.shadowRequest(w, r, &req)
	if !ok {
		return
	}
	rule, err := s.shadow.SetRuleMode(r.Context(), s.shadowCaller(p), r.PathValue("id"), req.Mode)
	s.writeShadowValue(w, http.StatusOK, rule, err)
}

func (s *Server) handleRuleFalseReject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Catch string `json:"catch_id"`
	}
	p, ok := s.shadowRequest(w, r, &req)
	if !ok {
		return
	}
	rule, err := s.shadow.MarkFalseReject(r.Context(), s.shadowCaller(p), r.PathValue("id"), req.Catch)
	s.writeShadowValue(w, http.StatusOK, rule, err)
}

// newRuleEngine returns nil for a store that cannot hold rules.
func newRuleEngine(st store.Backend) *rules.Engine {
	if rs, ok := st.(store.ShadowStore); ok {
		return &rules.Engine{Store: rs}
	}
	return nil
}
