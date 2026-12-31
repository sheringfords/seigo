package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// The effects API is the way into the kernel for an effect that Seigo cannot send: a
// SQL statement, an RPC, a message to a queue. A worker prepares it, claims it, carries
// it out itself and settles it. Admission, policy, approvals, locks, leases, rules and
// evidence are those of /proxy and /mcp, because it is the same kernel.
//
// A run of a worker is stored as a tool call: its action is the tool and its input are
// the arguments. So everything that reads a stored request reads this one as well.
// Only a target with worker: true has such runs, and nothing is ever sent for them.

const (
	effectsActor = "effects-api"
	// inputWorker marks the run of a worker.
	inputWorker = "_seigo_worker"

	maxEffectBody   = 64 * 1024
	maxActionName   = 128
	maxEffectReason = 1000

	codeNotWorkerTarget = "not_a_worker_target"
	codeNotAnEffect     = "not_an_effect"
	codeAlreadySettled  = "already_settled"
)

// What a caller has to do next.
const (
	decisionClaim     = "claim"
	decisionApproval  = "approval_required"
	decisionInFlight  = "in_flight"
	decisionUncertain = "uncertain"
	decisionSettled   = "settled"
)

func workerRun(run store.RunRecord) bool { return run.Inputs[inputWorker] == "true" }

// effectCall is a call that a worker carries out.
type effectCall struct {
	proxyCall
	prepare bool
}

func (s *Server) effectCall(targetName string, prepare bool) *effectCall {
	return &effectCall{prepare: prepare, proxyCall: proxyCall{s: s, targetName: targetName, target: s.cfg.Targets[targetName], isMCP: true}}
}

// Terms implements effectkernel.Call.
func (c *effectCall) Terms(run store.RunRecord) effectkernel.Terms {
	t := c.proxyCall.Terms(run)
	t.Actor, t.Scope, t.Risk.Transport = effectsActor, "effect:"+c.targetName+":*", "effect"
	t.PrepareOnly, t.Worker = c.prepare, true
	t.Authorized.Summary = fmt.Sprintf("Authorized %s on %s (key=%s)", run.Inputs["tool"], c.targetName, run.IdempotencyKey)
	t.Dispatched.Summary = fmt.Sprintf("Handed %s on %s to its worker", run.Inputs["tool"], c.targetName)
	return t
}

// Gate implements effectkernel.Call.
func (c *effectCall) Gate(ctx context.Context, run store.RunRecord) *admission.Refusal {
	if !c.target.Worker {
		return (&gateError{status: http.StatusConflict, code: codeNotWorkerTarget, detail: "the target is no worker target now"}).refusal()
	}
	if g := c.s.preDispatchGate(ctx, run); g != nil {
		return g.refusal()
	}
	// The worker reads what the target answers without Seigo in between, so its labels
	// count from here on.
	if err := c.s.recordRunOutput(ctx, run, c.target); err != nil {
		return c.s.gateUnavailable("ifc_taint_persist_failed", "record the labels of the target", err).refusal()
	}
	return nil
}

// Send implements effectkernel.Call. The kernel never asks it.
func (c *effectCall) Send(context.Context, store.RunRecord, *concurrency.FenceToken) effectkernel.Report {
	return effectkernel.Report{State: store.StateUncertain, Reason: "an effect of a worker is never sent by Seigo"}
}

// decodeStrict reads one JSON object without unknown fields. It writes the refusal.
func decodeStrict(w http.ResponseWriter, body []byte, into any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	err := dec.Decode(into)
	if err == nil && dec.More() {
		err = errors.New("there is more than one value")
	}
	if err != nil {
		badEffect(w, "the body is not valid: "+err.Error())
	}
	return err == nil
}

func badEffect(w http.ResponseWriter, detail string) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidRequest, "detail": detail})
}

func (s *Server) readEffectBody(w http.ResponseWriter, r *http.Request, most int64) ([]byte, bool) {
	body, err := readBodyStrict(w, r, most)
	switch {
	case errors.Is(err, errOverloaded):
		writeOverloaded(w)
	case errors.Is(err, errBodyTooLarge):
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
	case err != nil:
		badEffect(w, err.Error())
	default:
		return body, true
	}
	return nil, false
}

// prepareRequest is the body of POST /v1/effects/prepare.
type prepareRequest struct {
	Key         string            `json:"idempotency_key"`
	Target      string            `json:"target"`
	Action      string            `json:"action"`
	Input       json.RawMessage   `json:"input"`
	ResourceKey string            `json:"resource_key"`
	Attributes  map[string]string `json:"search_attributes"`
	CallbackURL string            `json:"callback_url"`
}

// check returns what is wrong with the request, or "".
func (p *prepareRequest) check() string {
	switch {
	case strings.TrimSpace(p.Key) == "":
		return "idempotency_key is required"
	case p.Target == "" || p.Action == "":
		return "target and action are required"
	case len(p.Action) > maxActionName || strings.ContainsFunc(p.Action, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }):
		return fmt.Sprintf("an action has at most %d characters and no spaces", maxActionName)
	}
	return ""
}

// headers puts the fields that /proxy and /mcp read from headers into r, so that they
// are read in one place. It refuses a header that says something else.
func (p *prepareRequest) headers(r *http.Request) string {
	set := func(name, value string) string {
		if value == "" {
			return ""
		}
		if given := r.Header.Values(name); len(given) > 1 || len(given) == 1 && strings.TrimSpace(given[0]) != strings.TrimSpace(value) {
			return "the header " + name + " and the body do not agree"
		}
		r.Header.Set(name, value)
		return ""
	}
	fields := map[string]string{"X-Seigo-Key": p.Key, "X-Seigo-Resource-Key": p.ResourceKey, protocol.HeaderCallbackURL: p.CallbackURL}
	for name, v := range p.Attributes {
		if v == "" {
			return "a search attribute needs a value"
		}
		fields[protocol.HeaderAttributePrefix+name] = v
	}
	for name, v := range fields {
		if bad := set(name, v); bad != "" {
			return bad
		}
	}
	return ""
}

// handleEffectPrepare admits an effect, or finds what became of it. It claims nothing.
func (s *Server) handleEffectPrepare(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, ok := s.readEffectBody(w, r, s.maxBodyBytes)
	if !ok || !s.enter(w, r, laneData) {
		return
	}
	// The target of a worker must read the same request that was judged, so nothing in
	// it may be ambiguous.
	if _, err := protocol.JCS(body); err != nil {
		badEffect(w, "ambiguous or non-profile JSON: "+err.Error())
		return
	}
	var req prepareRequest
	if !decodeStrict(w, body, &req) {
		return
	}
	r = r.Clone(r.Context())
	bad := req.check()
	if bad == "" {
		bad = req.headers(r)
	}
	if bad != "" {
		badEffect(w, bad)
		return
	}
	target, ok := s.cfg.Targets[req.Target]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTarget, "detail": fmt.Sprintf("unknown target %q", req.Target)})
		return
	}
	if s.refuseUngranted(w, principal, req.Target) {
		return
	}
	if !target.Worker {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": codeNotWorkerTarget, "detail": "only a target with worker: true takes effects here; send the call through /proxy or /mcp"})
		return
	}
	if !target.AllowsTool(req.Action) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeToolNotAllowed})
		return
	}
	if principal.Child != "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeNotGranted, "detail": "a child scope cannot claim effects"})
		return
	}
	if r.Header.Get("X-Seigo-Git-Intent") != "" {
		badEffect(w, "a git intent holds for one request, and a claim outlasts it")
		return
	}
	s.kernel().Serve(r.Context(), &effectSurface{action: req.Action, input: req.Input, key: strings.TrimSpace(req.Key), effect: s.effectCall(req.Target, true),
		proxySurface: proxySurface{s: s, w: w, r: r, principal: principal}})
}

// effectSurface is the way of a prepared effect into the kernel.
type effectSurface struct {
	proxySurface
	action string
	input  json.RawMessage
	key    string
	effect *effectCall
}

// Propose implements effectkernel.Surface.
func (p *effectSurface) Propose(ctx context.Context) *effectkernel.Proposal {
	s, w, r, principal, targetName, target := p.s, p.w, p.r, p.principal, p.effect.targetName, p.effect.target
	if !p.readAttributes() || !p.readCallback() {
		return nil
	}
	if input := bytes.TrimSpace(p.input); len(input) == 0 || string(input) == "null" {
		p.input = json.RawMessage("{}")
	}
	if _, err := policy.ParamsFromJSONStrict(p.input); err != nil {
		badEffect(w, "input: "+err.Error())
		return nil
	}
	arguments, err := protocol.JCS(p.input)
	if err != nil {
		badEffect(w, "input: "+err.Error())
		return nil
	}
	action := "effect:" + targetName + ":" + p.action
	class := target.EffectFor(p.action)
	gc, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, action, p.action, class)
	if !ok {
		return nil
	}
	// As it was sent: canonical JSON rounds a fraction to a float64, and the policy and
	// the rules judge what is stored.
	stored, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": protocol.MCPToolsCall,
		"params": map[string]any{"name": p.action, "arguments": p.input}})
	if err != nil {
		s.internalError(w, "store the effect", err, nil)
		return nil
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, p.action, stored) {
		return nil
	}
	key, err := boundExplicitKey(principal, "effect:"+targetName, p.key)
	if err != nil {
		badEffect(w, "idempotency_key: "+err.Error())
		return nil
	}
	inputs := map[string]string{
		"_seigo_target": targetName, "_seigo_submitter": principal.Principal, "_seigo_is_mcp": "true", inputWorker: "true",
		"_http_method": http.MethodPost, "_http_url": "", "_http_body": string(stored), "_content_type": "application/json", "tool": p.action,
	}
	guard.PersistToInputs(inputs, gc.req)
	bindIFCContext(inputs, r, principal)
	descriptor := map[string]string{"target": targetName, "tool": p.action, "arguments": string(arguments)}
	inputHash, err := admittedInputHash(descriptor, inputs)
	if err != nil {
		s.internalError(w, "store the effect", err, nil)
		return nil
	}
	snapshot, ok := s.admitSemantics(w, ctx, targetName, target, p.action, true, gc, inputs)
	if !ok {
		return nil
	}
	out := p.proposal(store.RunRecord{ActionName: action, IdempotencyKey: scopedIdempotencyKey(s.tenantFromRequest(r), key), Inputs: inputs,
		InputHash: inputHash, SemanticSnapshot: snapshot, CommandRendered: "effect " + p.action},
		gc.req, effectsActor, "idempotency key already used for a different effect", func(run store.RunRecord) bool {
			return run.ActionName == action && sameAdmittedRequest(target, run, descriptor)
		})
	out.Call = p.effect
	return out
}

// Render implements effectkernel.Surface.
func (p *effectSurface) Render(ctx context.Context, out effectkernel.Outcome) {
	s, w, run := p.s, p.w, out.Run
	if run.ID != "" && out.Kind != effectkernel.Mismatched {
		w.Header().Set(protocol.HeaderRunID, run.ID)
		if run.ID != p.created && !s.mayShow(ctx, w, p.r, p.principal, run) {
			return
		}
	}
	decision, status := "", http.StatusOK
	switch out.Kind {
	case effectkernel.Ready:
		decision = decisionClaim
	case effectkernel.Held:
		approval, err := s.approvalOf(ctx, run)
		if err != nil {
			s.internalError(w, "read the approval", err, map[string]any{"run_id": run.ID})
			return
		}
		if decision = decisionClaim; approval == nil {
			decision, status = decisionApproval, http.StatusAccepted
			s.notifyEvent(ctx, w, run.ID, notify.ApprovalPending)
		}
	case effectkernel.InFlight:
		decision = decisionInFlight
	case effectkernel.Blocked:
		decision = decisionUncertain
	case effectkernel.Settled:
		if code := feedback.RefusedBefore(run); code != "" {
			writeRefusedBefore(w, p.effect.targetName, p.effect.target, run, code, p.effect.body(run))
			return
		}
		decision = decisionSettled
	default:
		p.effect.render(ctx, w, out)
		return
	}
	s.writeEffect(ctx, w, status, out, map[string]any{"decision": decision})
}

// mayShow records that the caller reads what a target said, and writes the refusal if
// that cannot be recorded.
func (s *Server) mayShow(ctx context.Context, w http.ResponseWriter, r *http.Request, p authPrincipal, run store.RunRecord) bool {
	reader := p
	reader.Principal = ifcPrincipalName(p, r)
	ctx, cancel := store.Detached(ctx)
	defer cancel()
	if err := s.recordRunRead(ctx, reader, ifcSessionFrom(r, reader), run); err != nil {
		s.withholdOutput(w, run, err)
		return false
	}
	return true
}

// effectOutcome is what is known about the effect of a run, or "".
func effectOutcome(run store.RunRecord) string {
	switch run.State {
	case store.StateReported, store.StateVerified:
		return store.DispositionSucceeded
	case store.StateFailed:
		return store.DispositionFailed
	case store.StateReconciled:
		return run.ReconciliationDisposition
	case store.StateUncertain:
		return "uncertain"
	}
	return ""
}

// settledOutcome is what a problem says about an effect that is settled, whatever was
// wrong with the request.
var settledOutcome = map[string]protocol.Outcome{store.DispositionSucceeded: protocol.OutcomeDone,
	store.DispositionFailed: protocol.OutcomeFailed, store.DispositionRolledBack: protocol.OutcomeFailed}

// writeEffect answers with the run of out and extra.
func (s *Server) writeEffect(ctx context.Context, w http.ResponseWriter, status int, out effectkernel.Outcome, extra map[string]any) {
	run := out.Run
	outcome := effectOutcome(run)
	// server_time is taken before the answer leaves, so whatever the caller does after
	// it has read the answer comes later.
	body := map[string]any{"run_id": run.ID, "operation_key": run.IdempotencyKey, "state": run.State, "effect": string(out.Terms.Effect),
		"dispatch_generation": run.DispatchGeneration, "server_time": s.now().Format(time.RFC3339Nano)}
	if outcome != "" {
		body["effect_outcome"] = outcome
	}
	if out.Repeated {
		body["repeated"] = true
	}
	if out.Probe != nil {
		body["probe"] = out.Probe
	}
	if reason := run.ReconciliationReason; reason != "" {
		body["reason"] = reason
	} else if run.ErrorSummary != "" {
		body["reason"] = proof.RedactTextSecrets(run.ErrorSummary)
	}
	if outcome == "uncertain" {
		body["target_probe"] = out.Terms.Driver != nil
		if quiet, err := s.kernel().QuietAt(ctx, run, out.Terms); err == nil {
			body["quiet_at"] = quiet.UTC().Format(time.RFC3339Nano)
			if left := quiet.Sub(s.now()); left > 0 {
				setRetryAfter(w.Header(), left)
				body["retry_after_ms"] = left.Milliseconds()
			}
		}
	} else if outcome != "" {
		if run.TargetOutput != "" && json.Valid([]byte(run.TargetOutput)) {
			body["result"] = json.RawMessage(run.TargetOutput)
		}
		receipt, err := s.receiptOf(ctx, run)
		if err != nil {
			s.internalError(w, "build the receipt", err, map[string]any{"run_id": run.ID, "state": run.State})
			return
		}
		// A text, because a receipt is verified byte by byte: reading and writing it as
		// JSON could change it.
		body["receipt"] = string(receipt)
	}
	if out.Fence != nil {
		body["fence_warning"] = s.hideError("commit the fence", out.Fence)
	}
	for k, v := range extra {
		body[k] = v
	}
	if body["error"] == nil {
		if outcome != "" { // as this answer was before effect_outcome was there
			body["outcome"] = outcome
		}
	} else if known, ok := settledOutcome[outcome]; ok {
		body["outcome"] = known
	}
	w.Header().Set(protocol.HeaderState, run.State)
	writeJSON(w, status, body)
}

// effectOfPath finds the run of a worker that the path names and that the caller may
// act on. An agent acts on its own runs only. It writes the refusal.
func (s *Server) effectOfPath(w http.ResponseWriter, r *http.Request, principal authPrincipal) (*store.RunRecord, bool) {
	run, ok := s.loadVisibleRun(w, r, principal, r.PathValue("id"))
	if !ok {
		return nil, false
	}
	if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only act on their own effects"})
		return nil, false
	}
	if !workerRun(*run) || !strings.HasPrefix(run.ActionName, "effect:"+run.Inputs["_seigo_target"]+":") {
		writeJSON(w, http.StatusConflict, map[string]any{"error": codeNotAnEffect, "run_id": run.ID, "detail": "the run is not one of a worker"})
		return nil, false
	}
	w.Header().Set(protocol.HeaderRunID, run.ID)
	return run, true
}

// workerTarget returns the configured target of a run of a worker.
func (s *Server) workerTarget(w http.ResponseWriter, run store.RunRecord) (string, bool) {
	name, ok, _ := s.proxyRunTarget(run)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]any{"error": codeNotWorkerTarget, "run_id": run.ID, "detail": "the target of the run is no worker target now"})
	}
	return name, ok
}

// handleEffectClaim gives the caller the claim of an effect, once. Whoever gets it has
// to carry the effect out and to settle it.
func (s *Server) handleEffectClaim(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, ok := s.readEffectBody(w, r, maxEffectBody)
	if !ok || !s.enter(w, r, laneData) {
		return
	}
	if len(bytes.TrimSpace(body)) > 0 && !decodeStrict(w, body, &struct{}{}) {
		return
	}
	run, ok := s.effectOfPath(w, r, principal)
	if !ok {
		return
	}
	targetName, ok := s.workerTarget(w, *run)
	if !ok {
		return
	}
	call, k := s.effectCall(targetName, false), s.kernel()
	k.Owner = effectkernel.NewWorkerOwner()
	out := k.Claim(r.Context(), *run, call, s.approvalOf)
	if out.Kind != effectkernel.Granted && !s.mayShow(r.Context(), w, r, principal, out.Run) {
		return
	}
	refuse := func(code string) {
		s.writeEffect(r.Context(), w, http.StatusConflict, out, map[string]any{"error": code})
	}
	switch out.Kind {
	case effectkernel.Granted:
		run := out.Run
		token := out.Token
		if token != "" && s.identity != nil {
			if ft, err := protocol.ParseFenceToken(token); err == nil {
				token = ft.Sign(s.identity.PrivateKey)
			}
		}
		extra := map[string]any{"decision": decisionClaim, "dispatch_owner": run.DispatchOwner, "fence_token": token,
			"lease_expires_at": run.LeaseExpiresAt, "attempt_deadline_at": run.AttemptDeadlineAt, "timeout_ms": out.Terms.Timeout.Milliseconds()}
		if run.HeartbeatTimeoutMS > 0 {
			extra["heartbeat_timeout_ms"] = run.HeartbeatTimeoutMS
		}
		if out.Retried {
			extra["retried"] = true
		}
		s.writeEffect(r.Context(), w, http.StatusOK, out, extra)
	case effectkernel.Held:
		refuse(feedback.CodeApprovalRequired)
	case effectkernel.Settled, effectkernel.Reconciled:
		refuse(codeAlreadySettled)
	case effectkernel.InFlight:
		refuse(feedback.CodeInFlight)
	case effectkernel.Blocked:
		s.writeEffect(r.Context(), w, http.StatusConflict, out, map[string]any{"error": feedback.CodeBlockedReplay, "detail": out.Detail})
	default:
		call.render(r.Context(), w, out)
	}
}

// handleEffectSettle records the outcome of a claim, for the worker that holds it.
func (s *Server) handleEffectSettle(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, ok := s.readEffectBody(w, r, s.maxBodyBytes)
	if !ok {
		return
	}
	var req struct {
		Owner      string          `json:"dispatch_owner"`
		Generation int64           `json:"dispatch_generation"`
		Outcome    string          `json:"outcome"`
		Result     json.RawMessage `json:"result"`
		Reason     string          `json:"reason"`
	}
	if !decodeStrict(w, body, &req) {
		return
	}
	if strings.TrimSpace(req.Owner) == "" || req.Generation <= 0 {
		badEffect(w, "a settlement needs dispatch_owner and dispatch_generation, as the claim had them")
		return
	}
	reason, ok := effectReason(w, req.Reason)
	if !ok {
		return
	}
	who := "worker:" + principal.actor()
	rep := effectkernel.Report{Reason: reason, Actor: who}
	switch req.Outcome {
	case store.DispositionSucceeded:
		rep.State, rep.Reason = store.StateReported, ""
		rep.Evidence = []effectkernel.Evidence{{Type: proof.EventTargetReported, Actor: who,
			Note: effectkernel.Note{Summary: "The worker reports success", Details: map[string]any{"dispatch_generation": req.Generation, "source": "worker"}}}}
	case store.DispositionFailed:
		rep.State = store.StateFailed
	case "uncertain":
		rep.State = store.StateUncertain
	default:
		badEffect(w, "outcome must be succeeded, failed or uncertain")
		return
	}
	if rep.State != store.StateReported && rep.Reason == "" {
		badEffect(w, "a settlement as "+req.Outcome+" needs a reason")
		return
	}
	if len(req.Result) > 0 && string(req.Result) != "null" {
		var compact bytes.Buffer
		if err := json.Compact(&compact, req.Result); err != nil {
			badEffect(w, "result: "+err.Error())
			return
		}
		rep.Output = compact.String()
	}
	run, ok := s.effectOfPath(w, r, principal)
	if !ok {
		return
	}
	terms := s.effectCall(run.Inputs["_seigo_target"], false).Terms(*run)
	out := s.kernel().Settle(r.Context(), *run, terms, req.Owner, req.Generation, rep)
	switch out.Kind {
	case effectkernel.Faulted:
		s.internalError(w, out.Doing, out.Err, map[string]any{"run_id": run.ID})
	case effectkernel.Lost:
		writeJSON(w, http.StatusConflict, map[string]any{"error": feedback.CodeLeaseLost, "run_id": run.ID, "state": out.Run.State,
			"dispatch_generation": out.Run.DispatchGeneration, "detail": "this claim does not hold the run any more, and what the worker says was not recorded; the run is " + out.Run.State + " under generation " + fmt.Sprint(out.Run.DispatchGeneration)})
	default:
		if s.mayShow(r.Context(), w, r, principal, out.Run) {
			s.writeEffect(r.Context(), w, http.StatusOK, out, nil)
		}
	}
}

// effectReason checks a text of the caller. It writes the refusal.
func effectReason(w http.ResponseWriter, text string) (string, bool) {
	text = strings.TrimSpace(text)
	if len(text) > maxEffectReason {
		badEffect(w, fmt.Sprintf("the reason has at most %d bytes", maxEffectReason))
		return "", false
	}
	return proof.RedactTextSecrets(text), true
}

// handleEffectReconcile settles an effect whose outcome is unknown by what somebody saw
// at the target. If the target has a probe, Seigo asks it instead of the caller.
func (s *Server) handleEffectReconcile(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, ok := s.readEffectBody(w, r, maxEffectBody)
	if !ok {
		return
	}
	var req struct {
		Verdict       string         `json:"verdict"`
		Reason        string         `json:"reason"`
		Evidence      map[string]any `json:"evidence"`
		ObservedAfter string         `json:"observed_after"`
	}
	if !decodeStrict(w, body, &req) {
		return
	}
	f := effectkernel.Finding{Verdict: effectkernel.Verdict(req.Verdict), By: principal.actor(), Operator: principal.Role == RoleOperator}
	if f.Reason, ok = effectReason(w, req.Reason); !ok {
		return
	}
	if len(req.Evidence) > 0 {
		f.Evidence, _ = proof.RedactAny(req.Evidence).(map[string]any)
	}
	if req.ObservedAfter != "" {
		at, err := time.Parse(time.RFC3339Nano, req.ObservedAfter)
		if err != nil || at.After(s.now()) {
			badEffect(w, "observed_after is the server_time of an answer that you had before you looked")
			return
		}
		f.SeenAfter = at
	}
	run, ok := s.effectOfPath(w, r, principal)
	if !ok {
		return
	}
	targetName, ok := s.workerTarget(w, *run)
	if !ok {
		return
	}
	terms := s.effectCall(targetName, false).Terms(*run)
	switch f.Verdict {
	case effectkernel.FoundSucceeded, effectkernel.FoundFailed, effectkernel.FoundAbsent:
		if f.Reason == "" {
			badEffect(w, "a verdict needs a reason: say what was read, and where")
			return
		}
		if f.Verdict != effectkernel.FoundSucceeded && f.SeenAfter.IsZero() && terms.Driver == nil {
			badEffect(w, "the verdict "+req.Verdict+" needs observed_after: the server_time of an answer that you had before you looked")
			return
		}
	case effectkernel.FoundNothing:
		if f.Reason == "" {
			f.Reason = "the caller could not tell"
		}
	default:
		badEffect(w, "verdict must be succeeded, failed, confirmed_absent or inconclusive")
		return
	}
	if !f.Operator {
		asked := guard.RestoreFromRun(*run, run.ActionName, s.ownerID)
		asked.Context = r.Context()
		if err := s.guards.CheckQuarantine(asked); err != nil {
			writeGuardError(w, err)
			return
		}
	}
	out := s.kernel().Report(r.Context(), *run, terms, f)
	if out.Kind == effectkernel.Faulted {
		s.internalError(w, out.Doing, out.Err, map[string]any{"run_id": run.ID})
		return
	}
	if !s.mayShow(r.Context(), w, r, principal, out.Run) {
		return
	}
	status, extra := http.StatusOK, map[string]any{}
	switch out.Kind {
	case effectkernel.Ready:
		extra["decision"] = decisionClaim
	case effectkernel.Settled, effectkernel.Reconciled:
		extra["decision"] = decisionSettled
	case effectkernel.Blocked:
		extra["decision"], extra["detail"] = decisionUncertain, out.Detail
		if out.RetryAfter > 0 {
			status, extra["error"] = http.StatusConflict, feedback.CodeQuiescence
			setRetryAfter(w.Header(), out.RetryAfter)
		}
	default: // somebody has the claim, or the run never had one
		status, extra["error"], extra["decision"] = http.StatusConflict, feedback.CodeNotUncertain, decisionInFlight
	}
	s.writeEffect(r.Context(), w, status, out, extra)
}

// approvalOf finds the approval that an operator gave a run of a worker, and nil while
// there is none. It counts only if the signed events of the run verify and it names the
// input that the run has now.
func (s *Server) approvalOf(ctx context.Context, run store.RunRecord) (*effectkernel.Approval, error) {
	bundle, err := s.engine.BuildProof(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	var found *effectkernel.Approval
	for _, ev := range bundle.Events {
		if h, _ := ev.Details["input_hash"].(string); ev.EventType == proof.EventApproved && h != "" && h == run.InputHash {
			found = &effectkernel.Approval{By: ev.Actor, Recorded: true}
		}
	}
	if found == nil {
		return nil, nil
	}
	if _, err := s.keys.VerifyBundle(*bundle, nil); err != nil {
		return nil, fmt.Errorf("the events of run %s do not verify: %w", run.ID, err)
	}
	return found, nil
}

// recordEffectApproval records that actor approved a run of a worker. Nothing is
// claimed or sent: the worker comes for the claim, and every check is made again then.
func (s *Server) recordEffectApproval(ctx context.Context, run store.RunRecord, actor string) error {
	_, err := s.store.AppendEvent(ctx, s.identity, proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventApproved, TimestampUTC: s.nowUTC(), Actor: actor, Summary: "Approved by " + actor + "; its worker may claim it",
		Details: map[string]any{"input_hash": run.InputHash}})
	return err
}

var _ effectkernel.Call = (*effectCall)(nil)
