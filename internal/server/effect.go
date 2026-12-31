package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/speculate"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tracectx"
)

// Every call of the proxy that may have an effect goes through the kernel
// (internal/effectkernel). This file has what REST and MCP over HTTP share: how a
// stored request is checked and sent, and how the outcome is answered. What they
// read from a request is in proxy_rest.go and proxy_mcp.go. A promotion of a shadow
// session sends its calls through the REST surface, and an approval goes to the
// kernel with the same proxyCall.

const (
	proxyActor = "http-proxy"
	mcpActor   = "mcp-http-proxy"
	// upstreamActor is who said that a call failed or succeeded.
	upstreamActor = "upstream-http"
)

func (s *Server) kernel() *effectkernel.Kernel {
	return &effectkernel.Kernel{Store: s.store, Identity: s.identity, Guards: s.guards, Config: s.cfg, Notifier: s.notifier,
		Owner: s.ownerID, WorkDir: s.workDir, Active: &s.sending, Now: s.now, Wall: s.now, Simulated: s.simulated, PendingStaleAfter: s.pendingStaleAfter,
		Log: s.log, Metrics: s.metrics, Detached: true, Cut: s.cut, Hide: s.hideError, BeforeBudget: s.testHookBeforeExecGuards,
		OnSettled: func(ctx context.Context, run store.RunRecord) {
			s.runEpochs().Settle(ctx, run)
			s.dropIFCEvidence(ctx, run)
		}}
}

// proxySurface is what the REST and the MCP surface have in common.
type proxySurface struct {
	s         *Server
	w         http.ResponseWriter
	r         *http.Request
	principal authPrincipal
	call      *proxyCall
	created   string // the ID that a new run gets
	// attributes are what readAttributes found. A run keeps those of its first call.
	attributes model.Attributes
	callback   string // the URL that readCallback found
	foreign    bool   // the key belongs to a run of another principal
}

// proposal makes a run of a request that was read and bound to its key.
func (p *proxySurface) proposal(run store.RunRecord, req guard.Request, admittedBy, mismatch string, same func(store.RunRecord) bool) *effectkernel.Proposal {
	s := p.s
	now := s.nowUTC()
	run.ID, run.TenantID, run.PrincipalID, run.State = s.newRunID(), s.tenantFromRequest(p.r), p.principal.Principal, store.StatePending
	run.CreatedAt, run.UpdatedAt, run.SearchAttributes, run.CallbackURL = now, now, p.attributes, p.callback
	p.created = run.ID
	traceOf(p.r).Store(run.Inputs) // a run keeps that of its first call
	if p.call != nil {
		if timeout := targetTimeout(p.call.target); timeout > 30*time.Second {
			_ = http.NewResponseController(p.w).SetWriteDeadline(time.Now().Add(timeout + 15*time.Second))
		}
	}
	return &effectkernel.Proposal{Run: run, AdmittedBy: admittedBy, Call: p.call, Guard: req, Admitted: p.admitted,
		Match: func(_ context.Context, existing store.RunRecord) error {
			// Never tell one principal what another one's call returned.
			if p.principal.Enforced && p.principal.Role == RoleAgent && existing.Inputs["_seigo_submitter"] != p.principal.Principal {
				p.foreign = true
				return &gateError{status: http.StatusForbidden, problemType: problemTypePrincipalRevoked, title: "Idempotency Key Forbidden",
					code: "idempotency_key_forbidden", detail: "idempotency key belongs to another principal"}
			}
			if !same(existing) {
				return &gateError{status: http.StatusUnprocessableEntity, problemType: problemTypeIdempotencyMismatch, title: "Idempotency Key Payload Mismatch",
					code: "idempotency_conflict", detail: mismatch, extras: map[string]any{"run_id": existing.ID}}
			}
			if intent := existing.Inputs["_seigo_git_intent"]; intent != "" && strings.TrimSpace(p.r.Header.Get("X-Seigo-Git-Intent")) != intent {
				return &gateError{status: http.StatusConflict, code: "retry must preserve the original git intent"}
			}
			return nil
		}}
}

// admitted finishes the admission of a new run.
func (p *proxySurface) admitted(ctx context.Context, run store.RunRecord) *admission.Refusal {
	for _, step := range []func() *gateError{
		func() *gateError { return p.s.persistIFCEvidence(ctx, p.r, run) },
		func() *gateError { return p.s.registerAdmittedIntent(ctx, run) },
		func() *gateError { return p.s.ruleGate(ctx, run) },
	} {
		if g := step(); g != nil {
			return g.refusal()
		}
	}
	return nil
}

// refusal puts a refusal of the server into the form of the kernel. render finds it
// again as the cause.
func (g *gateError) refusal() *admission.Refusal {
	if g == nil {
		return nil
	}
	return &admission.Refusal{Code: g.code, Detail: g.detail, Extras: g.extras, Cause: g, Pause: g.code == feedback.CodeRulesUnavailable}
}

// gateErrorOf is the answer to a refusal, whoever refused.
func gateErrorOf(ref *admission.Refusal) *gateError {
	if g := (*gateError)(nil); errors.As(ref.Cause, &g) {
		return g
	}
	g := &gateError{status: http.StatusConflict, code: ref.Code, detail: ref.Detail, extras: map[string]any{"detail": ref.Detail}}
	if ref.Code == feedback.CodeRunPruned {
		g.extras = maps.Clone(ref.Extras)
		g.extras["detail"] = ref.Detail
	}
	if ref.Code == effectkernel.CodeQuarantined {
		g.status, g.problemType, g.title = http.StatusForbidden, problemTypeQuarantined, "Quarantined"
	}
	return g
}

// Render implements effectkernel.Surface.
func (p *proxySurface) Render(ctx context.Context, out effectkernel.Outcome) {
	s, w, run := p.s, p.w, out.Run
	if run.ID != "" && out.Kind != effectkernel.Mismatched {
		w.Header().Set("X-Seigo-Run-Id", run.ID)
	}
	if run.ID != "" && run.ID != p.created && out.Kind != effectkernel.Mismatched {
		// The answer is new to this caller, whoever it was for at first.
		reader := p.principal
		reader.Principal = ifcPrincipalName(reader, p.r)
		write, cancel := store.Detached(ctx)
		err := s.recordRunRead(write, reader, ifcSessionFrom(p.r, reader), run)
		cancel()
		if err != nil {
			s.withholdOutput(w, run, err)
			return
		}
	}
	switch out.Kind {
	case effectkernel.Held, effectkernel.Settled, effectkernel.Reconciled, effectkernel.InFlight, effectkernel.Blocked, effectkernel.Sent:
		w.Header().Set("X-Seigo-State", run.State)
	default:
		// Whatever refused this request, the first one may have had its effect.
		if run.State == store.StateUncertain && !p.foreign {
			w.Header().Set("X-Seigo-State", run.State)
		}
	}
	p.call.render(ctx, w, out)
}

// render writes the answer to an outcome.
func (c *proxyCall) render(ctx context.Context, w http.ResponseWriter, out effectkernel.Outcome) {
	s, run := c.s, out.Run
	switch out.Kind {
	case effectkernel.Sent:
		c.renderSent(ctx, w, out)
	case effectkernel.Settled:
		c.renderSettled(ctx, w, run)
	case effectkernel.Reconciled:
		writeJSON(w, http.StatusOK, map[string]any{"auto_reconciled": true, "deduplicated": true, "run_id": run.ID,
			"state": run.State, "actor": run.ReconciliationActor, "probe": out.Probe})
	case effectkernel.Held:
		s.notifyEvent(ctx, w, run.ID, notify.ApprovalPending)
		if out.Repeated {
			writeJSON(w, http.StatusAccepted, map[string]any{"approval_required": true, "state": run.State, "run_id": run.ID, "operation_key": run.IdempotencyKey})
			return
		}
		speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait(run.State, protocol.EffectClass(out.Terms.Effect), 0))
		writeHeld(w, c.targetName, c.target, run, out.Policy)
	case effectkernel.InFlight:
		writeProblem(w, http.StatusConflict, problemTypeInFlight, "Operation In Flight", "an identical idempotent operation is already in flight",
			map[string]any{"error": feedback.CodeInFlight, "run_id": run.ID, "state": run.State})
	case effectkernel.Blocked:
		if out.RetryAfter > 0 {
			writeSlowDown(w, out, 0)
			return
		}
		if out.Ambiguous() {
			w.Header().Set(headerMCPWarning, warnOutcomeNotTrusted)
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": feedback.CodeBlockedReplay, "blocked_blind_replay": true, "run_id": run.ID,
			"operation_key": run.IdempotencyKey, "state": run.State, "detail": out.Detail})
	case effectkernel.CircuitOpen:
		if out.Full {
			w.Header().Set("Retry-After", "1")
		}
		writeCircuitOpen(w, run.ID)
	case effectkernel.PolicyRefused:
		writePolicyDenied(w, c.targetName, c.target, run.ID, out.Err.Error(), out.Terms.Params)
	case effectkernel.GuardRefused:
		writeGuardError(w, out.Err)
	case effectkernel.Refused:
		if out.Refusal.Pause {
			w.Header().Set("Retry-After", "5")
		}
		gateErrorOf(out.Refusal).write(w, run.ID)
	case effectkernel.Lost:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
	case effectkernel.Mismatched:
		if g := (*gateError)(nil); errors.As(out.Err, &g) {
			g.write(w, "") // the run can be of somebody else
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": out.Err.Error()})
	default:
		var extras map[string]any
		if run.ID != "" {
			extras = map[string]any{"run_id": run.ID}
		}
		s.internalError(w, out.Doing, out.Err, extras)
	}
}

// writeSlowDown passes on that the target wants to be left alone for a time. The
// same call may come again after it: Seigo then asks the target or repeats the call
// under its key, and until then does neither.
func writeSlowDown(w http.ResponseWriter, out effectkernel.Outcome, upstream int) {
	setRetryAfter(w.Header(), out.RetryAfter)
	body := map[string]any{"error": feedback.CodeUpstreamLimited, "run_id": out.Run.ID, "operation_key": out.Run.IdempotencyKey,
		"state": out.Run.State, "detail": out.Run.ErrorSummary}
	if upstream != 0 {
		body["upstream_status"] = upstream
	}
	writeJSON(w, http.StatusTooManyRequests, body)
}

// renderSettled answers with what became of an earlier call.
func (c *proxyCall) renderSettled(ctx context.Context, w http.ResponseWriter, run store.RunRecord) {
	if run.State == store.StateReconciled {
		w.Header().Set("X-Seigo-Reconciled", "true")
		if run.ReconciliationDisposition == store.DispositionSucceeded {
			writeJSON(w, http.StatusOK, map[string]any{"deduplicated": true, "reconciled": true, "run_id": run.ID, "state": run.State,
				"disposition": run.ReconciliationDisposition, "actor": run.ReconciliationActor, "reason": run.ReconciliationReason})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{"error": "reconciled_non_succeeded", "run_id": run.ID,
			"disposition": run.ReconciliationDisposition, "reason": run.ReconciliationReason})
		return
	}
	w.Header().Set(protocol.HeaderDeduplicated, "true")
	w.Header().Set(protocol.HeaderDuplicateOf, run.ID)
	if c.derived && feedback.RefusedBefore(run) == "" {
		asked, err := admission.ToldToAskAgain(ctx, c.s.store, run)
		if err != nil {
			c.s.internalError(w, "read the evidence of the run", err, map[string]any{"run_id": run.ID})
			return
		}
		if !asked {
			writeDuplicate(w, run, c.isMCP)
			return
		}
	}
	if run.TargetOutputTruncated {
		w.Header().Set("X-Seigo-Truncated", "true")
	}
	ct := strings.TrimSpace(run.TargetOutputContentType)
	if ct == "" {
		if _, encoding := store.EncodeOutput(run.TargetOutput); encoding != "" {
			ct = "application/octet-stream" // what the target called it is not stored
		} else {
			ct = "application/json"
		}
	}
	w.Header().Set("Content-Type", ct)
	answered := run.ExitCode != nil && *run.ExitCode >= 200 && *run.ExitCode < 600
	stored := []byte(run.TargetOutput)
	forClient := stored
	if c.isMCP && len(c.rpcID) > 0 {
		forClient = feedback.MarkDuplicate(storedMCPAnswer(run.TargetOutput, c.rpcID), run.ID)
	}
	if run.State != store.StateFailed {
		status := http.StatusOK
		if answered {
			status = *run.ExitCode
		}
		if len(forClient) == 0 {
			body := map[string]any{"deduplicated": true, "run_id": run.ID, "state": run.State}
			if run.TargetOutputTruncated {
				body["truncated"] = true
			}
			writeJSON(w, status, body)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(forClient)
		return
	}
	if len(stored) > 0 && answered {
		if c.isMCP && storedMCPAmbiguous(stored) {
			w.Header().Set(headerMCPWarning, warnAmbiguousResponse)
		}
		if forClient == nil {
			writeTargetAnswer(w, *run.ExitCode, ct, stored, true)
			return
		}
		w.WriteHeader(*run.ExitCode)
		_, _ = w.Write(forClient)
		return
	}
	if code := feedback.RefusedBefore(run); code != "" {
		writeRefusedBefore(w, c.targetName, c.target, run, code, c.body(run))
		return
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": "operation_failed", "run_id": run.ID, "state": run.State, "detail": run.ErrorSummary})
}

// renderSent answers with what the target just said.
func (c *proxyCall) renderSent(ctx context.Context, w http.ResponseWriter, out effectkernel.Outcome) {
	s, run, said := c.s, out.Run, c.said
	if said.warning != "" {
		w.Header().Set(headerMCPWarning, said.warning)
	}
	if run.State == store.StateUncertain && out.RetryAfter > 0 {
		writeSlowDown(w, out, said.status)
		return
	}
	if run.State == store.StateUncertain {
		body := map[string]any{"error": feedback.CodeOutcomeUnknown, "state": run.State, "run_id": run.ID, "operation_key": run.IdempotencyKey, "detail": run.ErrorSummary}
		if said.code != "" {
			body["error"] = said.code
		}
		if said.status != 0 {
			body["upstream_status"] = said.status
		}
		writeJSON(w, http.StatusBadGateway, body)
		return
	}
	if out.Unrecorded != nil {
		w.Header().Set(protocol.HeaderSettlementWarning, protocol.NotRecorded)
	}
	if out.Fence != nil {
		// The target reported success, and the status has to say so.
		w.Header().Set("X-Seigo-Fence-Warning", s.hideError("commit the fence", out.Fence))
	}
	if said.labelErr != nil {
		s.withholdOutput(w, run, said.labelErr)
		return
	}
	contentType := said.header.Get("Content-Type")
	if run.State == store.StateFailed {
		copyUpstreamHeaders(w.Header(), said.header, c.isMCP, said.injected)
		writeTargetAnswer(w, said.status, contentType, said.body, c.isMCP)
		return
	}
	speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait(run.State, protocol.EffectClass(out.Terms.Effect), 0))
	if said.truncated || run.TargetOutputTruncated {
		w.Header().Set("X-Seigo-Truncated", "true")
	}
	copyUpstreamHeaders(w.Header(), said.header, c.isMCP, said.injected)
	if c.isMCP {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		s.observeServerRequests(ctx, w, mcpPeer{runTenant(run), runActor(run), c.targetName,
			mcpSession(said.header, run.Inputs["_mcp_hdr_"+strings.ToLower(protocol.HeaderMCPSessionID)])}, contentType, said.body)
	}
	w.WriteHeader(said.status)
	_, _ = w.Write(said.body)
}

// proxyCall sends the stored request of a run to its target.
type proxyCall struct {
	s          *Server
	targetName string
	target     config.TargetConfig
	isMCP      bool
	rpcID      json.RawMessage // of the MCP client that waits

	// What the caller sent now, for runs from versions that did not store it.
	method, url, contentType string
	rawBody                  []byte
	// derived says that the caller gave no key, so an equal call can be a new intent.
	derived bool

	said targetAnswer
}

// targetAnswer is what came back from the target.
type targetAnswer struct {
	status    int
	header    http.Header
	body      []byte
	truncated bool
	injected  *broker.Injected
	labelErr  error  // the labels of the answer were not recorded
	warning   string // about how MCP parsers read the answer
	code      string // why nothing came back, if that is Seigo's own fault
}

func storedOr(run store.RunRecord, name, given string) string {
	if v := run.Inputs[name]; v != "" {
		return v
	}
	return given
}

func (c *proxyCall) body(run store.RunRecord) []byte {
	if b, ok := run.Inputs["_http_body"]; ok {
		return []byte(b)
	}
	return c.rawBody
}

// tool is the MCP tool that run calls, or empty for a REST request.
func (c *proxyCall) tool(run store.RunRecord) string {
	if c.isMCP {
		return run.Inputs["tool"]
	}
	return ""
}

// Terms implements effectkernel.Call.
func (c *proxyCall) Terms(run store.RunRecord) effectkernel.Terms {
	s, effect := c.s, effectForRun(c.target, run.Inputs)
	transport, scope, actor := "http", "http:"+c.targetName+":*", proxyActor
	upstream := proof.RedactTextSecrets(s.upstreamForRun(c.target, run, c.url))
	authorized := fmt.Sprintf("Authorized %s %s (key=%s)", storedOr(run, "_http_method", c.method), upstream, run.IdempotencyKey)
	if c.isMCP {
		transport, scope, actor = "mcp", "mcp-http:"+c.targetName+":*", mcpActor
		authorized = "Authorized HTTP MCP tool " + run.Inputs["tool"]
	}
	dispatched := fmt.Sprintf("Dispatched %s %s with Idempotency-Key", storedOr(run, "_http_method", c.method), upstream)
	if key := reconcile.StripeStampOf(run.Inputs); key != "" && !c.isMCP {
		dispatched += " and metadata[" + key + "]"
	}
	t := effectkernel.Terms{
		Actor: actor, Scope: scope, Policy: c.target.Policy, RequireApproval: c.target.RequireApproval,
		Risk:   guard.RiskRequest{Transport: transport, Target: c.targetName, Operation: storedOperation(run.Inputs)},
		Effect: effect, Retention: retentionForRun(c.target, run.Inputs), TimedAbsentRetry: c.target.AllowTimedAbsentRetry,
		Identity: identityForRun(c.target, run.Inputs), Operation: effectOperation(c.targetName, run.Inputs),
		Guard: s.guardPolicyForTarget(c.target, effect), Resource: run.ActionName, Timeout: targetTimeout(c.target),
		Heartbeat: c.target.Heartbeat(), TotalDeadline: c.target.Total(),
		Authorized: effectkernel.Note{Summary: authorized}, Dispatched: effectkernel.Note{Summary: dispatched},
	}
	if t.Params, t.ParamsErr = storedPolicyParams(run.Inputs, c.body(run)); t.ParamsErr != nil {
		t.ParamsErr = fmt.Errorf("%w: the stored request cannot be read: %v", policy.ErrPolicyDenied, t.ParamsErr)
	}
	// A probe that cannot be built leaves the run to a person.
	t.Driver, _ = s.driverForTarget(c.targetName)
	return t
}

// Check implements effectkernel.Call. Bytes other than the ones that were admitted,
// and approved, are never sent.
func (c *proxyCall) Check(ctx context.Context, run store.RunRecord) *admission.Refusal {
	if err := verifyStoredRequest(c.target, run); err != nil {
		g := &gateError{status: http.StatusConflict, problemType: problemTypeStoredRequestCorrupt, title: "Stored Request Corrupt",
			code: codeStoredRequestCorrupt, detail: err.Error()}
		return g.refusal()
	}
	return c.s.ruleGate(ctx, run).refusal()
}

// Gate implements effectkernel.Call.
func (c *proxyCall) Gate(ctx context.Context, run store.RunRecord) *admission.Refusal {
	// The address is that of the target, whatever the stored request says.
	if err := pinToTargetOrigin(c.target, c.s.upstreamForRun(c.target, run, c.url), c.isMCP); err != nil {
		return (&gateError{status: http.StatusConflict, code: "origin_pin_violation", detail: err.Error(), extras: map[string]any{"detail": err.Error()}}).refusal()
	}
	if _, err := applyStripeStamp(run, c.body(run)); err != nil {
		return (&gateError{status: http.StatusConflict, code: "metadata_stamp_failed", detail: err.Error(), extras: map[string]any{"detail": err.Error()}}).refusal()
	}
	if g := c.s.preDispatchGate(ctx, run); g != nil {
		return g.refusal()
	}
	// The session's cached reads are older than this write from here on.
	c.s.forgetSessionReads(ctx, run)
	return nil
}

// Send implements effectkernel.Call.
func (c *proxyCall) Send(ctx context.Context, run store.RunRecord, fence *concurrency.FenceToken) effectkernel.Report {
	s, said := c.s, &c.said
	*said = targetAnswer{}
	// Again: the session may have entered another epoch in between.
	defer func() {
		ctx, cancel := store.Detached(ctx)
		defer cancel()
		s.forgetSessionReads(ctx, run)
	}()
	unknown := func(reason string) effectkernel.Report {
		return effectkernel.Report{State: store.StateUncertain, Reason: said.injected.ScrubString(reason)}
	}
	ctx, cancel := context.WithTimeout(ctx, targetTimeout(c.target))
	defer cancel()
	req, reason, err := c.request(ctx, run, fence)
	if err != nil {
		return unknown(reason + err.Error())
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		if s.cut.Err() != nil {
			err = errors.New("the server stopped before the answer came")
		}
		return unknown(fmt.Sprintf("upstream transport error: %v", err))
	}
	defer func() { _ = resp.Body.Close() }()
	most := s.maxBodyBytes
	if most <= 0 {
		most = DefaultMaxBodyBytes
	}
	body, readErr := readCounted(ctx, resp.Body, most, true)
	body = said.injected.Scrub(body)
	// The run is settled whether or not the labels are recorded: the call was made.
	// Only the answer is withheld.
	labelCtx, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	said.labelErr = s.recordRunOutput(labelCtx, run, c.target)
	contentType := said.injected.ScrubString(strings.TrimSpace(resp.Header.Get("Content-Type")))
	is2xx := resp.StatusCode >= 200 && resp.StatusCode < 300
	truncated := false
	if int64(len(body)) > most {
		if !is2xx || c.isMCP {
			return unknown(fmt.Sprintf("upstream response exceeded max size (%d bytes)", most))
		}
		body = body[:most]
		truncated = true
	}
	if readErr != nil && is2xx && !c.isMCP {
		truncated = true
		readErr = nil
	}
	if readErr != nil || outcomeUnknownStatus(resp.StatusCode) {
		said.status = resp.StatusCode
		pause, why := retryAfter(resp.StatusCode, resp.Header, s.now()), fmt.Sprintf("upstream returned HTTP %d (readErr=%v)", resp.StatusCode, readErr)
		if pause > 0 {
			why += fmt.Sprintf(" and wants no request for %s", pause.Round(time.Second))
		}
		rep := unknown(why)
		rep.RetryAfter = pause
		return rep
	}
	rep := effectkernel.Report{State: store.StateReported, ExitCode: &resp.StatusCode, Output: string(body), OutputContentType: contentType, OutputTruncated: truncated, Actor: upstreamActor}
	// An error says that the call failed, not that it changed nothing: the target may
	// have stopped halfway.
	failed := store.StateUncertain
	if c.target.AtomicErrorsFor(c.tool(run)) {
		failed = store.StateFailed
	}
	badStatus := !is2xx
	if badStatus {
		rep.State, rep.Reason = failed, fmt.Sprintf("upstream returned non-2xx HTTP %d", resp.StatusCode)
	}
	if c.isMCP {
		envelope := checkMCPResponse(contentType, body)
		switch failure, unreadable := detectMCPError(contentType, body); {
		case badStatus:
			if errors.Is(envelope, protocol.ErrAmbiguousEnvelope) {
				said.warning = warnAmbiguousResponse
			}
		case envelope != nil:
			// Another parser could read another outcome: neither success nor
			// failure is proven.
			said.warning = warnOutcomeNotTrusted
			rep.State, rep.Reason = store.StateUncertain, protocol.AmbiguousReplyReason+envelope.Error()
		case unreadable:
			rep.State, rep.Reason = store.StateUncertain, "unparsable MCP upstream response (marking UNCERTAIN)"
		case failure != "":
			rep.State, rep.Reason = failed, failure
			badStatus = true
		}
	}
	if badStatus && failed == store.StateUncertain {
		rep.Reason += effectkernel.NotAtomic
		said.status = resp.StatusCode
	}
	if rep.State != store.StateUncertain {
		said.status, said.header, said.body, said.truncated = resp.StatusCode, resp.Header, body, truncated
	}
	if rep.State == store.StateReported {
		note := effectkernel.Note{Summary: fmt.Sprintf("Upstream returned HTTP %d", resp.StatusCode)}
		if truncated {
			note.Summary = fmt.Sprintf("Upstream returned HTTP %d (response body truncated)", resp.StatusCode)
			note.Details = map[string]any{"truncated": true}
		}
		rep.Evidence = []effectkernel.Evidence{{Type: proof.EventTargetReported, Actor: upstreamActor, Note: note}}
	}
	return rep
}

// request builds the request of run. Secrets come into it here, after every check
// has passed under the claim, and only for the address of the target. The text says
// what failed.
func (c *proxyCall) request(ctx context.Context, run store.RunRecord, fence *concurrency.FenceToken) (*http.Request, string, error) {
	s, target, said := c.s, c.target, &c.said
	upstream := s.upstreamForRun(target, run, c.url)
	secrets := len(target.SecretRefs) > 0 && s.broker != nil
	var clearance broker.Clearance
	if secrets {
		origin, pathPrefix, err := broker.ClearanceOriginFromBaseURL(target.BaseURL)
		if err != nil {
			said.code = "broker_origin_error"
			return nil, "broker origin error: ", err
		}
		clearance = broker.Clearance{RunID: run.ID, Owner: run.DispatchOwner, Generation: run.DispatchGeneration,
			PolicyPassed: true, GuardsPassed: true, Approved: true, ExpectedOrigin: origin, ExpectedPathPrefix: pathPrefix}
		expanded, injected, err := s.broker.ExpandURL(ctx, upstream, target.SecretRefs, clearance)
		if err != nil {
			said.code = "broker_secret_error"
			return nil, "broker url expansion failed: ", err
		}
		upstream, said.injected = expanded, said.injected.Merge(injected)
	}
	body, err := applyStripeStamp(run, c.body(run))
	if err != nil {
		return nil, "metadata stamp failed: ", err
	}
	if c.isMCP {
		// The server sees no header of ours, so the key goes into the call.
		var place *protocol.KeyPlace
		if at, ok := target.KeyPlaceFor(c.tool(run)); ok {
			place = &at
		}
		if body, err = protocol.CarryKey(body, place, run.IdempotencyKey); err != nil {
			return nil, "the key could not be put into the call: ", err
		}
	}
	req, err := http.NewRequestWithContext(ctx, storedOr(run, "_http_method", c.method), upstream, bytes.NewReader(body))
	if err != nil {
		return nil, "", err
	}
	if ct := storedOr(run, "_content_type", c.contentType); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("Idempotency-Key", run.IdempotencyKey)
	if fence != nil {
		// Signed RFC-006 fence token ("ft2.<b64url(resource)>.<epoch>.<version>.<b64url(sig)>").
		ft := protocol.FenceToken{ResourceKey: fence.ResourceKey, Epoch: fence.FenceEpoch, Version: fence.Version}
		if s.identity != nil {
			req.Header.Set(protocol.HeaderFenceToken, ft.Sign(s.identity.PrivateKey))
		} else {
			req.Header.Set(protocol.HeaderFenceToken, ft.String())
		}
	}
	if run.HeartbeatTimeoutMS > 0 {
		req.Header.Set(protocol.HeaderRunID, run.ID)
		req.Header.Set(protocol.HeaderDispatchOwner, run.DispatchOwner)
		req.Header.Set(protocol.HeaderDispatchGeneration, strconv.FormatInt(run.DispatchGeneration, 10))
	}
	if c.isMCP {
		for _, hdr := range protocol.MCPTransportHeaders {
			if v := strings.TrimSpace(run.Inputs["_mcp_hdr_"+strings.ToLower(hdr)]); v != "" {
				req.Header.Set(hdr, v)
			}
		}
	} else if acct := run.Inputs[inputStripeAccount]; acct != "" {
		req.Header.Set(headerStripeAccount, acct)
	}
	if target.TraceContext {
		tracectx.FromInputs(run.Inputs).Headers(req.Header.Set)
	}
	cleanEgress(req.Header, target)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if secrets {
		injected, err := s.broker.Inject(ctx, req, target.SecretRefs, clearance)
		if err != nil {
			said.code = "broker_secret_error"
			return nil, "broker inject failed: ", err
		}
		said.injected = said.injected.Merge(injected)
	}
	return req, "", nil
}

// dispatchApprovedProxyRun sends a run that approval allows. It returns the run as
// it is now, and an error unless the request was sent.
func (s *Server) dispatchApprovedProxyRun(ctx context.Context, run store.RunRecord, approval *permit.ApprovalPermit, targetName, actor string) (*store.RunRecord, int, error) {
	if approval == nil {
		return &run, http.StatusConflict, permit.ErrNone
	}
	target, ok := s.cfg.Targets[targetName]
	if !ok {
		return &run, http.StatusNotFound, fmt.Errorf("unknown target %q", targetName)
	}
	if intent := run.Inputs["_seigo_git_intent"]; intent != "" {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost", nil)
		if err != nil {
			return &run, http.StatusInternalServerError, errors.New(s.hideError("check the Git intent of the run", err))
		}
		request.Header.Set("X-Seigo-Git-Intent", intent)
		request.Header.Set("X-Seigo-Git-Lease-Id", run.Inputs["_seigo_git_lease_id"])
		response := &captureResponseWriter{header: make(http.Header)}
		release, ok := s.enforceGitIntent(response, request, authPrincipal{Principal: run.Inputs["_seigo_submitter"], Enforced: true})
		if !ok {
			return &run, http.StatusConflict, errors.New("git intent conflict at approval")
		}
		defer release()
	}
	if workerRun(run) {
		return &run, http.StatusConflict, errors.New("a worker carries out this run")
	}
	call := &proxyCall{s: s, targetName: targetName, target: target, isMCP: run.Inputs["_seigo_is_mcp"] == "true"}
	out := s.kernel().Approve(ctx, run, call, effectkernel.Approval{By: actor, Permit: approval})
	captured := func() (*store.RunRecord, int, error) {
		rec := &captureResponseWriter{header: http.Header{}}
		call.render(ctx, rec, out)
		return &out.Run, rec.code(), &capturedProblem{status: rec.code(), contentType: rec.header.Get("Content-Type"),
			retryAfter: rec.header.Get("Retry-After"), body: rec.body.Bytes()}
	}
	status := http.StatusConflict
	switch out.Kind {
	case effectkernel.Sent:
		return &out.Run, http.StatusOK, nil
	case effectkernel.Refused:
		// The approver gets the same problem as any caller.
		return captured()
	case effectkernel.PolicyRefused:
		status = http.StatusForbidden
	case effectkernel.GuardRefused:
		if errors.Is(out.Err, guard.ErrQueueShed) { // the run still waits for its approval
			return captured()
		}
		if errors.Is(out.Err, guard.ErrQuarantined) || errors.Is(out.Err, guard.ErrLeaseDenied) {
			status = http.StatusForbidden
		}
	case effectkernel.Faulted:
		return &out.Run, http.StatusInternalServerError, errors.New(s.hideError(out.Doing, out.Err))
	case effectkernel.Mismatched, effectkernel.Lost:
	default:
		return &out.Run, status, errors.New("run is no longer awaiting approval")
	}
	return &out.Run, status, out.Err
}

// capturedProblem carries a refusal that was written for another response.
type capturedProblem struct {
	status      int
	contentType string
	retryAfter  string
	body        []byte
}

func (c *capturedProblem) Error() string { return string(c.body) }

func (c *capturedProblem) write(w http.ResponseWriter) {
	if c.retryAfter != "" {
		w.Header().Set("Retry-After", c.retryAfter)
	}
	var body map[string]any
	if json.Unmarshal(c.body, &body) == nil {
		writeJSON(w, c.status, body)
		return
	}
	w.Header().Set("Content-Type", c.contentType)
	w.WriteHeader(c.status)
	_, _ = w.Write(c.body)
}

func (s *Server) driverForTarget(targetName string) (reconcile.Driver, error) {
	if s.drivers != nil {
		if d, ok := s.drivers[targetName]; ok && d != nil {
			return d, nil
		}
	}
	if t, ok := s.cfg.Targets[targetName]; ok && t.Reconcile != nil {
		return reconcile.FromConfig(t.Reconcile)
	}
	return nil, nil
}
