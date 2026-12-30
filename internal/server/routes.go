package server

import (
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w = newAgentReply(w, r)
	if !s.active.enter() {
		w.Header().Set("Connection", "close")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": feedback.CodeUnreachable, "detail": "the server is stopping"})
		return
	}
	defer s.active.leave()
	ctx, done := s.untilCut(r.Context())
	defer done()
	r = r.WithContext(ctx)
	// Before anything reads the other headers: another version may give them
	// another meaning.
	if err := protocol.CheckProtocol(r.Header); err != nil {
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		writeProblem(w, http.StatusBadRequest, problemTypeUnsupportedProtocol, "Unsupported Protocol", err.Error(),
			map[string]any{"error": "unsupported_protocol", "supported": []string{protocol.ProtocolVersion}})
		return
	}
	// Every route: the header names the agent when authentication is off.
	for _, v := range r.Header.Values(protocol.HeaderAgentID) {
		if strings.TrimSpace(v) == reservedPrincipal {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_guard_input", "detail": protocol.HeaderAgentID + `: "*" is reserved`})
			return
		}
	}
	// Before the authentication, which uses up the proof of the caller.
	if refuseEarlyWrite(w, r) {
		return
	}
	r, ok := s.authenticateRequest(w, gitCredentials(r))
	if !ok {
		return
	}
	r, release := s.ticketFor(r)
	defer release()
	if h, pattern := s.mux.Handler(r); pattern == "" && s.noRoute(w, r, h) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

// noRoute answers a request that no route is for, which the mux would do as plain
// text. h is what the mux would use. It can also be a redirect, which stays.
func (s *Server) noRoute(w http.ResponseWriter, r *http.Request, h http.Handler) bool {
	said := &captureResponseWriter{header: http.Header{}}
	h.ServeHTTP(said, r)
	switch status := said.code(); status {
	case http.StatusMethodNotAllowed:
		w.Header().Set("Allow", said.header.Get("Allow"))
		writeJSON(w, status, map[string]any{"error": "method_not_allowed", "detail": "this path does not take " + r.Method})
	case http.StatusNotFound:
		writeJSON(w, status, map[string]any{"error": feedback.CodeNotFound, "detail": "there is nothing at this path"})
	default:
		return false
	}
	return true
}

// registerRoutes gives every route its lane.
func (s *Server) registerRoutes() {
	s.on(laneNone, "GET /healthz", s.handleHealthz)
	s.on(laneNone, "GET /v1/health", s.handleHealth)
	s.on(laneNone, "GET /metrics", s.handleMetrics) // also when the lanes are full
	s.on(laneCaller, "GET /v1/manifests/{target}", s.handleManifest)
	s.on(laneCaller, "POST /v1/manifests/{target}/approve", s.handleManifest)
	s.on(laneCaller, "GET /v1/remote-profile", s.handleRemoteProfile)
	s.on(laneCaller, "GET /v1/changes", s.handleListChanges)
	s.on(laneCaller, "GET /v1/changes/{id}", s.handleGetChange)
	s.on(laneCaller, "GET /v1/runs", s.handleListRuns)
	s.on(laneCaller, "GET /v1/runs/{id}", s.handleGetRun)
	s.on(laneWait, "GET /v1/runs/{id}/wait", s.handleWaitRun)
	s.on(laneApproval, "POST /v1/runs/{id}/approve", s.handleApproveRun)
	s.on(laneCaller, "POST /v1/runs/{id}/deny", s.handleDenyRun)
	s.on(laneCaller, "POST /v1/runs/{id}/approval-token", s.handleApprovalToken)
	s.on(laneCaller, "POST /v1/runs/{id}/reconcile", s.handleReconcileRun)
	s.on(laneCaller, "POST /v1/runs/{id}/heartbeat", s.handleHeartbeat)
	// The first two can have a large body or wait for a lock, and take a slot of the
	// data lane once the body is there. A settlement ends such a wait, so it has none.
	s.on(laneNone, "POST /v1/effects/prepare", s.handleEffectPrepare)
	s.on(laneNone, "POST /v1/effects/{id}/claim", s.handleEffectClaim)
	s.on(laneCaller, "POST /v1/effects/{id}/settle", s.handleEffectSettle)
	s.on(laneProbe, "POST /v1/effects/{id}/reconcile", s.handleEffectReconcile)
	s.on(laneProbe, "POST /v1/runs/{id}/probe", s.handleProbeRun)
	s.on(laneCaller, "GET /v1/runs/{id}/proof", s.handleProofRun)
	s.on(laneCaller, "GET /v1/runs/{id}/receipt", s.handleReceiptRun)
	s.on(laneNone, "GET /v1/events", s.handleEventsSSE)
	s.on(laneCaller, "POST /v1/ifc/sessions", s.handleIFCIssueSession)
	s.on(laneCaller, "POST /v1/ifc/taint", s.handleIFCRecordTaint)
	s.on(laneCaller, "POST /v1/ifc/scopes", s.handleIFCForkScope)
	s.on(laneCaller, "GET /v1/ifc/scopes/{id}", s.handleIFCGetScope)
	s.on(laneCaller, "GET /v1/ifc/budget", s.handleIFCGetBudget)
	s.on(laneCaller, "POST /v1/ifc/budget-grants", s.handleIFCBudgetGrant)
	s.on(laneCaller, "POST /v1/ifc/scopes/{id}/taint", s.handleIFCScopeTaint)
	// It can wait for its moment: see ScopeManager.UseExitQuantum.
	s.on(laneNone, "POST /v1/ifc/scopes/{id}/exit", s.handleIFCScopeExit)
	if s.memory != nil {
		memHandler := s.memory.HandlerWith(s.memoryAccess, writeJSON).ServeHTTP
		s.on(laneCaller, "/v1/memory", memHandler)
		s.on(laneCaller, "/v1/memory/", memHandler)
		s.on(laneCaller, "POST /v1/memory/revoke", s.handleMemorySource)
		s.on(laneCaller, "GET /v1/memory/influence", s.handleMemorySource)
	}

	// Multi-Step Sagas (DCC) & Surgical Quarantine Airlock APIs.
	s.on(laneCaller, "POST /v1/devices/challenge", s.handleDeviceChallenge)
	s.on(laneCaller, "POST /v1/devices/bind", s.handleDeviceBind)
	s.on(laneCaller, "POST /v1/principals/revoke", s.handlePrincipalRevoke)
	s.on(laneCallback, "POST /v1/webhooks/callback", s.handleWebhookCallback)
	s.on(laneCaller, "POST /v1/gitfence/acquire", s.handleGitFenceAcquire)
	s.on(laneCaller, "POST /v1/gitfence/release", s.handleGitFenceRelease)
	s.on(laneCaller, "POST /v1/tx", s.handleTxBegin)
	s.on(laneCaller, "GET /v1/tx", s.handleTxList)
	s.on(laneCaller, "GET /v1/tx/{id}", s.handleTxGet)
	s.on(laneCaller, "POST /v1/tx/{id}/step", s.handleTxAddStep)
	s.on(laneCaller, "POST /v1/tx/{id}/commit-step", s.handleTxCommitStep)
	s.on(laneCaller, "POST /v1/tx/{id}/commit", s.handleTxCommit)
	s.on(laneApproval, "POST /v1/tx/{id}/compensate", s.handleTxCompensate)
	s.on(laneApproval, "POST /v1/tx/{id}/repair", s.handleTxRepair)
	s.on(laneCaller, "POST /v1/tx/{id}/steps/{step}/resolve", s.handleTxResolveStep)
	s.on(laneCaller, "POST /v1/tx/{id}/steps/{step}/run", s.handleTxAttachRun)
	s.on(laneCaller, "POST /v1/quarantine", s.handleQuarantine)
	s.on(laneCaller, "GET /v1/quarantine", s.handleQuarantineStatus)
	s.on(laneCaller, "POST /v1/leases", s.handleLeaseIssue)
	s.on(laneCaller, "POST /v1/leases/{id}/revoke", s.handleLeaseRevoke)
	s.on(laneCaller, "POST /v1/epochs/start", s.handleEpochStart)
	s.on(laneCaller, "POST /v1/epochs/advance", s.handleEpochAdvance)
	s.on(laneCaller, "POST /v1/epochs/approvals", s.handleEpochRecordApproval)
	s.on(laneCaller, "POST /v1/epochs/rollback", s.handleEpochRollback)
	s.on(laneCaller, "GET /v1/concurrency/{key}", s.handleConcurrencyStatus)

	// Transparent REST Effect Proxy & Streamable-HTTP MCP Proxy.
	s.registerShadowRoutes()
	// These take a slot of the data lane once the body is there: a caller that sends
	// slowly holds none.
	s.on(laneNone, "/proxy/", s.handleRESTProxy)
	s.on(laneNone, "/mcp/", s.handleHTTPMCPProxy)
}
