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
	r, ok := s.authenticateRequest(w, gitCredentials(r))
	if !ok {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/manifests/{target}", s.handleManifest)
	s.mux.HandleFunc("POST /v1/manifests/{target}/approve", s.handleManifest)
	s.mux.HandleFunc("GET /v1/remote-profile", s.handleRemoteProfile)
	s.mux.HandleFunc("GET /v1/changes", s.handleListChanges)
	s.mux.HandleFunc("GET /v1/changes/{id}", s.handleGetChange)
	s.mux.HandleFunc("GET /v1/runs", s.handleListRuns)
	s.mux.HandleFunc("GET /v1/runs/{id}", s.handleGetRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/approve", s.handleApproveRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/deny", s.handleDenyRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/approval-token", s.handleApprovalToken)
	s.mux.HandleFunc("POST /v1/runs/{id}/reconcile", s.handleReconcileRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/probe", s.handleProbeRun)
	s.mux.HandleFunc("GET /v1/runs/{id}/proof", s.handleProofRun)
	s.mux.HandleFunc("GET /v1/runs/{id}/receipt", s.handleReceiptRun)
	s.mux.HandleFunc("GET /v1/events", s.handleEventsSSE)
	s.mux.HandleFunc("POST /v1/ifc/sessions", s.handleIFCIssueSession)
	s.mux.HandleFunc("POST /v1/ifc/taint", s.handleIFCRecordTaint)
	s.mux.HandleFunc("POST /v1/ifc/scopes", s.handleIFCForkScope)
	s.mux.HandleFunc("GET /v1/ifc/scopes/{id}", s.handleIFCGetScope)
	s.mux.HandleFunc("GET /v1/ifc/budget", s.handleIFCGetBudget)
	s.mux.HandleFunc("POST /v1/ifc/budget-grants", s.handleIFCBudgetGrant)
	s.mux.HandleFunc("POST /v1/ifc/scopes/{id}/taint", s.handleIFCScopeTaint)
	s.mux.HandleFunc("POST /v1/ifc/scopes/{id}/exit", s.handleIFCScopeExit)
	if s.memory != nil {
		memHandler := s.memory.Handler(s.memoryAccess)
		s.mux.Handle("/v1/memory", memHandler)
		s.mux.Handle("/v1/memory/", memHandler)
		s.mux.HandleFunc("POST /v1/memory/revoke", s.handleMemorySource)
		s.mux.HandleFunc("GET /v1/memory/influence", s.handleMemorySource)
	}

	// Multi-Step Sagas (DCC) & Surgical Quarantine Airlock APIs.
	s.mux.HandleFunc("POST /v1/devices/challenge", s.handleDeviceChallenge)
	s.mux.HandleFunc("POST /v1/devices/bind", s.handleDeviceBind)
	s.mux.HandleFunc("POST /v1/principals/revoke", s.handlePrincipalRevoke)
	s.mux.HandleFunc("POST /v1/webhooks/callback", s.handleWebhookCallback)
	s.mux.HandleFunc("POST /v1/gitfence/acquire", s.handleGitFenceAcquire)
	s.mux.HandleFunc("POST /v1/gitfence/release", s.handleGitFenceRelease)
	s.mux.HandleFunc("POST /v1/tx", s.handleTxBegin)
	s.mux.HandleFunc("GET /v1/tx", s.handleTxList)
	s.mux.HandleFunc("GET /v1/tx/{id}", s.handleTxGet)
	s.mux.HandleFunc("POST /v1/tx/{id}/step", s.handleTxAddStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/commit-step", s.handleTxCommitStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/commit", s.handleTxCommit)
	s.mux.HandleFunc("POST /v1/tx/{id}/compensate", s.handleTxCompensate)
	s.mux.HandleFunc("POST /v1/tx/{id}/repair", s.handleTxRepair)
	s.mux.HandleFunc("POST /v1/tx/{id}/steps/{step}/resolve", s.handleTxResolveStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/steps/{step}/run", s.handleTxAttachRun)
	s.mux.HandleFunc("POST /v1/quarantine", s.handleQuarantine)
	s.mux.HandleFunc("GET /v1/quarantine", s.handleQuarantineStatus)
	s.mux.HandleFunc("POST /v1/leases", s.handleLeaseIssue)
	s.mux.HandleFunc("POST /v1/leases/{id}/revoke", s.handleLeaseRevoke)
	s.mux.HandleFunc("POST /v1/epochs/start", s.handleEpochStart)
	s.mux.HandleFunc("POST /v1/epochs/advance", s.handleEpochAdvance)
	s.mux.HandleFunc("POST /v1/epochs/approvals", s.handleEpochRecordApproval)
	s.mux.HandleFunc("POST /v1/epochs/rollback", s.handleEpochRollback)
	s.mux.HandleFunc("GET /v1/concurrency/{key}", s.handleConcurrencyStatus)

	// Transparent REST Effect Proxy & Streamable-HTTP MCP Proxy.
	s.registerShadowRoutes()
	s.mux.HandleFunc("/proxy/", s.handleRESTProxy)
	s.mux.HandleFunc("/mcp/", s.handleHTTPMCPProxy)
}
