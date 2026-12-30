package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
)

func (s *Server) handleHTTPMCPProxy(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	releaseIntent, ok := s.enforceGitIntent(w, r, principal)
	if !ok {
		return
	}
	defer releaseIntent()
	// There is no server-sent stream to open and no session to delete here. A
	// client that tries one expects 405 and carries on.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	targetName := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
	target, ok := s.cfg.Targets[targetName]
	if !ok || strings.TrimSpace(target.BaseURL) == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTarget, "detail": fmt.Sprintf("unknown mcp target %q", targetName)})
		return
	}
	if s.refuseUngranted(w, principal, targetName) {
		return
	}
	if !target.ServesMCP() {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeToolNotAllowed})
		return
	}

	rawBody, err := readBodyStrict(w, r, s.maxBodyBytes)
	if err != nil {
		if errors.Is(err, errOverloaded) {
			writeOverloaded(w)
			return
		}
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if !s.enter(w, r, laneData) {
		return
	}
	// T15: Go decodes struct fields case-insensitively and keeps the last
	// duplicate; a JS or Python target may not. Reject any envelope that is
	// not unambiguous under seigo.profile.v1 before classifying it, so Seigo
	// and the target always see the same method, tool and arguments.
	if _, perr := protocol.JCS(rawBody); perr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error: ambiguous or non-profile JSON: " + perr.Error()}})
		return
	}
	if perr := protocol.CheckExactEnvelopeMembers(rawBody); perr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error: " + perr.Error()}})
		return
	}
	var rpcReq struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(rawBody, &rpcReq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error"}})
		return
	}

	if rpcReq.Method != protocol.MCPToolsCall {
		// Only an exact, case-sensitive allowlist of methods passes without
		// admission; a client's response to a server request (no method,
		// with result or error) is forwarded as well. Everything else,
		// including resources/read, prompts/get, vendor methods and case
		// variants such as "Tools/call", fails closed unless the target
		// lists it in mcp_passthrough_methods. A response must answer a
		// request the target sent this client (mcp_server_requests.go).
		isResponse := rpcReq.Method == "" && len(rpcReq.ID) > 0 && (len(rpcReq.Result) > 0 || len(rpcReq.Error) > 0)
		if !isResponse {
			allow, aerr := protocol.NewMCPMethodAllowlist(target.MCPPassthroughMethods)
			if aerr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32603, "message": s.hideError("read the MCP passthrough allowlist", aerr)}})
				return
			}
			if !allow.Allows(rpcReq.Method) {
				writeJSON(w, http.StatusForbidden, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32601,
					"message": fmt.Sprintf("method %q is not forwarded by Seigo (not in the MCP passthrough allowlist for target %q)", rpcReq.Method, targetName)}})
				return
			}
		}
		// B1 (CRITICAL): enforce IFC sink guard on ALL forwarded HTTP-MCP
		// methods, not just tools/call.
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, rpcReq.Method, rawBody) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceMCP, mcpCall(targetName, rawBody)) {
			return
		}
		if isResponse {
			peer := mcpPeer{s.tenantFromRequest(r), principal.actor(), targetName, strings.TrimSpace(r.Header.Get(protocol.HeaderMCPSessionID))}
			if cerr := s.consumeServerRequest(r.Context(), peer, rpcReq.ID); cerr != nil {
				status, code, message := http.StatusForbidden, -32600, cerr.Error()
				if !errors.Is(cerr, errUnsolicitedMCPResponse) {
					status, code, message = http.StatusInternalServerError, -32603, s.hideError("match the MCP response", cerr)
				}
				writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": code, "message": message}})
				return
			}
		}
		if rpcReq.Method == "tools/list" {
			// v0.8 B1: observe the downstream tool definitions so a run's
			// pinned tool_schema_hash can detect a redefined or vanished
			// tool. The list is withheld unless the observation is durable:
			// a client never acts on a list Seigo could not record.
			s.forwardRawPOST(w, r, target.BaseURL, target, rawBody, "", func(contentType string, body []byte) error {
				oerr := admission.RecordToolsList(r.Context(), s.store, targetName, rawBody, contentType, body, s.identity)
				// Descriptions are marked untrusted but do not taint the
				// principal: every MCP client lists before it calls, so a
				// durable taint would refuse every later call on an IFC
				// target. Destination and authority arguments of a pinned
				// target are protected by the signed-envelope requirement.
				if oerr == nil {
					w.Header().Set("X-Seigo-Tool-Descriptions", "untrusted_tool_output")
				}
				if oerr != nil {
					status := http.StatusInternalServerError
					if errors.Is(oerr, admission.ErrManifestDrift) {
						status = http.StatusConflict
					}
					if errors.Is(oerr, admission.ErrToolsListUnobservable) {
						status = http.StatusBadGateway
					}
					reason := oerr.Error()
					if status == http.StatusInternalServerError {
						reason = s.hideError("record the tool list", oerr)
					}
					writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32603, "message": "tools/list withheld: " + reason}})
				}
				return oerr
			})
			return
		}
		s.forwardRawPOST(w, r, target.BaseURL, target, rawBody, "", nil)
		return
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rpcReq.Params, &params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32602, "message": "invalid params"}})
		return
	}
	// Without a name the effect of the whole target would apply, but a tool is
	// read_only only when tool_effects names it.
	if strings.TrimSpace(params.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32602, "message": "invalid params: tools/call needs a tool name"}})
		return
	}

	if !target.AllowsTool(params.Name) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeToolNotAllowed})
		return
	}

	manifestDigest, manifestErr := admission.CheckManifest(r.Context(), s.store, targetName, params.Name, r.Header.Get(admission.ManifestHeader))
	if manifestErr != nil || (manifestDigest != "" && r.Header.Get("X-Seigo-Code-Mode") == "true" && r.Header.Get(admission.ManifestHeader) == "") {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "manifest_drift"})
		return
	}

	occurrence, err := protocol.Occurrence(rpcReq.Params)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidOccurrence})
		return
	}

	actionName := "mcp-http:" + targetName + ":" + params.Name
	effect := target.EffectFor(params.Name)
	if effect != config.EffectUnspecified {
		w.Header().Set("X-Seigo-Effect", string(effect))
	}
	// RFC-002: tools explicitly declared read_only perform no external write;
	// forward without a durable run, but still through the airlock and IFC sink guard.
	if config.RulesFor(effect).Passthrough {
		if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, params.Name, effect); !ok {
			return
		}
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, params.Name, rawBody) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceMCP, mcpCall(targetName, rawBody)) {
			return
		}
		rec, record := s.recordForShadow(w, r, principal, targetName, target.BaseURL, rawBody, true)
		s.forwardCachedPassthrough(rec, r, target.BaseURL, target, rawBody, effect, nil)
		record()
		return
	}

	// Discovery and read-only tools were served above. Whatever the HTTP method,
	// the body decides what an MCP request does.
	if s.refuseExclusive(w, r, targetName) {
		return
	}

	s.kernel().Serve(r.Context(), &mcpSurface{
		proxySurface: proxySurface{s: s, w: w, r: r, principal: principal, call: &proxyCall{s: s, targetName: targetName, target: target, isMCP: true, rpcID: rpcReq.ID,
			method: http.MethodPost, url: target.BaseURL, contentType: "application/json", rawBody: rawBody}},
		tool: params.Name, arguments: params.Arguments, occurrence: occurrence, effect: effect})
}

// mcpSurface is the way of a tools/call over HTTP into the kernel.
type mcpSurface struct {
	proxySurface
	tool       string
	arguments  json.RawMessage
	occurrence int
	effect     config.EffectClass
}

// Propose implements effectkernel.Surface.
func (p *mcpSurface) Propose(ctx context.Context) *effectkernel.Proposal {
	s, w, r, principal, target := p.s, p.w, p.r, p.principal, p.call.target
	targetName, rawBody, occurrence := p.call.targetName, p.call.rawBody, p.occurrence
	actionName := "mcp-http:" + targetName + ":" + p.tool
	if !p.readAttributes() || !p.readCallback() {
		return nil
	}

	// Enforce Airlock quarantine & Checkpoint Epoch continuity before creating/replaying any MCP run.
	gc, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, p.tool, p.effect)
	if !ok {
		return nil
	}

	// RFC-004: enforce IFC taint sink guard on HTTP MCP mutations.
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, p.tool, rawBody) {
		return nil
	}

	// B2 (HIGH): honor explicit X-Seigo-Key / Idempotency-Key (rejecting mismatches
	// with 400) and namespace both explicit and implicit MCP keys by authenticated
	// principal so two principals never collide with 403.
	args, err := policy.ParamsFromJSONStrict(p.arguments)
	if err == nil {
		err = reconcile.CheckReservedMetadata(target.Reconcile, args)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	explicitKey := strings.TrimSpace(r.Header.Get("X-Seigo-Key"))
	idemHdr := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if explicitKey != "" && idemHdr != "" && explicitKey != idemHdr {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "conflicting X-Seigo-Key and Idempotency-Key headers"})
		return nil
	}
	if explicitKey == "" {
		explicitKey = idemHdr
	}
	if explicitKey != "" && occurrence > 1 {
		// The key names the intent already.
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidOccurrence})
		return nil
	}
	var opKey, legacyKey string
	derived := explicitKey == ""
	if explicitKey != "" {
		if opKey, err = boundExplicitKey(principal, "mcp:"+targetName, explicitKey); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid explicit key: %v", err)})
			return nil
		}
	} else {
		mcpScope := "http-mcp:" + targetName
		if principal.Enforced && strings.TrimSpace(principal.Principal) != "" {
			mcpScope = "http-mcp:" + principal.Principal + ":" + targetName
		}
		// RFC-006 derived key: sk1_ CanonicalKey over (principal,
		// "mcp:<target>", tool, arguments minus _meta); the pre-v0.8
		// ForMCPTool key is kept only to find runs admitted before the
		// upgrade.
		opKey, err = protocol.CanonicalKey(mcpDerivedKeyInput(principal, targetName, p.tool, p.arguments, occurrence))
		if err == nil {
			legacyKey, err = identity.ForMCPTool(mcpScope, p.tool, p.arguments)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return nil
		}
	}
	inputs := map[string]string{
		"_seigo_target":       targetName,
		"_seigo_submitter":    principal.Principal,
		"_seigo_git_intent":   strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent")),
		"_seigo_git_lease_id": strings.TrimSpace(r.Header.Get("X-Seigo-Git-Lease-Id")),
		"_seigo_is_mcp":       "true",
		"_http_method":        http.MethodPost,
		"_http_url":           target.BaseURL,
		"_http_body":          string(rawBody),
		"_content_type":       "application/json",
		"tool":                p.tool,
	}
	for _, hdr := range protocol.MCPTransportHeaders {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			inputs["_mcp_hdr_"+strings.ToLower(hdr)] = v
		}
	}
	guard.PersistToInputs(inputs, gc.req)
	bindIFCContext(inputs, r, principal)
	canonArgs := string(p.arguments)
	if len(p.arguments) > 0 {
		if jcs, err := protocol.JCS(p.arguments); err == nil {
			canonArgs = string(jcs)
		}
	}
	descriptor := map[string]string{
		"target":    targetName,
		"tool":      p.tool,
		"arguments": canonArgs,
	}
	inputHash, err := admittedInputHash(descriptor, inputs)
	if err != nil {
		s.internalError(w, "hash the request", err, nil)
		return nil
	}

	tenantID := s.tenantFromRequest(r)
	scopedKey := scopedIdempotencyKey(tenantID, opKey)
	// Earlier versions had no occurrences, so their key can only be that of the
	// first one.
	firstLegacyKey := ""
	if occurrence > 1 {
		if occurrence == 2 {
			firstLegacyKey = legacyKey
		}
		legacyKey = ""
	}
	if derived {
		if scopedKey, err = s.resolveDerivedKey(ctx, tenantID, principal, opKey, legacyKey); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed"})
			return nil
		}
	}
	previousKey := ""
	if occurrence > 1 {
		if previousKey, err = protocol.CanonicalKey(mcpDerivedKeyInput(principal, targetName, p.tool, p.arguments, occurrence-1)); err == nil {
			previousKey, err = s.resolveDerivedKey(ctx, tenantID, principal, previousKey, firstLegacyKey)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed"})
			return nil
		}
	}
	if !s.gateNewMCPCall(w, ctx, targetName, p.tool, scopedKey, previousKey) {
		return nil
	}
	snapshot, ok := s.admitSemantics(w, ctx, targetName, target, p.tool, true, gc, inputs)
	if !ok {
		return nil
	}
	return p.proposal(store.RunRecord{
		ActionName: actionName, IdempotencyKey: scopedKey, Inputs: inputs, InputHash: inputHash, SemanticSnapshot: snapshot,
		CommandRendered: "mcp-http " + p.tool,
	}, gc.req, "mcp-http-proxy", "idempotency key already used for a different MCP tool or arguments", func(run store.RunRecord) bool {
		return run.ActionName == actionName && sameAdmittedRequest(target, run, descriptor)
	})
}

// detectMCPError classifies the response to an MCP call (JSON or SSE) from the
// messages protocol.MCPMessages reads, the same ones checkMCPResponse checks.
// Every message must be readable: one that is not makes the whole response
// unparsable, whatever the others say, and the run UNCERTAIN.
func detectMCPError(contentType string, respBody []byte) (errReason string, unparsable bool) {
	msgs, ok := protocol.MCPMessages(contentType, respBody)
	if !ok || bytes.HasPrefix(bytes.TrimSpace(respBody), []byte("[")) { // a batch does not answer one call
		return "", true
	}
	answered := false
	for _, m := range msgs {
		if m.Method != "" {
			continue // a notification or server request
		}
		var msg struct {
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			Result *struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if json.Unmarshal(m.Raw, &msg) != nil || (msg.Error == nil && msg.Result == nil) {
			return "", true
		}
		answered = true
		switch {
		case errReason != "": // the first error is reported
		case msg.Error != nil:
			errReason = fmt.Sprintf("MCP JSON-RPC error %d: %s", msg.Error.Code, msg.Error.Message)
		case msg.Result.IsError:
			errReason = "MCP tool returned isError=true"
		}
	}
	return errReason, !answered
}

func rewriteJSONRPCID(respBody []byte, newID json.RawMessage) []byte {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(respBody, &m); err != nil {
		return respBody
	}
	m["id"] = newID
	b, err := json.Marshal(m)
	if err != nil {
		return respBody
	}
	return b
}
