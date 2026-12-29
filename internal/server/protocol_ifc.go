package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// handleReceiptRun exports a portable Ed25519-signed RFC-006 ExecutionReceiptBundle
// for the requested run ID.
func (s *Server) handleReceiptRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	runID := r.PathValue("id")
	runRec, ok := s.loadVisibleRun(w, r, principal, runID)
	if !ok {
		return
	}
	raw, err := s.receiptOf(r.Context(), *runRec)
	if err != nil {
		s.internalError(w, "build the receipt", err, nil)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// receiptOf exports the signed receipt of a run.
func (s *Server) receiptOf(ctx context.Context, run store.RunRecord) ([]byte, error) {
	pb, err := s.engine.BuildProof(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	redactedRun := redactRunRecord(run)
	desc := map[string]any{
		"action":          redactedRun.ActionName,
		"idempotency_key": redactedRun.IdempotencyKey,
		"input_hash":      redactedRun.InputHash,
	}
	receipt, err := protocol.ExportReceipt(s.identity, protocol.ReceiptInput{
		Run:        pb.Run,
		Descriptor: desc,
		Context: protocol.ReceiptContext{
			AgentID: redactedRun.Inputs["_guard_agent_id"],
			TxID:    redactedRun.Inputs["_guard_tx_id"],
		},
		Events: pb.Events,
	})
	if err != nil {
		return nil, err
	}
	return protocol.MarshalReceipt(receipt)
}

// handleIFCIssueSession issues a server-generated RFC-004 session bound to the
// caller's authenticated principal, inheriting any existing principal taint (B2-C1).
func (s *Server) handleIFCIssueSession(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	pName := strings.TrimSpace(principal.Principal)
	if pName == "" {
		pName = strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
	}
	if pName == "" {
		pName = "default-agent"
	}
	sessID, err := s.ifcTracker.IssueSession(r.Context(), pName)
	if err != nil {
		s.internalError(w, "issue the session", err, nil)
		return
	}
	labels, _ := s.ifcTracker.SessionLabels(r.Context(), ifc.SessionRef{Principal: pName, SessionID: sessID})
	writeJSON(w, http.StatusOK, map[string]any{
		"principal":  pName,
		"session_id": sessID,
		"labels":     labels.Labels(),
	})
}

// handleIFCRecordTaint records read-only observation taint on (principal, session)
// without requiring a mutating run (RFC-004 + Round 5 B2-C2).
func (s *Server) handleIFCRecordTaint(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	var body struct {
		SessionID string   `json:"session_id"`
		Source    string   `json:"source"`
		Labels    []string `json:"labels"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json body"})
		return
	}
	pName := strings.TrimSpace(principal.Principal)
	if pName == "" {
		pName = strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
	}
	if pName == "" {
		pName = "default-agent"
	}
	ls, err := s.parseLabels(body.Labels...)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	joined, err := s.ifcTracker.RecordObservation(r.Context(), ifc.SessionRef{
		Principal: pName,
		SessionID: strings.TrimSpace(body.SessionID),
	}, strings.TrimSpace(body.Source), ls)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"principal":  pName,
		"session_id": body.SessionID,
		"labels":     joined.Labels(),
	})
}

func (s *Server) recordPassthroughIFCTaint(r *http.Request, target config.TargetConfig) error {
	ls, err := outputLabels(target)
	if err != nil || ls.IsEmpty() || s.ifcTracker == nil {
		return err
	}
	p, _ := s.authenticate(r)
	p.Principal = ifcPrincipalName(p, r)
	source := "passthrough:" + r.URL.Path
	if sessID := ifcSessionFrom(r, p); sessID != "" {
		_, err = s.ifcTracker.RecordObservation(r.Context(), ifc.SessionRef{Principal: p.Principal, SessionID: sessID}, source, ls)
		return err
	}
	return s.recordOutput(r.Context(), p, "", source, ls)
}

func (s *Server) enforceIFCSinkGuard(
	w http.ResponseWriter,
	r *http.Request,
	principal authPrincipal,
	targetName string,
	target config.TargetConfig,
	opPath string,
	bodyBytes []byte,
) bool {
	return s.ifcSinkGuard(w, r, principal, targetName, target, opPath, bodyBytes, "")
}

// ifcSinkGuard is the sink guard. storedRunID is empty for an incoming
// request; for the re-check of a stored run it names that run, and a refusal
// then does not quarantine anyone (the request was already judged once, at
// admission).
func (s *Server) ifcSinkGuard(
	w http.ResponseWriter,
	r *http.Request,
	principal authPrincipal,
	targetName string,
	target config.TargetConfig,
	opPath string,
	bodyBytes []byte,
	storedRunID string,
) bool {
	if s.ifcTracker == nil {
		return true
	}
	hdrTaint := strings.TrimSpace(r.Header.Get(protocol.HeaderTaintLabels))
	pName := strings.TrimSpace(principal.Principal)
	if pName == "" {
		pName = strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
	}
	if pName == "" {
		pName = "default-agent"
	}
	sessID := ifcSessionFrom(r, principal)

	envHdr := strings.TrimSpace(r.Header.Get(HeaderIFCEnvelope))
	scopeHdr := strings.TrimSpace(r.Header.Get(HeaderIFCScope))

	// APPA: while the principal has an active tainted child scope, every
	// egress of that principal carries the child's ceiling, named or not.
	// Only a child's own credential says which context a request came from. With
	// the principal's credential Seigo cannot tell, so omitting HeaderIFCScope
	// must not be a way out.
	childTaint, cerr := s.ifcScopes.ActivePrincipalLabels(r.Context(), pName)
	if cerr != nil {
		ifcDeny(w, "ifc_scope_state_unavailable", s.hideError("read the child scopes", cerr))
		return false
	}
	// After the children: one that has expired by now left its labels here.
	principalTaint, perr := s.ifcTracker.PrincipalLabels(r.Context(), pName)
	// Only run IFC sink guard when the target explicitly configures ifc: OR the
	// caller has recorded/supplied taint labels, an envelope or a child scope
	// (preserves non-IFC v0.5 configs). A taint lookup failure runs the guard.
	if target.IFC == nil && hdrTaint == "" && perr == nil && principalTaint.IsEmpty() && childTaint.IsEmpty() && envHdr == "" && scopeHdr == "" {
		return true
	}

	var explicitLabels ifc.LabelSet
	if hdrTaint != "" {
		ls, err := s.parseLabels(hdrTaint)
		if errors.Is(err, ifc.ErrUnregisteredLabel) && storedRunID != "" {
			err = nil // registered when the run was admitted
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_taint_labels", "detail": err.Error()})
			return false
		}
		explicitLabels = ls
	}
	// v0.8 C1 (APPA): egress on behalf of a child scope carries the child's
	// ceiling. An unknown, foreign, exited, discarded or expired scope fails
	// closed.
	if scopeHdr != "" {
		scope, err := s.ifcScopes.Active(r.Context(), pName, scopeHdr)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "ifc_scope_inactive", "detail": err.Error()})
			return false
		}
		explicitLabels = explicitLabels.Join(scope.CeilingLabels())
		if principal.Child != "" {
			// The request is the child's own. Its siblings matter as far as they
			// could have influenced the fork, and so does the parent's session.
			childTaint, sessID = scope.ForkLabels, scope.ParentSession
			// Refused before the target acts: afterwards the answer could only be
			// withheld.
			if out, err := outputLabels(target); err != nil || !out.FlowsTo(scope.CeilingLabels()) {
				ifcDeny(w, "ifc_label_ceiling", "the target's output labels are above the ceiling fixed when the scope was forked")
				return false
			}
		}
	}
	explicitLabels = explicitLabels.Join(childTaint)

	pol := &ifc.SinkPolicy{}
	sinkClass := ifc.SinkExternalHTTP
	var quarantiner ifc.Quarantiner
	if target.IFC != nil {
		if sc := strings.TrimSpace(target.IFC.SinkClass); sc != "" {
			sinkClass = ifc.SinkClass(sc)
		}
		if len(target.IFC.AllowedLabels) > 0 {
			allowed := make([]ifc.Label, 0, len(target.IFC.AllowedLabels))
			for _, raw := range target.IFC.AllowedLabels {
				allowed = append(allowed, ifc.Label(strings.TrimSpace(raw)))
			}
			pol.AllowSink = map[string][]ifc.Label{targetName: allowed}
		}
		for _, raw := range target.IFC.BlockedLabels {
			pol.BlockedLabels = append(pol.BlockedLabels, ifc.Label(strings.TrimSpace(raw)))
		}
		if target.IFC.AutoQuarantine && storedRunID == "" {
			quarantiner = tenantQuarantiner{s, r.Context(), principal}
			if principal.Child != "" {
				quarantiner = scopeQuarantiner{s, r.Context(), principal}
			}
		}
	}

	// v0.8 C1 (T10): a signed labeled envelope gives per-field labels,
	// sensitive-field integrity and signed exceptions. It never relaxes the
	// session-context check below.
	pinnedSensitive := false
	if target.IFC != nil && len(target.IFC.SensitiveFields) > 0 {
		st, err := admission.ReadManifest(r.Context(), s.store, targetName)
		if err != nil {
			ifcDeny(w, "manifest_unavailable", "manifest lookup failed")
			return false
		}
		pinnedSensitive = st.Approved != nil
	}
	if envHdr != "" || pinnedSensitive || (target.IFC != nil && target.IFC.RequireEnvelope) {
		dataLabels, ok := s.checkIFCEnvelope(w, r, pName, sessID, targetName, sinkClass, target, pol, explicitLabels, envHdr, bodyBytes)
		if !ok {
			return false
		}
		explicitLabels = explicitLabels.Join(dataLabels)
	}

	scopeRunID := storedRunID
	if scopeRunID == "" {
		scopeRunID = s.newRunID()
	}
	g := &ifc.Guard{
		Policy:      pol,
		Tracker:     s.ifcTracker,
		Quarantiner: quarantiner,
	}
	err := g.CheckFlow(r.Context(), ifc.FlowRequest{
		Scope: ifc.Scope{
			Principal: pName,
			Attested:  principal.Enforced,
			SessionID: sessID,
			RunID:     scopeRunID,
			ToolName:  targetName + ":" + opPath,
		},
		AgentID: pName,
		Sink:    targetName,
		Class:   sinkClass,
		Labels:  explicitLabels,
		Payload: bodyBytes,
		Channels: ifc.CovertChannels{
			IdempotencyKey: strings.TrimSpace(r.Header.Get("X-Seigo-Key")),
			Path:           opPath,
			Query:          r.URL.RawQuery,
			ResourceKey:    strings.TrimSpace(r.Header.Get("X-Seigo-Resource-Key")),
		},
	})
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":  "ifc_exfiltration_blocked",
			"detail": err.Error(),
		})
		return false
	}
	return true
}
