package server

// v0.8 C1: labeled envelopes at the HTTP sink guard (T10) and disposable
// tainted child scopes (APPA).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/protocol"
)

const (
	// HeaderIFCEnvelope carries a signed ifc envelope (base64 of its JSON)
	// whose payload must equal the forwarded request body.
	HeaderIFCEnvelope = "X-Seigo-IFC-Envelope"
	// HeaderIFCExceptions carries base64 JSON of []ifc.FlowException.
	HeaderIFCExceptions = "X-Seigo-IFC-Exceptions"
	// HeaderIFCScope names the child scope an egress is made for.
	HeaderIFCScope = "X-Seigo-IFC-Scope"
)

func ifcPrincipalName(p authPrincipal, r *http.Request) string {
	name := strings.TrimSpace(p.Principal)
	if name == "" {
		name = strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
	}
	if name == "" {
		name = "default-agent"
	}
	return name
}

func decodeB64Header(v string) ([]byte, error) {
	if b, err := base64.StdEncoding.Strict().DecodeString(v); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.Strict().DecodeString(v)
}

// lockedWriter makes one log writer safe for concurrent requests.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(b)
}

// warnf writes one line to the server log.
func (s *Server) warnf(format string, args ...any) {
	fmt.Fprintf(s.warnings, "seigo: "+format+"\n", args...)
}

func ifcDeny(w http.ResponseWriter, code, detail string) {
	writeJSON(w, http.StatusForbidden, map[string]any{"error": code, "detail": detail})
}

// checkIFCEnvelope verifies the request's labeled envelope and runs the tree
// flow check. It returns the data labels (after verified exceptions) to join
// into the ordinary guard. Every failure is a 403.
func (s *Server) checkIFCEnvelope(w http.ResponseWriter, r *http.Request, pName, sessID, targetName string, class ifc.SinkClass,
	target config.TargetConfig, pol *ifc.SinkPolicy, extra ifc.LabelSet, envHdr string, body []byte) (ifc.LabelSet, bool) {
	if envHdr == "" {
		ifcDeny(w, "ifc_envelope_required", "target requires a signed labeled envelope")
		return ifc.LabelSet{}, false
	}
	raw, err := decodeB64Header(envHdr)
	if err != nil {
		ifcDeny(w, "ifc_envelope_invalid", "envelope header is not base64")
		return ifc.LabelSet{}, false
	}
	tree, err := ifc.OpenEnvelope(raw, s.ifcEnvelopeKeys, nil)
	if err != nil {
		ifcDeny(w, "ifc_envelope_invalid", err.Error())
		return ifc.LabelSet{}, false
	}
	if !tree.MatchesPayload(body) {
		ifcDeny(w, "ifc_envelope_body_mismatch", "envelope payload differs from the request body")
		return ifc.LabelSet{}, false
	}
	var exceptions []ifc.FlowException
	if h := strings.TrimSpace(r.Header.Get(HeaderIFCExceptions)); h != "" {
		rawEx, err := decodeB64Header(h)
		if err == nil {
			dec := json.NewDecoder(strings.NewReader(string(rawEx)))
			dec.DisallowUnknownFields()
			err = dec.Decode(&exceptions)
		}
		if err != nil {
			ifcDeny(w, "ifc_exception_invalid", "exceptions header is not base64 JSON")
			return ifc.LabelSet{}, false
		}
		for _, e := range exceptions {
			// The producer is the authenticated caller, never a name it picks.
			if strings.TrimSpace(e.Producer) != pName {
				ifcDeny(w, "ifc_exception_invalid", "exception producer is not the caller")
				return ifc.LabelSet{}, false
			}
		}
	}
	// PC: everything that could have influenced the decision to call.
	pc := extra
	ctxLabels, err := s.ifcTracker.PrincipalLabels(r.Context(), pName)
	if err == nil && sessID != "" {
		var own ifc.LabelSet
		own, err = s.ifcTracker.SessionLabels(r.Context(), ifc.SessionRef{Principal: pName, SessionID: sessID})
		ctxLabels = ctxLabels.Join(own)
	}
	if err != nil {
		ifcDeny(w, "ifc_exfiltration_blocked", s.hideError("look up the taint of the session", err))
		return ifc.LabelSet{}, false
	}
	pc = pc.Join(ctxLabels)
	var sensitive []string
	if target.IFC != nil {
		sensitive = target.IFC.SensitiveFields
	}
	dec, err := ifc.CheckTreeFlow(pol, s.ifcExceptions, s.now(), ifc.TreeFlowRequest{
		Sink: targetName, Class: class, Args: tree, SensitiveFields: sensitive,
		PC: pc, Exceptions: exceptions, Profile: ifc.ProfileStrictControl,
	})
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "ifc_exfiltration_blocked", "detail": err.Error(), "reason": dec.Reason,
			"excluded_channels": dec.ExcludedChannels,
		})
		return ifc.LabelSet{}, false
	}
	return dec.DataLabels, true
}

func decodeStrictBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json body"})
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json body"})
		return false
	}
	return true
}

// scopeView is what the principal may know about a scope. Its labels are the
// ceiling fixed at fork, not the ones that the child has collected.
func scopeView(c ifc.ChildScope) map[string]any {
	capacity, _ := c.Exit.CapacityMillibits() // valid since the fork
	return map[string]any{
		"scope_id": c.ID, "parent_session": c.ParentSession, "labels": c.CeilingLabels().Labels(), "exit": c.Exit, "exit_digest": c.ExitDigest,
		"capacity_bits": float64(capacity) / 1000, "state": c.State, "expires_at": c.ExpiresAt, "close_reason": c.Outcome(),
		"charged_millibits": c.ChargedMillibits, "grant_id": c.GrantID, "declassify": c.Declassify.Labels(),
	}
}

// handleIFCForkScope forks a disposable tainted child scope of a session.
func (s *Server) handleIFCForkScope(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	var body struct {
		SessionID  string        `json:"session_id"`
		Labels     []string      `json:"labels"`
		Ceiling    []string      `json:"ceiling"`
		Exit       ifc.ExitShape `json:"exit"`
		TTLSeconds int64         `json:"ttl_seconds"`
		GrantID    string        `json:"grant_id"`
	}
	if !decodeStrictBody(w, r, &body) {
		return
	}
	ls, err := s.parseLabels(body.Labels...)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ceiling, err := s.parseLabels(body.Ceiling...)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.TTLSeconds < 0 || body.TTLSeconds > int64(ifc.MaxScopeTTL/time.Second) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ttl_seconds out of range"})
		return
	}
	pName := ifcPrincipalName(principal, r)
	// A bearer credential must not stand in for one that is bound to a key.
	_, bound := s.issuedDeviceToken(r.Context(), bearerToken(r))
	c, err := s.ifcScopes.ForkScope(r.Context(), ifc.SessionRef{Principal: pName, SessionID: strings.TrimSpace(body.SessionID)}, ifc.ForkRequest{
		Initial: ls, Ceiling: ceiling, Exit: body.Exit, TTL: time.Duration(body.TTLSeconds) * time.Second, GrantID: body.GrantID,
		MintToken: !bound && !s.requireDPoP, Attested: principal.Enforced,
	})
	switch {
	case errors.Is(err, ifc.ErrBudgetExhausted):
		ifcDeny(w, "appa_budget_exhausted", err.Error())
		return
	case errors.Is(err, ifc.ErrGrant):
		ifcDeny(w, "appa_grant_invalid", err.Error())
		return
	case errors.Is(err, ifc.ErrInvalidShape), errors.Is(err, ifc.ErrInvalidScope):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_exit_shape", "detail": err.Error()})
		return
	case errors.Is(err, ifc.ErrTooManyScopes):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "too_many_active_scopes", "detail": err.Error()})
		return
	case errors.Is(err, ifc.ErrUnknownSession):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "unknown_session"})
		return
	case err != nil:
		s.internalError(w, "fork the scope", err, nil)
		return
	}
	view := scopeView(c)
	if c.Token != "" {
		view["child_token"] = c.Token // shown once
	}
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) handleIFCGetScope(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	c, err := s.ifcScopes.Get(r.Context(), ifcPrincipalName(principal, r), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown_scope"})
		return
	}
	writeJSON(w, http.StatusOK, scopeView(c))
}

// handleIFCScopeTaint records an observation in the child only.
func (s *Server) handleIFCScopeTaint(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	var body struct {
		Source string   `json:"source"`
		Labels []string `json:"labels"`
	}
	if !decodeStrictBody(w, r, &body) {
		return
	}
	ls, err := s.parseLabels(body.Labels...)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	c, err := s.ifcScopes.Observe(r.Context(), ifcPrincipalName(principal, r), r.PathValue("id"), body.Source, ls)
	switch {
	case errors.Is(err, ifc.ErrScopeNotActive):
		ifcDeny(w, "ifc_scope_inactive", err.Error())
		return
	case errors.Is(err, ifc.ErrCeiling):
		s.warnf("appa: scope %q retired: %v", c.ID, err)
		ifcDeny(w, "ifc_label_ceiling", "the labels are above the ceiling fixed when the scope was forked; the scope is retired")
		return
	case errors.Is(err, ifc.ErrInvalidScope):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	case err != nil:
		s.internalError(w, "record the taint", err, nil)
		return
	}
	writeJSON(w, http.StatusOK, scopeView(c))
}

// handleIFCScopeExit returns a shape-conforming value to the parent and
// retires the child. The shape is the one fixed at fork: the body may repeat
// it (exit or exit_digest), and a difference is a refusal.
//
// Every outcome, expiry included, carries ChildScope.ExitLabels, which are on
// the parent session before the answer is sent: the labels that could have
// influenced the choice of the shape, and the child's confidentiality and
// domain labels unless an operator's grant declassified them.
//
// Every refusal retires the child and is the same answer. The reason is in the
// server log and in the scope's signed event, not in the reply: the caller
// could read it as a message from the child.
func (s *Server) handleIFCScopeExit(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	unavailable := func(err error) {
		s.warnf("appa: exit of scope %q failed: %v", r.PathValue("id"), err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "appa_exit_unavailable"})
	}
	var body struct {
		Value      json.RawMessage `json:"value"`
		Exit       *ifc.ExitShape  `json:"exit"`
		ExitDigest string          `json:"exit_digest"`
	}
	// The value comes from the child, so a body that cannot be read is an exit
	// attempt like any other.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	dec.DisallowUnknownFields()
	bad := dec.Decode(&body)
	if bad == nil {
		if _, err := dec.Token(); err != io.EOF {
			bad = errors.New("trailing data")
		}
	}
	if bad != nil {
		body.Value, body.Exit, body.ExitDigest = nil, nil, ""
	}
	pName := ifcPrincipalName(principal, r)
	value, c, err := s.ifcScopes.Exit(r.Context(), pName, r.PathValue("id"), body.Value, ifc.ExitClaim{Shape: body.Exit, Digest: body.ExitDigest})
	refused := errors.Is(err, ifc.ErrShapeChanged) || errors.Is(err, ifc.ErrExitShape) || errors.Is(err, ifc.ErrInvalidShape)
	if errors.Is(err, ifc.ErrScopeNotActive) || refused && c.ID == "" {
		s.warnf("appa: exit of scope %q refused: %v", r.PathValue("id"), err)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "appa_exit_refused"})
		return
	}
	if err != nil && !refused {
		unavailable(err)
		return
	}
	parent := ifc.SessionRef{Principal: pName, SessionID: c.ParentSession}
	plabels, lerr := s.ifcTracker.PrincipalLabels(r.Context(), pName)
	if lerr == nil {
		var own ifc.LabelSet
		own, lerr = s.ifcTracker.SessionLabels(r.Context(), parent)
		plabels = plabels.Join(own)
	}
	if lerr != nil {
		unavailable(lerr)
		return
	}
	if refused {
		s.warnf("appa: exit of scope %q refused: %v (body: %v)", c.ID, err, bad)
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "appa_exit_refused"})
		return
	}
	out := map[string]any{"scope_id": c.ID, "state": c.State, "value": json.RawMessage(value), "labels": plabels.Labels()}
	if s.identity != nil {
		tree, err := ifc.NewLabeledTree(value, plabels)
		if err == nil {
			var env []byte
			if env, err = tree.Seal(s.identity.PrivateKey); err == nil {
				out["envelope"] = json.RawMessage(env)
				out["envelope_header"] = base64.StdEncoding.EncodeToString(env)
			}
		}
		if err != nil {
			unavailable(err)
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// handleIFCGetBudget shows a principal's APPA bit ledger: the caller's own, or
// for an operator that of a principal of its tenant.
func (s *Server) handleIFCGetBudget(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	name := ifcPrincipalName(principal, r)
	if q := strings.TrimSpace(r.URL.Query().Get("principal")); q != "" && q != name {
		if principal.Role != RoleOperator || !s.canActOnPrincipal(principal, q) {
			ifcDeny(w, "tenant_scope_denied", "not a principal that the caller may inspect")
			return
		}
		name = q
	}
	b, err := s.ifcScopes.Budget(r.Context(), name)
	if err != nil {
		s.internalError(w, "read the budget", err, nil)
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// handleIFCBudgetGrant adds bits to a principal's ledger, or creates a
// declassifying grant. This is the explicit, signed declassification by an
// operator of RFC-004 §2.
func (s *Server) handleIFCBudgetGrant(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	var body struct {
		GrantID    string   `json:"grant_id"`
		Principal  string   `json:"principal"`
		Bits       int64    `json:"bits"`
		Declassify []string `json:"declassify"`
		Labels     []string `json:"labels"`
		Reason     string   `json:"reason"`
		TTLSeconds int64    `json:"ttl_seconds"`
	}
	if !decodeStrictBody(w, r, &body) {
		return
	}
	labels, err := s.parseLabels(body.Declassify...)
	secrets, lerr := s.parseLabels(body.Labels...)
	if err != nil || lerr != nil || body.TTLSeconds < 0 || body.TTLSeconds > int64(ifc.MaxGrantTTL/time.Second) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "detail": "declassify, labels or ttl_seconds is invalid"})
		return
	}
	if !s.canActOnPrincipal(principal, strings.TrimSpace(body.Principal)) {
		ifcDeny(w, "tenant_scope_denied", "the principal is outside the operator's tenant")
		return
	}
	ev, err := s.ifcScopes.AddGrant(r.Context(), principal.Principal, ifc.Grant{
		ID: body.GrantID, Principal: body.Principal, Bits: body.Bits, Declassify: labels, Labels: secrets, Reason: body.Reason,
	}, time.Duration(body.TTLSeconds)*time.Second)
	switch {
	case errors.Is(err, ifc.ErrGrant):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "detail": err.Error()})
	case errors.Is(err, ifc.ErrGrantExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "grant_exists", "detail": err.Error()})
	case err != nil:
		s.internalError(w, "record the budget grant", err, nil)
	default:
		writeJSON(w, http.StatusCreated, map[string]any{"grant_id": body.GrantID, "event": ev})
	}
}
