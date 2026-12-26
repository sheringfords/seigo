package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Grants (agent_targets, allow_routes and allow_tools) are asked twice: when a
// call arrives, and right before its bytes leave. A run that waited for an
// approval, or that is sent again, must satisfy the grants in force then.

const problemTypeNotGranted = "https://seigo.dev/problems/not-granted"

// refuseUngranted answers a caller that may not reach the target. Without
// authentication nobody can be told apart, so grants refuse everybody.
func (s *Server) refuseUngranted(w http.ResponseWriter, p authPrincipal, target string) bool {
	if s.granted(p.Principal, target) {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeNotGranted})
	return true
}

func (s *Server) granted(principal, target string) bool {
	return s.cfg.AgentTargets == nil || principal != config.LocalPrincipal && s.cfg.AgentMayReach(principal, target)
}

// grantGate judges a stored proxy run by the grants in force now.
func (s *Server) grantGate(run store.RunRecord) *gateError {
	name := run.Inputs["_seigo_target"]
	target, ok := s.cfg.Targets[name]
	if !ok {
		return nil // the caller reports a removed target
	}
	refuse := func(code, detail string) *gateError {
		return &gateError{status: http.StatusForbidden, problemType: problemTypeNotGranted, title: "Not Granted", code: code, detail: detail}
	}
	if !s.granted(run.PrincipalID, name) {
		return refuse(feedback.CodeNotGranted, "the agent that asked is not granted this target now")
	}
	if run.Inputs["_seigo_is_mcp"] == "true" {
		if !target.AllowsTool(run.Inputs["tool"]) {
			return refuse(feedback.CodeToolNotAllowed, "the target's allow_tools does not list this tool now")
		}
	} else if !target.AllowsRoute(run.Inputs["_http_method"], run.Inputs["_http_path"]) {
		return refuse(feedback.CodeRouteNotAllowed, "the target's allow_routes does not list this call now")
	}
	return nil
}

const maxDenyReason = 500

// handleDenyRun refuses a run that waits for approval. Nothing is sent, now or
// later: the run is final, and the reason is part of its signed record.
func (s *Server) handleDenyRun(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.More() {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
	}
	if req.Reason = strings.TrimSpace(req.Reason); len(req.Reason) > maxDenyReason {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "the reason is too long"})
		return
	}
	run, ok := s.loadVisibleRun(w, r, p, r.PathValue("id"))
	if !ok {
		return
	}
	actor := p.Principal
	if !p.Enforced {
		actor = "api-operator"
	}
	summary := "Denied by " + actor
	if req.Reason != "" {
		summary += ": " + proof.RedactTextSecrets(req.Reason)
	}
	denied := false
	if run.State == store.StateAwaitingApproval {
		denied, err = s.denyRun(r.Context(), run, actor, summary)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the denial could not be recorded"})
	case !denied:
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run " + run.ID + " does not wait for approval", "run_id": run.ID})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"denied": true, "denied_by": actor, "run_id": run.ID})
	}
}
