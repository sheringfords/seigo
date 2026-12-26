package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
)

func (s *Server) handleManifest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// Targets are server-wide configuration. Tenant operators cannot change
	// definitions used by other tenants.
	if r.Method == http.MethodPost && len(s.auth.PrincipalTenants) > 0 && !s.isGlobalOperator(p) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "global operator required for shared target"})
		return
	}
	target := r.PathValue("target")
	_, configured := s.cfg.Targets[target]
	if !configured && !strings.HasPrefix(target, "stdio:") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown target"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	st, err := admission.ReadManifest(r.Context(), s.store, target)
	if err == nil && r.Method == http.MethodPost {
		var req struct {
			Digest string `json:"digest"`
		}
		if !decodeStrictBody(w, r, &req) {
			return
		}
		st, err = admission.ApproveManifest(r.Context(), s.store, s.identity, target, req.Digest, p.Principal)
	}
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, admission.ErrManifestDrift) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": "manifest operation refused"})
		return
	}
	writeJSON(w, http.StatusOK, st)
}
