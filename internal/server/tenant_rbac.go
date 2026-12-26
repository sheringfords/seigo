package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/store"
)

// Tenant-scoped operator RBAC (Phase A item 4).
//
// With authentication on, an operator (or agent) sees and acts on runs of
// its bound tenant only (AuthConfig.PrincipalTenants; see boundTenant). A principal listed in AuthConfig.GlobalOperators
// is an explicit cross-tenant administrator. A run in another tenant is
// reported as not found, so its existence is not disclosed. Without
// authentication every request is in the "default" tenant and sees all
// runs (local development only).

func (s *Server) isGlobalOperator(p authPrincipal) bool {
	return p.Enforced && p.Role == RoleOperator && s.auth.GlobalOperators[p.Principal]
}

func runTenant(run store.RunRecord) string {
	if t := strings.TrimSpace(run.TenantID); t != "" {
		return t
	}
	return "default"
}

// canAccessRun reports whether principal may see or act on run.
func (s *Server) canAccessRun(p authPrincipal, run store.RunRecord) bool {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true
	}
	return runTenant(run) == s.boundTenant(p) && (p.Role == RoleOperator || !childRun(run))
}

// childRun reports whether a child scope made run with its own credential. What
// the child sent and received is for operators, not for the child's parent.
func childRun(run store.RunRecord) bool {
	var adm ifcAdmission
	return json.Unmarshal([]byte(run.Inputs[inputIFCContext]), &adm) == nil && adm.Child
}

// loadVisibleRun fetches a run and writes 404 when it does not exist or
// belongs to a tenant the principal may not access.
func (s *Server) loadVisibleRun(w http.ResponseWriter, r *http.Request, p authPrincipal, id string) (*store.RunRecord, bool) {
	run, err := s.store.GetRunByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return nil, false
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return nil, false
	}
	if !s.canAccessRun(p, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return nil, false
	}
	return run, true
}

// runActor is authPrincipal.actor of the caller that run was admitted for.
func runActor(run store.RunRecord) string {
	p := authPrincipal{Principal: run.PrincipalID}
	var adm ifcAdmission
	if json.Unmarshal([]byte(run.Inputs[inputIFCContext]), &adm) == nil && adm.Child {
		p.Child = adm.ScopeID
	}
	return p.actor()
}
