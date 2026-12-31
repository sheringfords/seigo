package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/feedback"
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

// runOrLeft returns a run, or what is left of one that was pruned. It is for questions
// about whose run it is.
func (s *Server) runOrLeft(ctx context.Context, id string) (*store.RunRecord, error) {
	run, err := s.store.GetRunByID(ctx, id)
	if left := store.PrunedRun(err); left != nil {
		return left, nil
	}
	return run, err
}

// showPruned answers who asks for a run that was pruned, if they could see it before.
func (s *Server) showPruned(w http.ResponseWriter, p authPrincipal, left store.RunRecord, err error) {
	agent := p.Enforced && p.Role == RoleAgent
	if !s.canAccessRun(p, left) || agent && left.PrincipalID != p.Principal {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if agent {
		// It can be a run of a child scope, whose outcome is for operators. With its key the
		// caller gets the state.
		writeJSON(w, http.StatusGone, map[string]any{"error": feedback.CodeRunPruned})
		return
	}
	writePruned(w, http.StatusGone, left, err)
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
		if left := store.PrunedRun(err); left != nil {
			s.showPruned(w, p, *left, err)
			return nil, false
		}
		s.internalError(w, "read the run", err, nil)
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
