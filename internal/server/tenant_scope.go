package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// Tenant scoping of checkpoint sessions and sagas.
//
// Checkpoint sessions (epochs), their abandonment ledgers, sagas, the airlock
// transaction fences and the memory fences are keyed by a caller-chosen ID.
// With one global namespace, an operator of tenant A who names tenant B's
// session rolls B back. Every ID a caller supplies is therefore resolved
// against the caller's authenticated tenant before it reaches any of those
// stores:
//
//	default tenant   ID                       (unchanged)
//	tenant T         tenant/<escaped T>/<ID>
//
// A caller may also pass the full scoped form. It is accepted only for the
// caller's own tenant, or from a global operator, which is how a global
// operator names another tenant's session or saga.

const tenantScopePrefix = "tenant/"

// errForeignScope: the ID names, or could be confused with, a session or
// saga outside the caller's tenant.
var errForeignScope = errors.New("the ID belongs to another tenant or uses the reserved prefix tenant/")

func scopeTenantID(tenant, id string) string {
	if tenant == "" || tenant == "default" {
		return id
	}
	return tenantScopePrefix + url.PathEscape(tenant) + "/" + id
}

// splitScopedID returns the tenant and bare ID of a stored ID. A malformed
// scoped ID returns ok=false.
func splitScopedID(id string) (tenant, bare string, ok bool) {
	if !strings.HasPrefix(id, tenantScopePrefix) {
		return "default", id, true
	}
	esc, bare, found := strings.Cut(id[len(tenantScopePrefix):], "/")
	tenant, err := url.PathUnescape(esc)
	if !found || err != nil || bare == "" || tenant == "" || tenant == "default" || url.PathEscape(tenant) != esc {
		return "", "", false
	}
	return tenant, bare, true
}

// scopeCallerID resolves a caller-supplied session or saga ID to its stored
// form. An empty ID stays empty.
func (s *Server) scopeCallerID(p authPrincipal, id string) (string, error) {
	id = strings.TrimSpace(id)
	own := s.boundTenant(p)
	if !strings.HasPrefix(id, tenantScopePrefix) {
		if id == "" {
			return "", nil
		}
		return scopeTenantID(own, id), nil
	}
	tenant, _, ok := splitScopedID(id)
	if !ok || (tenant != own && !s.isGlobalOperator(p)) {
		return "", errForeignScope
	}
	return id, nil
}

// unscopeForCaller returns the form of a stored ID shown to p: the bare ID
// inside p's own tenant, the stored form otherwise.
func (s *Server) unscopeForCaller(p authPrincipal, id string) string {
	if tenant, bare, ok := splitScopedID(id); ok && tenant == s.boundTenant(p) {
		return bare
	}
	return id
}

// canAccessScopedID reports whether p may see a stored session or saga ID.
func (s *Server) canAccessScopedID(p authPrincipal, id string) bool {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true
	}
	tenant, _, ok := splitScopedID(id)
	return ok && tenant == s.boundTenant(p)
}

// scopedID resolves id for the caller, writing 403 on refusal.
func (s *Server) scopedID(w http.ResponseWriter, p authPrincipal, id string) (string, bool) {
	out, err := s.scopeCallerID(p, id)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": err.Error()})
		return "", false
	}
	return out, true
}

// canActOnPrincipal reports whether operator p may act on another
// principal's state: its own tenant's principals, or any for a global
// operator. An unlisted principal belongs to the default tenant.
func (s *Server) canActOnPrincipal(p authPrincipal, target string) bool {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true
	}
	return s.boundTenant(authPrincipal{Principal: target, Enforced: true}) == s.boundTenant(p)
}

// canQuarantine reports whether p may quarantine (or see the quarantine of)
// target, which names an agent or a run.
func (s *Server) canQuarantine(ctx context.Context, p authPrincipal, target string) (bool, error) {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true, nil
	}
	target = strings.TrimSpace(target)
	run, err := s.store.GetRunByID(ctx, target)
	switch {
	case err == nil:
		return s.canAccessRun(p, *run), nil
	case errors.Is(err, store.ErrNotFound):
		return s.canActOnPrincipal(p, target), nil
	}
	return false, err
}

// sagaForCaller resolves the {id} path value to the caller's saga. It writes
// 404 for a saga that is missing or belongs to another tenant.
func (s *Server) sagaForCaller(w http.ResponseWriter, r *http.Request, p authPrincipal) (*tx.Saga, bool) {
	id, err := s.scopeCallerID(p, r.PathValue("id"))
	if err == nil {
		var saga *tx.Saga
		if saga, err = s.txCoord.Get(id); err == nil {
			return saga, true
		}
	}
	if errors.Is(err, tx.ErrTxNotFound) || errors.Is(err, errForeignScope) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "saga not found"})
		return nil, false
	}
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	return nil, false
}
