package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
	"github.com/sheringfords/seigo/internal/tx"
)

// Tenant scoping of checkpoint sessions, sagas, capability leases, resource
// locks and gitfence scopes.
//
// Checkpoint sessions (epochs), their abandonment ledgers, sagas, the airlock
// transaction fences, the memory fences, the resource locks behind
// X-Seigo-Resource-Key and the gitfence registry are keyed by a caller-chosen
// ID, and a lease is revoked by its ID.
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

const tenantScopePrefix = tenancy.Prefix

// errWildcardScope: only a global operator may quarantine every agent.
var errWildcardScope = errors.New(`quarantining "*" (every agent) requires an authenticated operator listed in global_operators`)

// errForeignScope: the ID names, or could be confused with, a session or
// saga outside the caller's tenant.
var errForeignScope = errors.New("the ID belongs to another tenant or uses the reserved prefix tenant/")

func scopeTenantID(tenant, id string) string { return tenancy.Scope(tenant, id) }

// splitScopedID returns the tenant and bare ID of a stored ID. A malformed
// scoped ID returns ok=false.
func splitScopedID(id string) (tenant, bare string, ok bool) { return tenancy.Split(id) }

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

// errReservedKey: the resource key names one of the server's own locks.
var errReservedKey = errors.New("the resource key is reserved for the server's own locks")

// callerResourceKey resolves a caller-supplied resource key: the bare key for
// a resource of the caller's own tenant, the stored key for one of another
// tenant (global operators only). The lock is always taken on
// guard.LockKey(tenant, key).
func (s *Server) callerResourceKey(p authPrincipal, key string) (string, error) {
	stored, err := s.scopeCallerID(p, key)
	if err != nil {
		return "", err
	}
	if _, bare, ok := splitScopedID(stored); !ok || guard.ReservedLockKey(bare) {
		return "", errReservedKey
	}
	return s.unscopeForCaller(p, stored), nil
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

// memoryTenantOf returns the memory tenant ("" for the default tenant) that a
// stored session or saga ID belongs to.
func memoryTenantOf(storedID string) string {
	if tenant, _, ok := splitScopedID(storedID); ok && tenant != "default" {
		return tenant
	}
	return ""
}

// canActOnPrincipal reports whether operator p may act on another
// principal's state: its own tenant's principals, or any for a global
// operator. A principal that a server with tenants does not bind belongs to
// none of them, so only a global operator may act on it. The wildcard "*" means every tenant's principals.
func (s *Server) canActOnPrincipal(p authPrincipal, target string) bool {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true
	}
	target = strings.TrimSpace(target)
	if target == "*" {
		return false
	}
	return s.boundTenant(authPrincipal{Principal: target, Enforced: true}) == s.boundTenant(p)
}

// canActOnRunID reports whether p may act on the run named id. A run that
// does not exist has no tenant, so only an unrestricted caller may.
func (s *Server) canActOnRunID(ctx context.Context, p authPrincipal, id string) (bool, error) {
	if !p.Enforced || s.isGlobalOperator(p) {
		return true, nil
	}
	run, err := s.store.GetRunByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.canAccessRun(p, *run), nil
}

// quarantineLimits confines the descendants of a quarantine to p's tenant.
func (s *Server) quarantineLimits(ctx context.Context, p authPrincipal) airlock.Limits {
	return airlock.Limits{
		Run:   func(id string) (bool, error) { return s.canActOnRunID(ctx, p, id) },
		Agent: func(id string) (bool, error) { return s.canActOnPrincipal(p, id), nil },
	}
}

// tenantQuarantiner is the airlock as an automatic quarantine sees it: it
// acts for principal p and stays inside p's tenant.
type tenantQuarantiner struct {
	s   *Server
	ctx context.Context
	p   authPrincipal
}

func (q tenantQuarantiner) Quarantine(target, reason string) (*airlock.QuarantineReport, error) {
	return q.s.airlock.QuarantineWithin(airlock.KindAgent, target, reason, q.s.quarantineLimits(q.ctx, q.p))
}

// resolveQuarantine turns a caller's quarantine target into the exact kind
// and stored ID that will be quarantined, and authorizes that. The resolved
// pair is what the airlock then acts on: it does not resolve again.
func (s *Server) resolveQuarantine(ctx context.Context, p authPrincipal, target string, isTx bool) (airlock.Kind, string, error) {
	target = strings.TrimSpace(target)
	if target == "*" && !isTx {
		// Also without authentication: nobody is a global operator then.
		if !s.isGlobalOperator(p) {
			return "", "", errWildcardScope
		}
		return airlock.KindAll, target, nil
	}
	if !isTx {
		_, err := s.store.GetRunByID(ctx, target)
		if err == nil {
			ok, err := s.canActOnRunID(ctx, p, target)
			if err == nil && !ok {
				err = errForeignScope
			}
			return airlock.KindRun, target, err
		}
		if !errors.Is(err, store.ErrNotFound) {
			return "", "", err
		}
	}
	// A transaction ID is resolved inside the caller's tenant.
	scoped, err := s.scopeCallerID(p, target)
	if err != nil {
		return "", "", err
	}
	if isTx {
		return airlock.KindTx, scoped, nil
	}
	if strings.HasPrefix(target, "tx:") || strings.HasPrefix(target, "tx_") {
		return airlock.KindTx, scoped, nil
	}
	kind, err := s.airlock.Resolve(scoped)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case airlock.KindTx:
		return kind, scoped, nil
	case airlock.KindRun:
		// Recorded in the airlock but not in the run store.
		if ok, err := s.canActOnRunID(ctx, p, scoped); err != nil || !ok {
			return "", "", errors.Join(err, errForeignScope)
		}
		return kind, scoped, nil
	}
	if !s.canActOnPrincipal(p, target) {
		return "", "", errForeignScope
	}
	return airlock.KindAgent, target, nil
}

// canSeeQuarantine reports whether p may see that id, a run or transaction,
// is quarantined.
func (s *Server) canSeeQuarantine(ctx context.Context, p authPrincipal, id string) (bool, error) {
	run, err := s.store.GetRunByID(ctx, id)
	switch {
	case err == nil:
		return s.canAccessRun(p, *run), nil
	case errors.Is(err, store.ErrNotFound):
		return s.canAccessScopedID(p, id), nil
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
