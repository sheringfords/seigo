package server

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	problemTypeInFlight            = "https://seigo.dev/problems/idempotency-in-flight"
	problemTypeIdempotencyMismatch = "https://seigo.dev/problems/idempotency-mismatch"
	problemTypeStaleIncarnation    = "https://seigo.dev/problems/stale-incarnation"
	problemTypePrincipalRevoked    = "https://seigo.dev/problems/principal-revoked"
	problemTypeAttestationInvalid  = "https://seigo.dev/problems/attestation-invalid"
	problemTypeDPoPRequired        = "https://seigo.dev/problems/dpop-required"
)

// problemTypeBusinessIntentReplanned (T12): business intent already admitted
// under another operation key.
const problemTypeBusinessIntentReplanned = "https://seigo.dev/problems/business-intent-replanned"

// writeProblem writes an RFC 9457 Problem Details response
// (Content-Type: application/problem+json) while optionally merging
// caller-supplied extension members.
func writeProblem(w http.ResponseWriter, status int, problemType, title, detail string, extras map[string]any) {
	body := map[string]any{
		"type":   problemType,
		"title":  title,
		"status": status,
		"detail": detail,
	}
	for k, v := range extras {
		body[k] = v
	}
	if a := agentReplyOf(w); a != nil {
		a.answer(status, protocol.ContentTypeProblem, body, "")
		return
	}
	if c := controlReplyOf(w); c != nil {
		c.problem(status, body)
		return
	}
	w.Header().Set("Content-Type", protocol.ContentTypeProblem)
	w.WriteHeader(status)
	encodeJSON(w, body)
}

// canonicalRequestOrigin derives the canonical scheme+authority for DPoP htu
// verification. Untrusted X-Forwarded-Host / X-Forwarded-Proto headers are
// ignored unless trustedProxy is explicitly enabled.
func (s *Server) canonicalRequestOrigin(r *http.Request) string {
	if s.publicURL != "" {
		return strings.TrimRight(s.publicURL, "/")
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if s.trustedProxy {
		if fp := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); fp == "http" || fp == "https" {
			scheme = fp
		}
		if fh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fh != "" && !strings.ContainsAny(fh, "/\\ \r\n\t") {
			host = fh
		}
	}
	return scheme + "://" + host
}

// HeaderTenantID names the tenant a caller believes it acts for. It is an
// assertion checked against the authenticated binding, never a selector.
const HeaderTenantID = "X-Seigo-Tenant-Id"

// problemTypeTenantMismatch: the request asserted a tenant other than the one
// bound to its authenticated principal.
const problemTypeTenantMismatch = "https://seigo.dev/problems/tenant-mismatch"

// problemTypeTenantUnbound: the server has tenants, and the authenticated
// principal is in none of them.
const problemTypeTenantUnbound = "https://seigo.dev/problems/tenant-unbound"

// unboundTenant is what boundTenant returns for a principal without a tenant.
// authenticateRequest refuses such a principal, so the value never names stored
// state. It is not a tenant that any run or ID can be in.
const unboundTenant = "\x00unbound"

// boundTenant returns the tenant bound to an authenticated principal.
//
// The tenant comes only from the server-side binding
// (AuthConfig.PrincipalTenants, keyed by token label or namespaced workload
// ID). A server that binds nobody has one tenant, "default", and everyone is
// in it. As soon as it binds one principal, one that it does not bind has no
// tenant: a forgotten entry must not put a caller among the runs of "default".
// Without authentication (local development) every request is in "default":
// an unauthenticated caller cannot select a tenant.
func (s *Server) boundTenant(p authPrincipal) string {
	if !p.Enforced || len(s.auth.PrincipalTenants) == 0 {
		return "default"
	}
	if t := strings.TrimSpace(s.auth.PrincipalTenants[p.Principal]); t != "" {
		return t
	}
	return unboundTenant
}

// checkTenantAssertion compares an optional X-Seigo-Tenant-Id header with the
// bound tenant. An absent header means "use the bound tenant"; any other value
// that differs is refused.
func (s *Server) checkTenantAssertion(r *http.Request, p authPrincipal) (string, bool) {
	bound := s.boundTenant(p)
	values := r.Header.Values(HeaderTenantID)
	if len(values) > 1 {
		return bound, false
	}
	if len(values) == 1 {
		if asserted := strings.TrimSpace(values[0]); asserted != "" && asserted != bound {
			return bound, false
		}
	}
	return bound, true
}

// tenantFromRequest returns the tenant bound to the request's authenticated
// principal. It never reads the tenant header: authenticateRequest has already
// refused requests whose header disagrees with the binding.
func (s *Server) tenantFromRequest(r *http.Request) string {
	p, ok := s.authenticate(r)
	if !ok {
		return "default"
	}
	return s.boundTenant(p)
}

// scopedIdempotencyKey binds an operation key to its tenant, while preserving
// the key's exact form in the default tenant. The principal is already in the
// operation key: with authentication on, both the explicit and the derived key
// are protocol.CanonicalKey hashes over it, so two principals of one tenant
// that choose the same key never meet.
func scopedIdempotencyKey(tenantID, opKey string) string {
	if tenantID == "" || tenantID == "default" {
		return opKey
	}
	return "tenant:" + tenantID + ":" + opKey
}

// handleDeviceChallenge issues a single-use server attestation challenge for
// ProfileAttestedIncarnation workload enrollment.
func (s *Server) handleDeviceChallenge(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	if !p.Enforced {
		writeProblem(w, http.StatusForbidden, problemTypeAttestationInvalid, "Supervisor Required", "authenticated supervisor required", map[string]any{"error": "authenticated supervisor required"})
		return
	}
	supervisor, err := MTLSIdentity(r, MTLSOptions{AllowCNOnly: s.allowCNOnly})
	if err != nil || !s.callbackOperator(supervisor.WorkloadID) {
		writeProblem(w, http.StatusForbidden, problemTypeAttestationInvalid, "Authorized Supervisor Required", "explicitly authorized mTLS supervisor required", map[string]any{"error": "explicitly authorized mTLS supervisor required"})
		return
	}
	s2, ok := s.store.(store.Stage2Store)
	if !ok {
		writeProblem(w, http.StatusNotImplemented, problemTypeAttestationInvalid, "Attestation Unavailable", "backend does not support attested enrollment challenges", map[string]any{"error": "attestation_unavailable"})
		return
	}
	var req struct {
		WorkloadID string `json:"workload_id"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	wid := strings.TrimSpace(req.WorkloadID)
	if wid == "" || len(wid) > 256 {
		writeProblem(w, http.StatusBadRequest, problemTypeAttestationInvalid, "Invalid Workload ID", "workload_id is required", map[string]any{"error": "invalid workload_id"})
		return
	}
	var nonceBytes [24]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to generate challenge"})
		return
	}
	now := s.now().UTC()
	exp := now.Add(2 * time.Minute)
	ch := store.EnrollmentChallengeRow{
		ChallengeID: "ch_" + rand.Text(),
		WorkloadID:  wid,
		Nonce:       hex.EncodeToString(nonceBytes[:]),
		ExpiresAt:   exp.Format(time.RFC3339Nano),
		CreatedAt:   now.Format(time.RFC3339Nano),
	}
	if err := s2.CreateEnrollmentChallenge(r.Context(), ch); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist challenge"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"challenge_id": ch.ChallengeID,
		"workload_id":  ch.WorkloadID,
		"nonce":        ch.Nonce,
		"expires_at":   ch.ExpiresAt,
		"profile":      lease.ProfileAttestedIncarnation,
	})
}

// handlePrincipalRevoke durably revokes a principal (and any workload
// enrollment under that principal ID) so subsequent replays fail closed.
func (s *Server) handlePrincipalRevoke(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	s2, ok := s.store.(store.Stage2Store)
	if !ok {
		writeJSON(w, http.StatusNotImplemented, map[string]any{"error": "principal revocation unsupported on this backend"})
		return
	}
	var req struct {
		Principal string `json:"principal"`
		Reason    string `json:"reason"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	principal := strings.TrimSpace(req.Principal)
	if principal == "" || len(principal) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "principal is required"})
		return
	}
	if !s.canActOnPrincipal(caller, principal) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": "the principal is outside the operator's tenant"})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "revoked by operator"
	}
	if err := s2.RevokePrincipal(r.Context(), principal, reason, s.nowUTC()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to revoke principal"})
		return
	}
	// T13: revocation purges every cached observation for the principal.
	s.speculation.InvalidatePrincipal(principal)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "principal": principal, "reason": reason})
}
