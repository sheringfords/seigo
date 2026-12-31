package server

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/store"
)

// handleMetrics answers GET /metrics. The numbers are about every tenant and tell how
// the defenses of the server do, so nobody reads them without a token, also not under
// --insecure-local-dev.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.mayReadMetrics(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), healthPingTimeout)
	defer cancel()
	var now metrics.Now
	now.QueueDepth, _ = s.concurrency.QueueLoad()
	// What the store does not say is left out, and the rest is still worth reading.
	if n, err := s.store.CountOpenUncertain(ctx, ""); err != nil {
		s.log.Error("metrics: the open UNCERTAIN runs cannot be counted", "error", err)
	} else {
		now.OpenUncertain = &n
	}
	if age, err := s.oldestUncertain(ctx); err != nil {
		s.log.Error("metrics: the age of the oldest UNCERTAIN run cannot be read", "error", err)
	} else {
		now.OldestUncertain = &age
	}
	if space, _, err := s.disk(); err == nil {
		now.Disk = &metrics.Disk{Free: space.Free, Total: space.Total}
	}
	if gaps, err := store.ReadAuditGaps(ctx, s.store); err != nil {
		s.log.Error("metrics: the audit gaps cannot be read", "error", err)
	} else {
		now.AuditGaps = &gaps.Count
	}
	w.Header().Set("Content-Type", metrics.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	_ = s.metrics.Write(w, now) // the reader has left
}

func (s *Server) mayReadMetrics(w http.ResponseWriter, r *http.Request) bool {
	if want := s.auth.MetricsToken; want != "" && subtle.ConstantTimeCompare([]byte(bearerToken(r)), []byte(want)) == 1 {
		return true
	}
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return false
	}
	if !p.Enforced {
		w.Header().Set("WWW-Authenticate", `Bearer realm="seigo"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized: valid authentication required",
			"detail": "metrics need a token: set SEIGO_METRICS_TOKEN"})
		return false
	}
	if len(s.auth.PrincipalTenants) > 0 && !s.isGlobalOperator(p) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: global operator required", "detail": "the numbers are about every tenant"})
		return false
	}
	return true
}
