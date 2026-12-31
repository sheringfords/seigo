package server

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/store"
)

func (s *Server) circuitStatus(ctx context.Context) (policy.CircuitStatus, error) {
	openUnc, err := s.store.CountOpenUncertain(ctx, "")
	if err != nil { // 0 would say that the breaker is closed
		return policy.CircuitStatus{}, err
	}
	cs := policy.CircuitStatus{OpenUncertain: openUnc}
	if s.cfg != nil && s.cfg.CircuitBreaker != nil && s.cfg.CircuitBreaker.MaxOpenUncertain > 0 {
		cs.MaxUncertain = s.cfg.CircuitBreaker.MaxOpenUncertain
		if openUnc >= cs.MaxUncertain {
			cs.Open = true
			cs.Reason = fmt.Sprintf("%d open UNCERTAIN runs >= limit %d", openUnc, cs.MaxUncertain)
		}
	}
	return cs, nil
}

// oldestUncertain is for how long the oldest UNCERTAIN run is so. 0: no run is.
func (s *Server) oldestUncertain(ctx context.Context) (time.Duration, error) {
	since, err := s.store.OldestUncertain(ctx)
	if err != nil || since.IsZero() {
		return 0, err
	}
	return max(s.now().Sub(since), 0), nil
}

// healthPingTimeout bounds the one query of the plain health check.
const healthPingTimeout = 3 * time.Second

// handleHealth answers GET /v1/health. Anyone may ask, so the plain answer
// costs one trivial query, however much the store holds, and tells neither
// what is in it nor which version runs. ?deep=1 counts the runs and events, checks the integrity of the
// database and resolves the configured secret references; with authentication
// on, that is for operators.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	switch deep := r.URL.Query().Get("deep"); deep {
	case "", "0", "false":
	case "1", "true":
		s.handleDeepHealth(w, r)
		return
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "deep must be 1 or 0"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), healthPingTimeout)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		// The error of a driver can name hosts and paths.
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy", "error": "the store does not answer"})
		return
	}
	body := map[string]any{"status": "ok", "backend": s.backendKind}
	if s.insecure {
		body["insecure_local_dev"] = true
	}
	_, level, _ := s.disk()
	writeJSON(w, diskStatus(level, body), body)
}

// diskStatus puts a disk that is almost full into body, and returns the HTTP status. The
// plain answer has no numbers.
func diskStatus(level diskLevel, body map[string]any) int {
	switch level {
	case diskLow:
		body["status"], body["reason"] = "degraded", lowDiskSpace
	case diskFull:
		body["status"], body["reason"] = "unhealthy", lowDiskSpace
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}

const lowDiskSpace = "low_disk_space"

func (s *Server) handleDeepHealth(w http.ResponseWriter, r *http.Request) {
	if !s.insecure {
		if _, ok := s.requireRole(w, r, RoleOperator); !ok {
			return
		}
	}
	health, err := s.store.CheckHealth(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy", "error": err.Error()})
		return
	}
	cs, err := s.circuitStatus(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy", "error": err.Error()})
		return
	}
	resp := map[string]any{
		"status":          "ok",
		"version":         s.version,
		"backend":         s.backendKind,
		"runs":            health.RunCount,
		"events":          health.EventCount,
		"open_uncertain":  cs.OpenUncertain,
		"circuit_breaker": cs,
		"state_dir":       s.stateDir,
		"load":            s.limits.load(),
	}
	if s.concurrency.Queues() {
		waiting, shed := s.concurrency.QueueLoad()
		resp["resource_queue"] = map[string]any{"waiting": waiting, "shed": shed}
	}
	if gaps, err := store.ReadAuditGaps(r.Context(), s.store); err != nil {
		resp["audit_gaps"] = "unknown: " + err.Error()
	} else {
		resp["audit_gaps"] = gaps
	}
	if st, ok := s.store.(interface {
		WaitForTurn(context.Context) (time.Duration, error)
	}); ok {
		// How long the next transaction waits: the first sign of too many data slots.
		if wait, err := st.WaitForTurn(r.Context()); err == nil {
			resp["store_wait_ms"] = float64(wait.Microseconds()) / 1000
		}
	}
	oldest, err := s.oldestUncertain(r.Context())
	if err != nil {
		resp["oldest_uncertain_seconds"] = "unknown: " + err.Error()
	} else {
		resp["oldest_uncertain_seconds"] = int64(oldest.Seconds())
	}
	space, level, err := s.disk()
	switch {
	case err == nil:
		resp["state_disk"] = map[string]any{"free_bytes": space.Free, "size_bytes": space.Total, "wanted_free_bytes": s.minFreeDisk}
	case level == diskUnknown:
		resp["state_disk"] = "unknown: " + err.Error()
	}
	status := diskStatus(level, resp)
	if health.QuickCheck != "" {
		resp["quick_check"] = health.QuickCheck
		if health.QuickCheck != "ok" {
			resp["status"] = "unhealthy"
			delete(resp, "reason") // the check says more
			writeJSON(w, http.StatusServiceUnavailable, resp)
			return
		}
	}
	if s.broker != nil && s.cfg != nil {
		if summary := s.broker.HealthSummary(r.Context(), s.cfg.Targets); len(summary) > 0 {
			resp["secret_refs"] = summary
		}
	}
	writeJSON(w, status, resp)
}
