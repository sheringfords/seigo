package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/store"
)

const maxHeartbeatBody = 4 * 1024

// handleHeartbeat extends the lease of a run for the worker that has its claim, but
// never beyond the deadline of the attempt. A heartbeat proves only that the worker
// is alive. An agent can do it for its own runs only, and the owner and the generation
// must be those that the call was sent with: a worker of an earlier attempt gets 409.
func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, maxHeartbeatBody)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Owner      string `json:"dispatch_owner"`
		Generation int64  `json:"dispatch_generation"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.More() || strings.TrimSpace(req.Owner) == "" || req.Generation <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidRequest, "detail": "a heartbeat needs dispatch_owner and dispatch_generation, as the call had them"})
		return
	}
	run, ok := s.loadVisibleRun(w, r, principal, r.PathValue("id"))
	if !ok {
		return
	}
	if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only send heartbeats for their own runs"})
		return
	}
	beat, err := s.store.RecordHeartbeat(r.Context(), store.Heartbeat{RunID: run.ID, Owner: req.Owner, Generation: req.Generation, Now: s.now()})
	if errors.Is(err, store.ErrLeaseLost) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": feedback.CodeLeaseLost, "run_id": run.ID,
			"detail": "the claim of this generation has ended: stop, and settle what is done already; a success is still recorded while the run is UNCERTAIN under this generation"})
		return
	}
	if err != nil {
		s.internalError(w, "record the heartbeat", err, map[string]any{"run_id": run.ID})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run_id": run.ID, "dispatch_generation": req.Generation,
		"lease_expires_at": beat.LeaseExpiresAt, "attempt_deadline_at": beat.AttemptDeadlineAt})
}
