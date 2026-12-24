package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/sheringfords/seigo/internal/tx"
)

// operatorActor names the operator in signed events. Without authentication
// nobody is named.
func operatorActor(p authPrincipal) string {
	if p.Principal == "" {
		return "operator"
	}
	return p.Principal
}

var errShellActionsDisabled = errors.New("shell actions over HTTP are disabled")

func writeTxError(w http.ResponseWriter, err error, report any) {
	status := http.StatusConflict
	switch {
	case errors.Is(err, tx.ErrStepNotFound), errors.Is(err, tx.ErrTxNotFound):
		status = http.StatusNotFound
	case errors.Is(err, tx.ErrInvalidResolution):
		status = http.StatusBadRequest
	}
	body := map[string]any{"error": err.Error()}
	if report != nil {
		body["report"] = report
	}
	writeJSON(w, status, body)
}

// handleTxRepair repairs the failure of one step: only the step and what
// depends on it is compensated, and independent branches keep their effects.
// The plan is persisted and signed before anything is sent. Calling it again
// for the same step continues that plan. With plan_only it returns the plan
// and changes nothing.
//
// An inverse is a configured shell action, so a repair that has one to run
// needs --allow-shell-actions, like approving a shell action over HTTP.
//
// It answers 200 with "complete": false when a step's inverse failed or has no
// known outcome; the saga is then held until the step is retried or resolved.
func (s *Server) handleTxRepair(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	var req struct {
		FailedStepID    string `json:"failed_step_id"`
		Reason          string `json:"reason"`
		AllowUnverified bool   `json:"allow_unverified"`
		PlanOnly        bool   `json:"plan_only"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	plan, err := tx.PlanFor(saga, req.FailedStepID)
	if err != nil {
		writeTxError(w, err, nil)
		return
	}
	if req.PlanOnly {
		writeJSON(w, http.StatusOK, map[string]any{"tx_id": saga.TxID, "plan": plan, "planned_only": true})
		return
	}
	if req.Reason == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "a reason is required"})
		return
	}
	compensate := tx.EngineCompensatorWithOptions(s.engine, saga.TxID, req.AllowUnverified)
	if !s.allowShell {
		for _, id := range plan.Compensate {
			if saga.Steps[id].State != tx.StepCompensated {
				writeProblem(w, http.StatusForbidden, problemTypeShellActionsDisabled, "Shell Actions Disabled",
					"this repair runs configured shell actions; executing them over HTTP is disabled (start the server with --allow-shell-actions, or run seigo tx repair on the host)",
					map[string]any{"error": "shell_actions_disabled", "tx_id": saga.TxID, "plan": plan})
				return
			}
		}
		// The saga changed since the check: still nothing runs.
		compensate = func(context.Context, tx.Step) error { return errShellActionsDisabled }
	}
	// A client that hangs up does not turn an inverse in flight into an
	// unknown outcome; every inverse has its own timeout.
	rep, err := s.txCoord.RepairStep(context.WithoutCancel(r.Context()), saga.TxID, req.FailedStepID, req.Reason, tx.RepairOptions{
		Compensate:           compensate,
		IdempotentCompensate: true, // it looks up the durable runs of earlier attempts first
		Actor:                operatorActor(principal),
	})
	if err != nil {
		writeTxError(w, err, rep)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// handleTxResolveStep settles a step held in COMPENSATION_UNCERTAIN: an
// operator who has checked the target states whether the inverse was applied,
// and why. Nothing is sent.
func (s *Server) handleTxResolveStep(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	var req struct {
		Outcome   string `json:"outcome"`
		Reason    string `json:"reason"`
		AttemptID string `json:"attempt_id"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	rep, err := s.txCoord.ResolveStep(r.Context(), saga.TxID, r.PathValue("step"), tx.ResolveRequest{
		Outcome: req.Outcome, Reason: req.Reason, AttemptID: req.AttemptID,
		Actor: operatorActor(principal), Settle: tx.EngineSettler(s.engine, saga.TxID),
	})
	if err != nil {
		writeTxError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
