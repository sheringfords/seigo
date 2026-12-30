package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/tx"
)

// --- Multi-Step Sagas (/v1/tx/*) & Surgical Quarantine (/v1/quarantine) ---

func (s *Server) handleTxBegin(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		TxID string `json:"tx_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	txID, ok := s.scopedID(w, principal, req.TxID)
	if !ok {
		return
	}
	saga, err := s.txCoord.Begin(r.Context(), txID)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, saga)
}

func (s *Server) handleTxList(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	visible, err := s.txCoord.ListFiltered(r.Context(), func(txID string) bool {
		return s.canAccessScopedID(principal, txID)
	})
	if err != nil {
		fmt.Fprintf(s.warnings, "seigo: tx list failed reading sagas: %v\n", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "sagas cannot be read"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sagas": visible})
}

func (s *Server) handleTxGet(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, saga)
}

func (s *Server) handleTxAddStep(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		tx.Step
		OperationPrincipal string `json:"operation_principal"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	st := req.Step
	if st.OperationKey, err = stepRunKey(principal.Enforced, memoryTenantOf(saga.TxID), st, req.OperationPrincipal); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.txCoord.AddStep(r.Context(), saga.TxID, st); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": st.ID})
}

func (s *Server) handleTxCommitStep(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		StepID string `json:"step_id"`
		RunID  string `json:"run_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	// A step may cite only a run the operator can see.
	if run, err := s.store.GetRunByID(r.Context(), strings.TrimSpace(req.RunID)); err == nil && !s.canAccessRun(principal, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if err := s.txCoord.CommitStep(r.Context(), saga.TxID, req.StepID, req.RunID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"committed": req.StepID})
}

func (s *Server) handleTxCompensate(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		FailedStepID    string `json:"failed_step_id"`
		Reason          string `json:"reason"`
		AllowUnverified bool   `json:"allow_unverified"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
			return
		}
	}
	// Terminal compensation retries still repair memory after a partial failure.
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	txID := saga.TxID
	if saga.State == tx.StateCompensated {
		if err := s.memory.RollbackTx(r.Context(), memoryTenantOf(txID), txID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "memory rollback failed"})
			return
		}
		writeJSON(w, 200, map[string]any{"tx_id": txID, "final_state": saga.State})
		return
	}
	pending, err := tx.PendingInverses(saga)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if s.refuseShellInverses(w, pending, "compensate", map[string]any{"tx_id": txID}) {
		return
	}
	rep, compErr := s.txCoord.FailStepAndCompensate(r.Context(), txID, req.FailedStepID, req.Reason, s.inverses(txID, req.AllowUnverified), tx.WithIdempotentCompensate())
	current, getErr := s.txCoord.Get(r.Context(), txID)
	if getErr != nil {
		writeJSON(w, 500, map[string]any{"error": "cannot read compensation state"})
		return
	}
	switch current.State {
	case tx.StateCompensating, tx.StateCompensated, tx.StateCompensationUncertain, tx.StateAborted:
		if err := s.memory.RollbackTx(r.Context(), memoryTenantOf(txID), txID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "memory rollback pending recovery"})
			return
		}
	}
	if compErr != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": compErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
		Scope  string `json:"scope,omitempty"` // optional: "tx" to explicitly quarantine a tx ID
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	kind, target, err := s.resolveQuarantine(r.Context(), principal, req.Target, strings.EqualFold(strings.TrimSpace(req.Scope), "tx"))
	if errors.Is(err, errWildcardScope) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "global_operator_required", "detail": err.Error()})
		return
	}
	if errors.Is(err, errForeignScope) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": "the quarantine target is outside the operator's tenant"})
		return
	}
	if err != nil {
		s.internalError(w, "look up the quarantine target", err, nil)
		return
	}
	rep, err := s.airlock.QuarantineWithin(r.Context(), kind, target, req.Reason, s.quarantineLimits(r.Context(), principal))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.notifyEvent(r.Context(), w, newRunID(), notify.AirlockQuarantined)
	rep.Target = s.unscopeForCaller(principal, rep.Target)
	for i, id := range rep.QuarantinedTxs {
		rep.QuarantinedTxs[i] = s.unscopeForCaller(principal, id)
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleQuarantineStatus(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	agents, runs, err := s.airlock.Status(r.Context())
	if err != nil { // an empty list would say that nothing is quarantined
		s.internalError(w, "read the quarantines", err, nil)
		return
	}
	for id := range agents {
		if !s.canActOnPrincipal(principal, id) {
			delete(agents, id)
		}
	}
	for id := range runs {
		if ok, err := s.canSeeQuarantine(r.Context(), principal, id); err != nil || !ok {
			delete(runs, id)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"quarantined_agents": agents,
		"quarantined_runs":   runs,
	})
}
