package server

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// recentChanges is how many settled changes a list shows after everything that
// waits for a person.
const recentChanges = 50

// handleListChanges answers GET /v1/changes: calls, shadow sessions and
// transactions of the operator's tenant in one list.
func (s *Server) handleListChanges(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	tenant := s.boundTenant(p)
	if !p.Enforced || s.isGlobalOperator(p) {
		tenant = ""
	}
	cs, truncated, err := change.Runs(r.Context(), s.store, tenant, change.MaxWaiting, recentChanges)
	var sessions []*shadow.Session
	if err == nil && s.shadow != nil {
		sessions, err = s.shadow.List(r.Context(), s.shadowCaller(r.Context(), p))
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the changes cannot be read"})
		return
	}
	sagas, err := s.txCoord.ListFiltered(r.Context(), func(txID string) bool {
		return s.canAccessScopedID(p, txID)
	})
	if err != nil {
		fmt.Fprintf(s.warnings, "seigo: changes list failed reading sagas: %v\n", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the changes cannot be read"})
		return
	}
	for _, x := range sessions {
		cs = append(cs, change.FromSession(x))
	}
	for _, x := range sagas {
		cs = append(cs, change.FromSaga(x))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, change.NewList(cs, truncated, recentChanges))
}

// handleGetChange answers GET /v1/changes/{id} with the record behind it.
func (s *Server) handleGetChange(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	fail := func() {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "the change cannot be read"})
	}
	run, err := s.engine.GetRunReadOnly(r.Context(), id)
	if err == nil && s.canAccessRun(p, *run) {
		events, err := s.store.ListEvents(r.Context(), id)
		if err != nil {
			fail()
			return
		}
		shown := redactRunRecord(*run)
		writeJSON(w, http.StatusOK, change.Detail{Change: change.FromRun(*run, events), Run: &shown, Events: redactEvents(events)})
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		fail()
		return
	}
	if s.shadow != nil {
		sess, err := s.shadow.Get(r.Context(), s.shadowCaller(r.Context(), p), id)
		if err == nil {
			writeJSON(w, http.StatusOK, change.Detail{Change: change.FromSession(sess), Session: sess})
			return
		}
		if !errors.Is(err, shadow.ErrNotFound) {
			fail()
			return
		}
	}
	if scoped, err := s.scopeCallerID(p, id); err == nil {
		saga, err := s.txCoord.Get(r.Context(), scoped)
		if err == nil {
			writeJSON(w, http.StatusOK, change.Detail{Change: change.FromSaga(saga), Transaction: saga})
			return
		}
		if !errors.Is(err, tx.ErrTxNotFound) {
			fmt.Fprintf(s.warnings, "seigo: change %q failed reading saga: %v\n", scoped, err)
			fail()
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"error": change.ErrNotFound.Error()})
}
