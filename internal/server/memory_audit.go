package server

import (
	"net/http"
	"time"
)

func (s *Server) handleMemorySource(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	tenant := s.boundTenant(p)
	if tenant == "default" {
		tenant = ""
	}
	origin := r.URL.Query().Get("origin")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		var req struct {
			Origin string `json:"origin"`
		}
		if !decodeStrictBody(w, r, &req) {
			return
		}
		origin = req.Origin
		ev, err := s.memory.RevokeOrigin(r.Context(), tenant, origin, p.Principal, s.identity)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "memory source revocation failed"})
			return
		}
		writeJSON(w, http.StatusOK, ev)
		return
	}
	reads, err := s.memory.Influence(r.Context(), tenant, origin)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "memory influence query failed"})
		return
	}
	for i := range reads {
		reads[i].SessionID = s.unscopeForCaller(p, reads[i].SessionID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"origin": origin, "reads": reads, "as_of": time.Now().UTC().Format(time.RFC3339Nano), "meaning": "recorded reads and subsequent runs in those sessions; not proof of causation"})
}
