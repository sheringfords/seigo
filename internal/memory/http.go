package memory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/sheringfords/seigo/internal/ifc"
)

// Access must be derived by the host's authentication and authorization layer,
// including its server-owned session taint. Headers/body are not authority.
type Access struct {
	Principal       string
	AllowedTaint    ifc.LabelSet
	WriteTaint      ifc.LabelSet
	CanWriteTrusted bool
	CanRollback     bool
	// EpochValidator must validate both session ownership and the active branch/epoch
	// against server state. Nil preserves compatibility for trusted hosts without epochs.
	EpochValidator func(ctx context.Context, principal, sessionID, branchID string, epoch uint64) error
	// Tenant is the caller's server-bound tenant ("" for the default
	// tenant). Writes are stamped with it; retrieval is confined to it.
	Tenant        string
	ReadSessionID string
	// Current returns the authoritative current epoch and branch of a
	// session for /v1/memory/retrieve. Nil disables retrieval.
	Current func(sessionID string) (epoch uint64, branchID string, err error)
	// EpochEligible, if set, excludes entries whose epoch was abandoned
	// (superseded by a checkpoint rollback) from every read path.
	EpochEligible func(Entry) bool
	// ObserveRead, if set, durably joins labels into the reader's IFC
	// session (and principal). /v1/memory/retrieve?taint_session=true calls
	// it with the join of every returned entry's labels BEFORE responding,
	// which lets a session read above its current label: the read taints it,
	// so later egress from that session is judged with the memory's labels.
	ObserveRead func(ctx context.Context, labels ifc.LabelSet) error
	// ScopeID resolves a caller-supplied session or transaction ID to the
	// stored ID inside the caller's tenant; an error refuses the request.
	// UnscopeID is its inverse for responses. Nil means one shared namespace.
	ScopeID   func(id string) (string, error)
	UnscopeID func(id string) string
	// TenantOfID returns the tenant a stored session or transaction ID belongs
	// to ("" for the default tenant); a rollback touches only that tenant's
	// entries. Nil means the caller's own tenant.
	TenantOfID func(id string) string
	// AuthorizeRollback reports whether the caller may roll back entries of
	// the named principal. It is not consulted for an empty principal, whose
	// rollback is confined by ScopeID. Nil allows any principal.
	AuthorizeRollback func(principal string) bool
}

// scope resolves caller-supplied IDs in place. It reports false (after a 403)
// when one is refused.
func (a Access) scope(w http.ResponseWriter, respond Respond, ids ...*string) bool {
	if a.ScopeID == nil {
		return true
	}
	for _, id := range ids {
		out, err := a.ScopeID(*id)
		if err != nil {
			respond(w, http.StatusForbidden, map[string]string{"error": "session or transaction belongs to another tenant"})
			return false
		}
		*id = out
	}
	return true
}

func (a Access) unscope(entries ...Entry) []Entry {
	if a.UnscopeID != nil {
		for i := range entries {
			entries[i].SessionID = a.UnscopeID(entries[i].SessionID)
			entries[i].TxID = a.UnscopeID(entries[i].TxID)
		}
	}
	return entries
}

type AuthFunc func(*http.Request) (Access, bool)

// Respond writes an answer. A server gives its own, so that an error looks like every
// other one of that server.
type Respond func(w http.ResponseWriter, status int, v any)

func plain(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func readBody(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrInvalidEntry
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return ErrInvalidEntry
	}
	return nil
}

func (respond Respond) error(w http.ResponseWriter, err error) {
	status, message := http.StatusInternalServerError, "memory operation failed"
	switch {
	case errors.Is(err, ErrUnverifiedMemoryWrite):
		status, message = http.StatusForbidden, ErrUnverifiedMemoryWrite.Error()
	case errors.Is(err, ErrInvalidEntry):
		status, message = http.StatusBadRequest, ErrInvalidEntry.Error()
	case errors.Is(err, ErrCapacity):
		status, message = http.StatusConflict, ErrCapacity.Error()
	case errors.Is(err, ErrEntryExists):
		status, message = http.StatusConflict, ErrEntryExists.Error()
	case errors.Is(err, ErrRolledBack):
		status, message = http.StatusConflict, ErrRolledBack.Error()
	}
	respond(w, status, map[string]string{"error": message})
}

// Handler is mountable at /v1/memory and /v1/memory/. It never mounts itself
// on a global mux; a nil auth function denies every request.
func (m *Store) Handler(authFn AuthFunc) http.Handler { return m.HandlerWith(authFn, plain) }

// HandlerWith is Handler with the answers written by respond.
func (m *Store) HandlerWith(authFn AuthFunc, respond Respond) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var access Access
		var ok bool
		if authFn != nil {
			access, ok = authFn(r)
		}
		if !ok || access.Principal == "" {
			respond(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		switch r.URL.Path {
		case "/v1/memory":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				respond(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			var e Entry
			if err := readBody(w, r, &e); err != nil {
				respond.error(w, err)
				return
			}
			if (e.Principal != "" && e.Principal != access.Principal) || (e.Provenance == TrustedUser && !access.CanWriteTrusted) {
				respond(w, http.StatusForbidden, map[string]string{"error": "memory write denied"})
				return
			}
			if e.Tenant != "" && e.Tenant != access.Tenant {
				respond(w, http.StatusForbidden, map[string]string{"error": "memory write denied: tenant"})
				return
			}
			e.Principal = access.Principal
			e.Tenant = access.Tenant
			e.Origin = AuthenticatedOrigin(access.Tenant, access.Principal)
			e.Origins = nil
			if !access.scope(w, respond, &e.SessionID, &e.TxID) {
				return
			}
			if access.EpochValidator != nil {
				if err := access.EpochValidator(r.Context(), e.Principal, e.SessionID, e.BranchID, e.Epoch); err != nil {
					respond.error(w, ErrRolledBack)
					return
				}
			}
			e.TaintLabels = e.TaintLabels.Join(access.WriteTaint)
			out, err := m.Write(r.Context(), e)
			if err != nil {
				respond.error(w, err)
				return
			}
			respond(w, http.StatusCreated, access.unscope(out)[0])
		case "/v1/memory/query":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				respond(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			q := r.URL.Query()
			if p := q.Get("principal"); p != "" && p != access.Principal {
				respond(w, http.StatusForbidden, map[string]string{"error": "memory query denied"})
				return
			}
			allowed := access.AllowedTaint
			if q.Has("allowed_taint") {
				var err error
				allowed, err = ifc.ParseLabelSet(q.Get("allowed_taint"))
				if err != nil {
					respond.error(w, ErrInvalidEntry)
					return
				}
				if !allowed.FlowsTo(access.AllowedTaint) {
					respond(w, http.StatusForbidden, map[string]string{"error": "taint scope denied"})
					return
				}
			}
			maxResults := 32
			if q.Has("max_results") {
				var err error
				maxResults, err = strconv.Atoi(q.Get("max_results"))
				if err != nil {
					respond.error(w, ErrInvalidEntry)
					return
				}
			}
			// Quarantined entries are exposed only through the trusted audit API.
			if q.Has("exclude_quarantined") && q.Get("exclude_quarantined") != "true" {
				respond.error(w, ErrInvalidEntry)
				return
			}
			out, err := m.Query(r.Context(), QueryOptions{Tenant: access.Tenant, Principal: access.Principal, AllowedTaint: allowed, MaxResults: maxResults, ExcludeQuarantined: true, Eligible: access.EpochEligible, SessionID: access.ReadSessionID})
			if err != nil {
				respond.error(w, err)
				return
			}
			if access.EpochEligible != nil {
				kept := out[:0]
				for _, e := range out {
					if access.EpochEligible(e) {
						kept = append(kept, e)
					}
				}
				out = kept
			}
			respond(w, http.StatusOK, access.unscope(out...))
		case "/v1/memory/retrieve":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				respond(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			if access.Current == nil {
				respond(w, http.StatusNotImplemented, map[string]string{"error": "retrieval requires an epoch authority"})
				return
			}
			q := r.URL.Query()
			rq := RetrievalQuery{
				Tenant: access.Tenant, Principal: access.Principal, Reader: access.Principal,
				SessionID: q.Get("session_id"), BranchID: q.Get("branch_id"), Current: access.Current, MaxResults: 32,
			}
			if !access.scope(w, respond, &rq.SessionID) {
				return
			}
			if p := q.Get("principal"); p != "" {
				rq.Principal = p // another partition: its entries' Readers decide
			}
			var perr error
			parseInt := func(key string, dst *int) {
				if q.Has(key) && perr == nil {
					*dst, perr = strconv.Atoi(q.Get(key))
				}
			}
			parseInt("max_results", &rq.MaxResults)
			parseInt("per_origin_cap", &rq.PerOriginCap)
			if perr == nil {
				rq.Epoch, perr = strconv.ParseUint(q.Get("epoch"), 10, 64)
			}
			if perr != nil {
				respond.error(w, ErrInvalidEntry)
				return
			}
			readUp := false
			if q.Has("taint_session") {
				if q.Get("taint_session") != "true" {
					respond.error(w, ErrInvalidEntry)
					return
				}
				if access.ObserveRead == nil {
					respond(w, http.StatusBadRequest, map[string]string{"error": "taint_session requires an IFC session"})
					return
				}
				readUp = true
			}
			allowedFn := func(e Entry) bool {
				if !readUp && !e.TaintLabels.FlowsTo(access.AllowedTaint) {
					return false
				}
				return access.EpochEligible == nil || access.EpochEligible(e)
			}
			out, dec, err := m.Retrieve(r.Context(), rq, allowedFn)
			if errors.Is(err, ErrStaleHandle) {
				respond(w, http.StatusConflict, map[string]string{"error": ErrStaleHandle.Error()})
				return
			}
			if err != nil {
				respond.error(w, err)
				return
			}
			if out == nil {
				out = []Entry{}
			}
			if readUp {
				var read ifc.LabelSet
				for _, e := range out {
					read = read.Join(e.TaintLabels)
				}
				// Fail closed: nothing is returned unless the taint is durable.
				if err := access.ObserveRead(r.Context(), read); err != nil {
					respond.error(w, err)
					return
				}
			}
			respond(w, http.StatusOK, map[string]any{"entries": access.unscope(out...), "decision": dec})
		case "/v1/memory/rollback":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				respond(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			if !access.CanRollback {
				respond(w, http.StatusForbidden, map[string]string{"error": "rollback denied"})
				return
			}
			var req struct {
				Principal string `json:"principal"`
				SessionID string `json:"session_id"`
				BranchID  string `json:"branch_id"`
				FromEpoch uint64 `json:"from_epoch"`
				TxID      string `json:"tx_id"`
			}
			if err := readBody(w, r, &req); err != nil {
				respond.error(w, err)
				return
			}
			if req.Principal != "" && access.AuthorizeRollback != nil && !access.AuthorizeRollback(req.Principal) {
				respond(w, http.StatusForbidden, map[string]string{"error": "rollback denied: principal belongs to another tenant"})
				return
			}
			if !access.scope(w, respond, &req.SessionID, &req.TxID) {
				return
			}
			tenant := access.Tenant
			if access.TenantOfID != nil {
				tenant = access.TenantOfID(req.SessionID + req.TxID) // exactly one is set, or the request is refused below
			}
			var err error
			if req.TxID != "" {
				if req.SessionID != "" || req.BranchID != "" || req.FromEpoch != 0 {
					respond.error(w, ErrInvalidEntry)
					return
				}
				err = m.rollbackTx(r.Context(), tenant, req.Principal, req.TxID)
			} else {
				err = m.rollbackEpoch(r.Context(), tenant, req.Principal, req.SessionID, req.BranchID, req.FromEpoch)
			}
			if err != nil {
				respond.error(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			respond(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		}
	})
}
