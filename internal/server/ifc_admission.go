package server

// IFC clearance of stored runs.
//
// The sink guard judges a request when it is admitted. A run that waits
// (for approval, for a resource, for a controlled retry) is dispatched later,
// from stored bytes, when the child scope it was admitted under may be
// retired or its submitter may have been tainted. Admission therefore stores
// the IFC context the guard used, and the same guard runs again on the stored
// request before approval consumes a token and again, under the dispatch
// lease, immediately before egress. A refusal sends nothing.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	problemTypeIFCClearanceStale = "https://seigo.dev/problems/ifc-clearance-stale"
	// EventIFCClearanceStale records a stored run refused because it no
	// longer clears the IFC sink guard.
	EventIFCClearanceStale = "ifc_clearance_stale"

	inputIFCContext = "_seigo_ifc_ctx"
	// ifcAdmissionNamespace holds the signed envelope and exceptions headers
	// of admitted runs, keyed by run ID. They embed the request payload, so
	// they are kept out of the run's inputs, which are shown to operators.
	ifcAdmissionNamespace = "ifc_admissions"
)

// ifcAdmission is the IFC context a run was admitted under.
type ifcAdmission struct {
	V                int    `json:"v"`
	Principal        string `json:"principal"`
	Enforced         bool   `json:"enforced"`
	Session          string `json:"session,omitempty"`
	ScopeID          string `json:"scope_id,omitempty"`
	Child            bool   `json:"child,omitempty"` // admitted with the scope's own credential
	TaintLabels      string `json:"taint_labels,omitempty"`
	Key              string `json:"key,omitempty"`
	ResourceKey      string `json:"resource_key,omitempty"`
	EnvelopeSHA256   string `json:"envelope_sha256,omitempty"`
	ExceptionsSHA256 string `json:"exceptions_sha256,omitempty"`
}

// ifcEvidence is the raw signed material behind the digests of ifcAdmission.
type ifcEvidence struct {
	Envelope   string `json:"envelope,omitempty"`
	Exceptions string `json:"exceptions,omitempty"`
}

func headerDigest(v string) string {
	if v == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func ifcEvidenceFrom(r *http.Request) ifcEvidence {
	return ifcEvidence{
		Envelope:   strings.TrimSpace(r.Header.Get(HeaderIFCEnvelope)),
		Exceptions: strings.TrimSpace(r.Header.Get(HeaderIFCExceptions)),
	}
}

func ifcSessionFrom(r *http.Request, p authPrincipal) string {
	if p.Child != "" {
		return "" // a child scope is not in its parent's session
	}
	if v := strings.TrimSpace(r.Header.Get("X-Seigo-IFC-Session")); v != "" {
		return v
	}
	return strings.TrimSpace(r.Header.Get("X-Seigo-Session-Id"))
}

// bindIFCContext records in inputs the context the sink guard just used.
func bindIFCContext(inputs map[string]string, r *http.Request, principal authPrincipal) {
	ev := ifcEvidenceFrom(r)
	raw, _ := json.Marshal(ifcAdmission{
		V: 1, Principal: ifcPrincipalName(principal, r), Enforced: principal.Enforced,
		Session: ifcSessionFrom(r, principal), ScopeID: strings.TrimSpace(r.Header.Get(HeaderIFCScope)), Child: principal.Child != "",
		TaintLabels: strings.TrimSpace(r.Header.Get(protocol.HeaderTaintLabels)),
		Key:         strings.TrimSpace(r.Header.Get("X-Seigo-Key")),
		ResourceKey: strings.TrimSpace(r.Header.Get("X-Seigo-Resource-Key")),

		EnvelopeSHA256: headerDigest(ev.Envelope), ExceptionsSHA256: headerDigest(ev.Exceptions),
	})
	inputs[inputIFCContext] = string(raw)
}

// persistIFCEvidence stores the run's signed envelope and exceptions. On
// failure the run is failed and a 500 is written: without them it could
// never be cleared for dispatch.
func (s *Server) persistIFCEvidence(w http.ResponseWriter, r *http.Request, run store.RunRecord, gc *guardContext) bool {
	ev := ifcEvidenceFrom(r)
	if ev == (ifcEvidence{}) {
		return true
	}
	err := s.store.UpdateKV(r.Context(), ifcAdmissionNamespace, run.ID, func([]byte, bool) ([]byte, error) { return json.Marshal(ev) })
	if err == nil {
		return true
	}
	_ = s.failPolicyRun(r.Context(), run, "persist IFC evidence: "+err.Error())
	_ = s.finalizeFencing(gc, false, true)
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "ifc_evidence_persist_failed", "run_id": run.ID})
	return false
}

func (s *Server) dropIFCEvidence(ctx context.Context, run store.RunRecord) {
	if strings.Contains(run.Inputs[inputIFCContext], "_sha256") {
		_ = s.store.UpdateKV(ctx, ifcAdmissionNamespace, run.ID, func([]byte, bool) ([]byte, error) { return nil, nil })
	}
}

// ifcClearanceError: the stored run no longer clears the sink guard.
type ifcClearanceError struct{ reason, detail string }

func (e *ifcClearanceError) Error() string { return e.reason + ": " + e.detail }

// checkIFCClearance runs the sink guard on a stored proxy run under its
// admitted context and the taint, scopes and exceptions in force now.
func (s *Server) checkIFCClearance(ctx context.Context, run store.RunRecord, target config.TargetConfig) error {
	in := run.Inputs
	var adm ifcAdmission
	if raw, ok := in[inputIFCContext]; ok {
		if err := json.Unmarshal([]byte(raw), &adm); err != nil || adm.V != 1 || adm.Principal == "" {
			return &ifcClearanceError{"ifc_context_unreadable", "the run's admitted IFC context cannot be read"}
		}
	} else {
		// Admitted before contexts were stored: the submitter's current
		// taint still decides.
		adm = ifcAdmission{Principal: in["_seigo_submitter"], Enforced: s.auth.Enabled()}
	}
	var ev ifcEvidence
	if adm.EnvelopeSHA256 != "" || adm.ExceptionsSHA256 != "" {
		raw, ok, err := s.store.GetKV(ctx, ifcAdmissionNamespace, run.ID)
		if err != nil {
			return err
		}
		if !ok || json.Unmarshal(raw, &ev) != nil ||
			headerDigest(ev.Envelope) != adm.EnvelopeSHA256 || headerDigest(ev.Exceptions) != adm.ExceptionsSHA256 {
			return &ifcClearanceError{"ifc_evidence_missing", "the run's admitted envelope or exceptions are missing or altered"}
		}
	}
	opPath := in["tool"]
	query := ""
	if in["_seigo_is_mcp"] != "true" {
		opPath = in["_http_path"]
		if u, err := url.Parse(in["_http_url"]); err == nil && u.RawQuery != "" {
			query = u.RawQuery
			opPath += "?" + query
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/", nil)
	if err != nil {
		return err
	}
	req.URL.RawQuery = query
	for name, v := range map[string]string{
		"X-Seigo-IFC-Session": adm.Session, HeaderIFCScope: adm.ScopeID, protocol.HeaderTaintLabels: adm.TaintLabels,
		"X-Seigo-Key": adm.Key, "X-Seigo-Resource-Key": adm.ResourceKey,
		HeaderIFCEnvelope: ev.Envelope, HeaderIFCExceptions: ev.Exceptions,
	} {
		if v != "" {
			req.Header.Set(name, v)
		}
	}
	rec := &captureResponseWriter{header: http.Header{}}
	p := authPrincipal{Principal: adm.Principal, Role: RoleAgent, Enforced: adm.Enforced}
	if adm.Child {
		p.Child = adm.ScopeID
	}
	if s.ifcSinkGuard(rec, req, p,
		in["_seigo_target"], target, opPath, []byte(in["_http_body"]), run.ID) {
		return nil
	}
	var refusal struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(rec.body.Bytes(), &refusal)
	return &ifcClearanceError{refusal.Error, refusal.Detail}
}

// ifcClearanceGate turns a failed clearance into a refusal and records a
// refused clearance as a signed event.
func (s *Server) ifcClearanceGate(ctx context.Context, run store.RunRecord, actor string) *gateError {
	target, ok := s.cfg.Targets[run.Inputs["_seigo_target"]]
	if !ok {
		return nil // not a proxy run, or refused by the snapshot check
	}
	err := s.checkIFCClearance(ctx, run, target)
	if err == nil {
		return nil
	}
	var ce *ifcClearanceError
	if !errors.As(err, &ce) {
		return &gateError{status: http.StatusInternalServerError, code: "ifc_clearance_unavailable", detail: err.Error()}
	}
	_, _ = s.store.AppendEvent(ctx, s.identity, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: EventIFCClearanceStale, TimestampUTC: s.nowUTC(), Actor: actor,
		Summary: "run no longer clears the IFC sink guard (" + ce.reason + "); not dispatched",
		Details: map[string]any{"reason": ce.reason, "detail": ce.detail},
	})
	return &gateError{status: http.StatusForbidden, problemType: problemTypeIFCClearanceStale, title: "IFC Clearance Stale",
		code: "ifc_clearance_stale", detail: ce.Error(), extras: map[string]any{"reason": ce.reason}}
}
