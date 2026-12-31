package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/speculate"
	"github.com/sheringfords/seigo/internal/store"
)

type authContextKey struct{}
type authenticatedRequest struct {
	principal authPrincipal
	ok        bool
}
type issuedDevice struct {
	Binding   lease.DeviceBinding `json:"binding"`
	ExpiresAt time.Time           `json:"expires_at"`
}

func tokenKey(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}
func (s *Server) issuedDeviceToken(ctx context.Context, token string) (issuedDevice, bool) {
	if s.store == nil || token == "" {
		return issuedDevice{}, false
	}
	raw, exists, err := s.store.GetKV(ctx, "server_device_tokens", tokenKey(token))
	var issued issuedDevice
	if err != nil || !exists || json.Unmarshal(raw, &issued) != nil || !issued.ExpiresAt.After(s.now()) {
		return issuedDevice{}, false
	}
	return issued, true
}

// handleHealthz is a minimal unauthenticated liveness endpoint for k8s,
// systemd, and Docker probes even when mTLS and --require-dpop are enabled.
// It deliberately exposes no state_dir, counters, or internal metadata.
func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// ofOperators reports whether a request has the connections that the store keeps for
// operators once it is authenticated: health checks, approvals by webhook, and what
// an operator does except calls to a target, which are the work of agents.
func ofOperators(path string, operator bool) bool {
	switch path {
	case "/v1/health", "/metrics", "/v1/webhooks/callback":
		return true
	}
	for _, prefix := range []string{"/proxy/", "/mcp/", "/v1/effects/", "/v1/shadow/"} {
		if strings.HasPrefix(path, prefix) {
			return false
		}
	}
	return operator
}

// Authenticate once per request: helpers must not consume the same DPoP jti twice.
// Proof targets use the configured public origin; forwarded headers are untrusted.
func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	if r.URL.Path == "/healthz" {
		return r, true
	}
	// Who asks is not known yet, and an operator must not wait for agents to be known. A
	// look at a token takes a connection for a moment only.
	p, ok := s.authenticateIdentity(r.WithContext(store.ForOperators(r.Context())))
	if ofOperators(r.URL.Path, ok && p.Role == RoleOperator) {
		r = r.WithContext(store.ForOperators(r.Context()))
	}
	// Revoked-principal replay denial (T07): fail closed BEFORE any proxy
	// execution, idempotent replay, or cache read.
	if ok && p.Enforced && p.Principal != "" && r.URL.Path != "/v1/webhooks/callback" {
		if s2, hasS2 := s.store.(store.Stage2Store); hasS2 {
			if reason, revoked, revErr := s2.IsPrincipalRevoked(r.Context(), p.Principal); revErr != nil {
				writeProblem(w, http.StatusInternalServerError, problemTypePrincipalRevoked, "Revocation Check Failed", "unable to verify principal revocation state", map[string]any{"error": "revocation_check_failed"})
				return r, false
			} else if revoked {
				writeProblem(w, http.StatusForbidden, problemTypePrincipalRevoked, "Principal Revoked", "principal has been revoked: "+reason, map[string]any{"error": "principal_revoked"})
				return r, false
			}
		}
	}
	if r.URL.Path != "/v1/webhooks/callback" && r.URL.Path != "/v1/devices/bind" && r.URL.Path != "/v1/devices/challenge" {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		issued, bound := s.issuedDeviceToken(r.Context(), token)
		if s.requireDPoP || bound {
			if r.URL.Path != "/v1/health" || r.Header.Get("Authorization") != "" || (r.TLS != nil && len(r.TLS.PeerCertificates) > 0) {
				if !ok || !p.Enforced || !bound || r.TLS == nil || len(r.Header.Values("DPoP")) != 1 {
					writeProblem(w, http.StatusUnauthorized, problemTypeDPoPRequired, "Bound DPoP Required", "bound DPoP authentication required", map[string]any{"error": "bound DPoP authentication required"})
					return r, false
				}
				if len(r.TLS.PeerCertificates) > 0 {
					certID, certErr := MTLSIdentity(r, MTLSOptions{AllowCNOnly: s.allowCNOnly})
					if certErr != nil || certID.WorkloadID != issued.Binding.WorkloadID {
						writeProblem(w, http.StatusForbidden, problemTypeStaleIncarnation, "Workload Identity Mismatch", "mTLS identity does not match DPoP device binding", map[string]any{"error": "mTLS identity does not match DPoP device binding"})
						return r, false
					}
				}
				// T06 clone resistance: verify server-enforced workload incarnation & revocation
				// BEFORE accepting any DPoP proof, even with a cloned private key.
				if s2, hasS2 := s.store.(store.Stage2Store); hasS2 {
					if enroll, exists, eErr := s2.GetWorkloadEnrollment(r.Context(), issued.Binding.WorkloadID); eErr != nil {
						writeProblem(w, http.StatusInternalServerError, problemTypeStaleIncarnation, "Enrollment Lookup Failed", "unable to verify workload incarnation", map[string]any{"error": "enrollment_lookup_failed"})
						return r, false
					} else if exists {
						if enroll.Revoked {
							writeProblem(w, http.StatusForbidden, problemTypePrincipalRevoked, "Workload Revoked", "workload enrollment has been revoked", map[string]any{"error": "workload_revoked"})
							return r, false
						}
						if issued.Binding.Incarnation != enroll.Incarnation || issued.Binding.JKT != enroll.JKT {
							writeProblem(w, http.StatusUnauthorized, problemTypeStaleIncarnation, "Stale Workload Incarnation", "workload incarnation superseded (possible clone or re-enrollment)", map[string]any{"error": "stale_incarnation"})
							return r, false
						}
					}
				}
				origin := s.canonicalRequestOrigin(r)
				_, err := s.dpop.VerifyBoundDPoP(r.Context(), s.store, issued.Binding, r.Header.Get("DPoP"), lease.DPoPRequest{
					Method: r.Method, URL: origin + r.URL.EscapedPath(), AccessToken: token, JKT: issued.Binding.JKT,
				})
				if err != nil {
					writeProblem(w, http.StatusUnauthorized, problemTypeDPoPRequired, "Invalid DPoP Proof", "invalid or replayed DPoP proof", map[string]any{"error": "invalid or replayed DPoP proof"})
					return r, false
				}
				profile := issued.Binding.Profile
				if profile == "" {
					profile = lease.ProfileSoftwareDPoP
				}
				w.Header().Set("X-Seigo-Identity-Profile", profile)
			}
		}
	}
	if ok {
		if s.boundTenant(p) == unboundTenant {
			writeProblem(w, http.StatusForbidden, problemTypeTenantUnbound, "Tenant Not Bound", "this server has tenants, and the authenticated principal is not listed in principal_tenants", map[string]any{"error": "tenant_unbound"})
			return r, false
		}
		if bound, match := s.checkTenantAssertion(r, p); !match {
			writeProblem(w, http.StatusForbidden, problemTypeTenantMismatch, "Tenant Mismatch", "request tenant does not match the tenant bound to the authenticated principal", map[string]any{"error": "tenant_mismatch", "bound_tenant": bound})
			return r, false
		}
	}
	if ok && p.Child != "" && !confineChild(w, r, p) {
		return r, false
	}
	return r.WithContext(context.WithValue(r.Context(), authContextKey{}, authenticatedRequest{p, ok})), true
}

// Enrollment is a control-plane operation: a verified TLS supervisor AND an
// explicit operator grant are required. It issues a new, short-lived, bound token;
// existing bearer tokens are never silently rebound to a caller-selected key.
func (s *Server) handleDeviceBind(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	if !p.Enforced {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "authenticated supervisor required"})
		return
	}
	supervisor, err := MTLSIdentity(r, MTLSOptions{AllowCNOnly: s.allowCNOnly})
	if err != nil || !s.callbackOperator(supervisor.WorkloadID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "explicitly authorized mTLS supervisor required"})
		return
	}
	var req struct {
		WorkloadID           string `json:"workload_id"`
		BootID               string `json:"boot_id"`
		JKT                  string `json:"jkt"`
		ExpectedEpoch        uint64 `json:"expected_epoch"`
		Profile              string `json:"profile,omitempty"`
		ChallengeID          string `json:"challenge_id,omitempty"`
		PublicKey            string `json:"public_key,omitempty"`
		AttestationSignature string `json:"attestation_signature,omitempty"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.WorkloadID) == "" || len(req.WorkloadID) > 256 || len(req.BootID) > 256 {
		writeJSON(w, 400, map[string]any{"error": "invalid device identity"})
		return
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.WorkloadID)), shadow.VerifierPrefix) {
		// Verifiers are enrolled with seigo verifier enroll. Binding a device
		// under such an ID would replace a verifier's key.
		writeJSON(w, 400, map[string]any{"error": "workload IDs that begin with " + shadow.VerifierPrefix + " are reserved for verifiers"})
		return
	}
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = lease.ProfileSoftwareDPoP
	}
	if profile != lease.ProfileSoftwareDPoP && profile != lease.ProfileAttestedIncarnation {
		writeProblem(w, http.StatusBadRequest, problemTypeAttestationInvalid, "Unsupported Identity Profile", "profile must be software_dpop or attested_incarnation", map[string]any{"error": "unsupported_profile"})
		return
	}
	if profile == lease.ProfileAttestedIncarnation {
		s2, hasS2 := s.store.(store.Stage2Store)
		if !hasS2 {
			writeProblem(w, http.StatusNotImplemented, problemTypeAttestationInvalid, "Attestation Unavailable", "backend does not support attested enrollment", map[string]any{"error": "attestation_unavailable"})
			return
		}
		ch, chErr := s2.ConsumeEnrollmentChallenge(r.Context(), req.ChallengeID, req.WorkloadID, s.nowUTC())
		if chErr != nil {
			writeProblem(w, http.StatusUnauthorized, problemTypeAttestationInvalid, "Invalid Enrollment Challenge", "challenge invalid, expired, or already consumed", map[string]any{"error": "invalid_challenge"})
			return
		}
		if err := lease.VerifyEnrollmentAttestation(req.PublicKey, req.AttestationSignature, ch.Nonce, req.WorkloadID, req.BootID, req.JKT, req.ExpectedEpoch); err != nil {
			writeProblem(w, http.StatusUnauthorized, problemTypeAttestationInvalid, "Invalid Attestation Signature", "workload attestation signature verification failed", map[string]any{"error": "invalid_attestation"})
			return
		}
	}
	binding, err := lease.BindDevice(r.Context(), s.store, req.WorkloadID, req.BootID, req.JKT, req.ExpectedEpoch)
	if err != nil {
		writeProblem(w, http.StatusConflict, problemTypeStaleIncarnation, "Device Binding Conflict", "device binding conflict", map[string]any{"error": "device binding conflict"})
		return
	}
	authInc := uint64(1)
	if s.identity != nil && s.identity.AuthorityIncarnation > 0 {
		authInc = s.identity.AuthorityIncarnation
	}
	binding.Profile = profile
	binding.Incarnation = binding.Epoch
	binding.AuthorityIncarnation = authInc
	if s2, hasS2 := s.store.(store.Stage2Store); hasS2 {
		enrolled, enrollErr := s2.UpsertWorkloadEnrollment(r.Context(), store.WorkloadEnrollmentRow{
			WorkloadID:           binding.WorkloadID,
			Profile:              profile,
			BootID:               binding.BootID,
			JKT:                  binding.JKT,
			AuthorityIncarnation: authInc,
			UpdatedAt:            s.nowUTC(),
		}, req.ExpectedEpoch)
		if enrollErr != nil {
			writeProblem(w, http.StatusConflict, problemTypeStaleIncarnation, "Incarnation Conflict", "workload incarnation conflict", map[string]any{"error": "incarnation_conflict"})
			return
		}
		binding.Incarnation = enrolled.Incarnation
	}
	token := rand.Text() + rand.Text()
	issued := issuedDevice{Binding: binding, ExpiresAt: s.now().Add(time.Hour)}
	err = s.store.UpdateKV(r.Context(), "server_device_tokens", tokenKey(token), func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, errors.New("token collision")
		}
		return json.Marshal(issued)
	})
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": "device bound but token issuance failed; rotate with returned epoch", "binding": binding})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{"binding": binding, "access_token": token, "expires_at": issued.ExpiresAt})
}

func decodeWiringBody(w http.ResponseWriter, r *http.Request, out any) bool {
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, status, map[string]any{"error": "invalid request body"})
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, 400, map[string]any{"error": "invalid JSON body"})
		return false
	}
	return true
}

func (s *Server) memoryAccess(r *http.Request) (memory.Access, bool) {
	p, ok := s.authenticate(r)
	if !ok {
		return memory.Access{}, false
	}
	// Repair interrupted rollbacks before memory is exposed, including before
	// the next leader sweep. Storage failure denies access rather than serving
	// entries whose source epoch or saga may already have been invalidated.
	if s.store != nil {
		if s.recoverMemoryRollbacks(r.Context()) != nil || s.recoverSagaMemory(r.Context()) != nil {
			return memory.Access{}, false
		}
	}
	// What the caller writes may derive from its active tainted child scopes.
	// They raise the write label only: reading with a child's clearance would
	// put the child's data in the untainted parent.
	childTaint, err := s.ifcScopes.ActivePrincipalLabels(r.Context(), p.Principal)
	if err != nil {
		return memory.Access{}, false
	}
	// After the children: one that has expired by now left its labels here.
	labels, err := s.ifcTracker.PrincipalLabels(r.Context(), p.Principal)
	if err != nil {
		return memory.Access{}, false
	}
	session := strings.TrimSpace(r.Header.Get("X-Seigo-IFC-Session"))
	if session != "" {
		own, err := s.ifcTracker.SessionLabels(r.Context(), ifc.SessionRef{Principal: p.Principal, SessionID: session})
		if err != nil {
			return memory.Access{}, false
		}
		labels = labels.Join(own)
	}
	var epochValidator func(ctx context.Context, principal, sessionID, branchID string, ep uint64) error
	if s.epochs != nil {
		epochValidator = func(ctx context.Context, _ string, sessionID, branchID string, ep uint64) error {
			if strings.TrimSpace(sessionID) == "" {
				return epoch.ErrUnknownSession
			}
			return s.epochs.ValidateCall(ctx, sessionID, ep, branchID, "")
		}
	}
	tenant := s.boundTenant(p)
	if tenant == "default" {
		tenant = "" // legacy entries carry no tenant
	}
	access := memory.Access{Principal: p.Principal, CanWriteTrusted: p.Role == RoleOperator, CanRollback: p.Role == RoleOperator,
		ReadSessionID: session, AllowedTaint: labels.Join(ifc.MustLabelSet(ifc.LabelTrustedUser)), WriteTaint: labels.Join(childTaint), EpochValidator: epochValidator, Tenant: tenant,
		ScopeID:           func(id string) (string, error) { return s.scopeCallerID(p, id) },
		UnscopeID:         func(id string) string { return s.unscopeForCaller(p, id) },
		TenantOfID:        memoryTenantOf,
		AuthorizeRollback: func(target string) bool { return s.canActOnPrincipal(p, target) }}
	if access.ReadSessionID == "" {
		scoped, err := s.scopeCallerID(p, r.Header.Get("X-Seigo-Session-Id"))
		if err != nil {
			return memory.Access{}, false
		}
		access.ReadSessionID = scoped
	}
	if session != "" {
		if scoped, err := s.scopeCallerID(p, session); err == nil {
			access.ReadSessionID = scoped
		} else {
			return memory.Access{}, false
		}
		// v0.8 C1: cross-session memory taint. A taint_session read records
		// the entries' labels on this session and principal in kv_state
		// (durable), so the taint survives restarts and reaches later sessions.
		ref := ifc.SessionRef{Principal: p.Principal, SessionID: session}
		access.ObserveRead = func(ctx context.Context, ls ifc.LabelSet) error {
			if ls.IsEmpty() {
				return nil
			}
			_, err := s.ifcTracker.RecordObservation(ctx, ref, "memory_read", ls)
			return err
		}
	}
	if s.store != nil {
		ctx := r.Context()
		// v0.8 B2 (T12): reads are confined to live epochs. An entry written
		// in an epoch that a checkpoint rollback superseded is excluded from
		// /v1/memory/query and /v1/memory/retrieve even before (or without)
		// its memory fence; unreadable epoch state excludes the entry.
		states := map[string]*checkpointState{}
		lookup := func(session string) (*checkpointState, error) {
			if st, ok := states[session]; ok {
				return st, nil
			}
			st, err := s.checkpoint(ctx, session)
			if err != nil {
				return nil, err
			}
			states[session] = &st
			return &st, nil
		}
		access.EpochEligible = func(e memory.Entry) bool {
			if e.SessionID == "" || e.Epoch == 0 {
				return true
			}
			st, err := lookup(e.SessionID)
			if errors.Is(err, errUnknownCheckpointSession) {
				return true // no epoch authority ever governed this session
			}
			if err != nil {
				return false
			}
			return !st.SupersededEpoch[e.Epoch]
		}
		access.Current = func(session string) (uint64, string, error) {
			st, err := lookup(session)
			if err != nil {
				return 0, "", err
			}
			return st.ActiveEpoch, st.ActiveBranch, nil
		}
	}
	return access, true
}

type notificationDelivery struct {
	Event     notify.Event `json:"event"`
	Delivered bool         `json:"delivered"`
}

func (s *Server) notifyEvent(ctx context.Context, w http.ResponseWriter, id, kind string) {
	if s.notifyWebhook == nil {
		return
	}
	key := kind + ":" + id
	unsent := func(err error) { // nothing is in the outbox, so no sweep sends it
		w.Header().Set("X-Seigo-Notify-Status", "prepare_failed")
		s.undelivered(notify.Failure{ID: key, EventID: id, Kind: kind, Dropped: true, Err: err})
	}
	event, err := s.notifyWebhook.Prepare(ctx, id, kind, kind, 15*time.Minute)
	if err != nil {
		unsent(err)
		return
	}
	format := s.webhookFormat
	if format == "" {
		format = notify.Generic
	}
	// Enqueue durably into webhook_outbox without blocking the agent request path;
	// the HA LeaderLoop drains due rows asynchronously with exponential backoff.
	if err := notify.EnqueueOutbox(ctx, s.store, key, s.webhookURL, format, s.webhookChatID, event, s.now()); err != nil {
		unsent(err)
		return
	}
	w.Header().Set("X-Seigo-Notify-Status", "queued")
}
func (s *Server) deliverNotification(ctx context.Context, key string, delivery notificationDelivery) error {
	if delivery.Delivered {
		return nil
	}
	if !delivery.Event.ExpiresAt.After(s.now()) {
		return nil
	}
	format := s.webhookFormat
	if format == "" {
		format = notify.Generic
	}
	if err := s.notifyWebhook.Deliver(ctx, s.webhookURL, format, s.webhookChatID, delivery.Event); err != nil {
		return err
	}
	delivery.Delivered = true
	return s.store.UpdateKV(ctx, "server_notify_outbox", key, func(_ []byte, _ bool) ([]byte, error) { return json.Marshal(delivery) })
}
func (s *Server) callbackOperator(name string) bool {
	if s.auth.MTLSOperators[name] {
		return true
	}
	for _, n := range s.auth.OperatorTokens {
		if n == "" {
			n = "operator"
		}
		if n == name {
			return true
		}
	}
	return false
}

var errCallbackRejected = errors.New("callback rejected")

func (s *Server) handleWebhookCallback(w http.ResponseWriter, r *http.Request) {
	if s.notifyWebhook == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeNotFound, "detail": "callbacks are not configured"})
		return
	}
	body, err := readBodyStrict(w, r, notify.MaxWebhookBody)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "invalid callback body"})
		return
	}
	var authStatus int
	var authErrMsg string
	callback, err := s.notifyWebhook.VerifyCallbackAuthorized(r.Context(), r.Header.Get("X-Seigo-Signature"), body, func(cb notify.Callback) error {
		if cb.Kind != notify.ApprovalPending || !s.callbackOperator(cb.Approver) {
			authStatus = http.StatusForbidden
			authErrMsg = "callback operator not authorized"
			return errCallbackRejected
		}
		run, err := s.store.GetRunByID(r.Context(), cb.EventID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				authStatus = http.StatusNotFound
				authErrMsg = "run not found"
			} else {
				authStatus = http.StatusInternalServerError
				authErrMsg = "storage error"
			}
			return errCallbackRejected
		}
		if run.Inputs["_seigo_submitter"] == cb.Approver {
			authStatus = http.StatusForbidden
			authErrMsg = "self_approval_forbidden"
			return errCallbackRejected
		}
		if run.State != store.StateAwaitingApproval {
			authStatus = http.StatusConflict
			authErrMsg = "run is not awaiting approval"
			return errCallbackRejected
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errCallbackRejected) {
			writeJSON(w, authStatus, map[string]any{"error": authErrMsg})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid callback"})
		return
	}
	s.applyWebhookCallback(w, r, callback)
}
func (s *Server) applyWebhookCallback(w http.ResponseWriter, r *http.Request, callback notify.Callback) {
	if callback.Kind != notify.ApprovalPending || !s.callbackOperator(callback.Approver) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "callback operator not authorized"})
		return
	}
	run, err := s.store.GetRunByID(r.Context(), callback.EventID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		} else {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "storage error"})
		}
		return
	}
	approver := authPrincipal{Role: RoleOperator, Principal: callback.Approver, Enforced: true}
	if !s.canAccessRun(approver, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if run.Inputs["_seigo_submitter"] == callback.Approver {
		writeJSON(w, 403, map[string]any{"error": "self_approval_forbidden"})
		return
	}
	if run.State != store.StateAwaitingApproval {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run is not awaiting approval"})
		return
	}
	if callback.Decision == "deny" {
		denied, err := s.denyRun(r.Context(), run, callback.Approver, "Approval denied by authenticated bridge")
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": "the denial could not be recorded"})
			return
		}
		if !denied {
			writeJSON(w, 409, map[string]any{"error": "approval transition conflict"})
			return
		}
		writeJSON(w, 200, map[string]any{"denied": true, "run_id": run.ID})
		return
	}
	s.approveRun(w, r, run.ID, approver, callback.Approver, "")
}

// denyRun refuses a run that waits for approval.
func (s *Server) denyRun(ctx context.Context, run *store.RunRecord, actor, summary string) (bool, error) {
	return s.store.TransitionWithEvent(ctx, s.identity, run.ID, store.StateAwaitingApproval, store.StateFailed, "approval denied", s.nowUTC(), proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventFailed, TimestampUTC: s.nowUTC(), Actor: actor, Summary: summary})
}

type gitFenceRequest struct {
	Scopes     []string `json:"scopes"`
	RunID      string   `json:"run_id"`
	TTLSeconds int      `json:"ttl_seconds"`
}

func (s *Server) handleGitFenceAcquire(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	var req gitFenceRequest
	if !decodeWiringBody(w, r, &req) {
		return
	}
	l, err := s.gitFence.ForTenant(s.boundTenant(p)).Acquire(r.Context(), req.Scopes, req.RunID, p.Principal, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		status := 400
		if errors.Is(err, gitfence.ErrOverlap) || errors.Is(err, concurrency.ErrResourceConflict) {
			status = 409
		}
		writeJSON(w, status, map[string]any{"error": "git intent rejected"})
		return
	}
	// Store the server-issued lease, scoped to the authenticated owner. Release
	// never accepts caller-fabricated fence tokens or a different owner's lease.
	err = s.store.UpdateKV(r.Context(), "server_git_leases", l.ID, func(_ []byte, _ bool) ([]byte, error) { return json.Marshal(l) })
	if err != nil {
		s.releaseGitFence(r.Context(), l)
		writeJSON(w, 500, map[string]any{"error": "git lease persistence failed"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"lease_id": l.ID, "scopes": l.Scopes})
}

// ownsGitLease reports whether p holds l: the same principal, still bound to
// the tenant the lease was taken in.
func (s *Server) ownsGitLease(p authPrincipal, l gitfence.Lease) bool {
	return l.AgentID == p.Principal && scopeTenantID(l.Tenant, "") == scopeTenantID(s.boundTenant(p), "")
}

func (s *Server) handleGitFenceRelease(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	var req struct {
		LeaseID string `json:"lease_id"`
	}
	if !decodeWiringBody(w, r, &req) {
		return
	}
	raw, exists, err := s.store.GetKV(r.Context(), "server_git_leases", req.LeaseID)
	var l gitfence.Lease
	if err != nil || !exists || json.Unmarshal(raw, &l) != nil || !s.ownsGitLease(p, l) {
		writeJSON(w, 403, map[string]any{"error": "git lease access denied"})
		return
	}
	if err = s.gitFence.Release(r.Context(), &l); err != nil {
		writeJSON(w, 409, map[string]any{"error": "git lease release failed"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (s *Server) enforceGitIntent(w http.ResponseWriter, r *http.Request, p authPrincipal) (func(), bool) {
	intent := strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent"))
	if intent == "" {
		return func() {}, true
	}
	if id := strings.TrimSpace(r.Header.Get("X-Seigo-Git-Lease-Id")); id != "" {
		raw, exists, err := s.store.GetKV(r.Context(), "server_git_leases", id)
		var l gitfence.Lease
		scope, scopeErr := gitfence.Parse(intent)
		covered := false
		if err == nil && exists && json.Unmarshal(raw, &l) == nil && s.ownsGitLease(p, l) && scopeErr == nil {
			for _, held := range l.Scopes {
				for _, ancestor := range scope.Ancestors() {
					if held == ancestor {
						covered = true
					}
				}
			}
		}
		if !covered || s.gitFence.Validate(r.Context(), &l) != nil {
			writeJSON(w, 403, map[string]any{"error": "invalid git intent lease"})
			return func() {}, false
		}
		return func() {}, true
	}
	l, err := s.gitFence.ForTenant(s.boundTenant(p)).Acquire(r.Context(), []string{intent}, newRunID(), p.Principal, 24*time.Hour)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "git intent conflict or invalid scope"})
		return func() {}, false
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		defer cancel()
		s.releaseGitFence(ctx, l)
	}, true
}

// releaseGitFence gives a scope back that the caller does not know of. If the store
// does not take it, pushes to the scope wait until it expires.
func (s *Server) releaseGitFence(ctx context.Context, l *gitfence.Lease) {
	ctx, cancel := store.Detached(ctx)
	defer cancel()
	if err := s.gitFence.Release(ctx, l); err != nil {
		s.log.Warn("a Git scope could not be given back", "scopes", strings.Join(l.Scopes, " "), "error", err)
	}
}

type speculativeResponse struct {
	Status      int         `json:"status"`
	ContentType string      `json:"content_type"`
	Body        []byte      `json:"body"`
	Headers     http.Header `json:"headers,omitempty"`
}

// forwardCachedPassthrough sends a read with client. Nil is for a message on /mcp/.
func (s *Server) forwardCachedPassthrough(w http.ResponseWriter, r *http.Request, upstream string, target config.TargetConfig, body []byte, effect config.EffectClass, client *http.Client) {
	forward := func(writer http.ResponseWriter) {
		if client == nil {
			s.forwardRawPOST(writer, r, upstream, target, body, "", nil)
		} else {
			s.forwardPassthrough(writer, r, upstream, target, body, client)
		}
	}
	speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait("", protocol.EffectClass(effect), 0))
	p, ok := s.authenticate(r)
	session, scopeErr := s.scopeCallerID(p, r.Header.Get("X-Seigo-Session-Id"))
	if scopeErr != nil {
		session = "" // not the caller's session: forward without the cache
	}
	epoch, err := strconv.ParseUint(r.Header.Get("X-Seigo-Epoch"), 10, 64)
	// Caching is opt-in through a valid server-tracked checkpoint; no unscoped
	// responses or arbitrary caller epoch claims can seed the cache.
	if !ok || !p.Enforced || session == "" || err != nil || s.epochs.ValidateCall(r.Context(), session, epoch, r.Header.Get("X-Seigo-Branch-Id"), "") != nil {
		forward(w)
		return
	}
	mcpHeaders := make(http.Header)
	protocol.CopyMCPHeaders(mcpHeaders, r.Header)
	descriptor, _ := json.Marshal(struct {
		Method, URL, ContentType string
		Body                     []byte
		Headers                  map[string]string
		MCPHeaders               http.Header
		StripeAccount            []string
	}{r.Method, upstream, r.Header.Get("Content-Type"), body, target.Headers, mcpHeaders, r.Header.Values(headerStripeAccount)})
	hash := sha256.Sum256(descriptor)
	// T13: the key covers tenant, reader scope, tool/schema version (the
	// target's registered configuration), canonical request, the requested
	// observation version and the epoch.
	key := speculate.CacheKey{
		Principal: p.actor(), DescriptorHash: hex.EncodeToString(hash[:]), SessionID: session, Epoch: epoch,
		Tenant: s.tenantFromRequest(r), ReaderScope: p.actor(), ToolVersion: targetToolVersion(target),
		ObservationVersion: strings.TrimSpace(r.Header.Get(speculate.HeaderObservationVersion)),
	}
	if raw, hit := s.speculation.Get(key); hit {
		var cached speculativeResponse
		if json.Unmarshal(raw, &cached) == nil {
			if err := s.recordPassthroughIFCTaint(r, target); err != nil {
				writeJSON(w, 500, map[string]any{"error": "ifc_taint_persist_failed"})
				return
			}
			protocol.CopyMCPHeaders(w.Header(), cached.Headers)
			w.Header().Set("X-Seigo-Speculation-Cache", "hit")
			w.Header().Set("Content-Type", cached.ContentType)
			w.WriteHeader(cached.Status)
			_, _ = w.Write(cached.Body)
			return
		}
	}
	capture := &passthroughCapture{ResponseWriter: w, limit: 1 << 20}
	forward(capture)
	// A hit replays only the body, so a response with a warning is not cached.
	if w.Header().Get(headerMCPWarning) == "" && !capture.overflow && capture.status >= 200 && capture.status < 300 {
		headers := make(http.Header)
		protocol.CopyMCPHeaders(headers, w.Header())
		raw, _ := json.Marshal(speculativeResponse{Status: capture.status, ContentType: w.Header().Get("Content-Type"), Body: capture.body.Bytes(), Headers: headers})
		_ = s.speculation.Put(key, protocol.EffectClass(effect), raw)
	}
}

// forgetSessionReads drops the cached reads of the session that run writes in,
// up to the session's epoch, and refuses a read that is still on its way. The
// session's reads go to the target from then on, until its next epoch. The
// session may have advanced while the write was on its way, so its own epoch
// counts, not only that of the run. If that cannot be read, the session is not
// cached any more.
func (s *Server) forgetSessionReads(ctx context.Context, run store.RunRecord) {
	session := run.Inputs["_guard_session_id"]
	if session == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	cp, err := s.checkpoint(ctx, session)
	if err != nil {
		s.speculation.InvalidateSession(session)
		return
	}
	s.speculation.InvalidateEpoch(session, max(cp.ActiveEpoch, admission.RunEpoch(run)))
}

type passthroughCapture struct {
	http.ResponseWriter
	status   int
	body     bytes.Buffer
	limit    int
	overflow bool
}

func (c *passthroughCapture) WriteHeader(status int) {
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}
func (c *passthroughCapture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.WriteHeader(200)
	}
	if c.body.Len()+len(b) > c.limit {
		c.overflow = true
	} else if !c.overflow {
		_, _ = c.body.Write(b)
	}
	return c.ResponseWriter.Write(b)
}

// targetToolVersion is a digest of the target's registered configuration, so
// changing a tool's registration (URL, headers, effect rules) invalidates
// every cached observation for it (T13).
func targetToolVersion(target config.TargetConfig) string {
	b, _ := json.Marshal(target)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}
