package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/store"
)

type guardContext struct {
	req        guard.Request
	fencingTok *concurrency.FenceToken
	effect     config.EffectClass
	// refundLease returns the call that the capability lease was charged, if
	// nothing is dispatched for it. It may be nil.
	refundLease func() error
}

// effectForRun resolves the RFC-002 effect class of a persisted proxy run. A
// REST run on a read_only target only exists because the request matched no
// read_only_routes entry, so it carries the unspecified (durable) semantics.
func effectForRun(target config.TargetConfig, inputs map[string]string) config.EffectClass {
	tool := ""
	if inputs["_seigo_is_mcp"] == "true" {
		tool = inputs["tool"]
	}
	c := target.EffectFor(tool)
	if tool == "" && c == config.EffectReadOnly {
		return config.EffectUnspecified
	}
	return c
}

// retentionForRun is the declared dedupe retention for a persisted proxy run.
func retentionForRun(target config.TargetConfig, inputs map[string]string) time.Duration {
	tool := ""
	if inputs["_seigo_is_mcp"] == "true" {
		tool = inputs["tool"]
	}
	return target.DedupeRetentionFor(tool)
}

// evaluateTargetPolicy evaluates target policy and enforces the RFC-002 rule that
// pivot effects always require approval (auto_approve_if can never waive it).
// The effect class does not stand in for a policy: what the policy refuses is
// refused, and not held.
// The optional risk classifier is asked last and can only make it stricter.
func (s *Server) evaluateTargetPolicy(ctx context.Context, run store.RunRecord, scope string, target config.TargetConfig, effect config.EffectClass, operation string, params map[string]any) (policy.Result, error) {
	force := config.RulesFor(effect).ForceApproval
	res, err := policy.EvaluateAt(ctx, s.now(), s.store, scope, target.Policy, params, target.RequireApproval)
	if err == nil && force && res.Decision == policy.DecisionAllow {
		res.Decision = policy.DecisionRequireApproval
		res.Reason = fmt.Sprintf("effect class %s always requires approval", effect)
	}
	if err != nil {
		return res, err
	}
	transport, name, _ := strings.Cut(strings.TrimSuffix(scope, ":*"), ":")
	return guard.DecideRisk(ctx, s.cfg, s.store, s.identity, run, s.now(), guard.RiskRequest{Transport: strings.TrimSuffix(transport, "-http"), Target: name,
		Operation: operation, Effect: string(effect), Arguments: params}, res)
}

func restOperation(method, path, query string) string {
	if query != "" {
		path += "?" + query
	}
	return method + " " + path
}

// retryOperation describes the operation of a stored run.
func retryOperation(inputs map[string]string) string {
	if inputs["_seigo_is_mcp"] == "true" {
		return inputs["tool"]
	}
	query := ""
	if u, err := url.Parse(inputs["_http_url"]); err == nil {
		query = u.RawQuery
	}
	return restOperation(inputs["_http_method"], inputs["_http_path"], query)
}

func (s *Server) buildGuardRequest(r *http.Request, principal authPrincipal, actionName, defaultResource string) (guard.Request, error) {
	// C2: When Bearer auth is enforced, derive agent identity strictly from the
	// authenticated principal (never trust caller-supplied X-Seigo-Agent-Id).
	var agentID string
	if principal.Enforced {
		agentID = principal.Principal
	} else {
		agentID = strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
		if agentID == "" {
			agentID = principal.Principal
		}
	}

	transport := "http"
	if strings.HasPrefix(actionName, "mcp:") {
		transport = "mcp"
	}
	// Sessions and sagas are per tenant: a caller's IDs resolve inside its
	// authenticated tenant.
	txID, err := s.scopeCallerID(principal, r.Header.Get("X-Seigo-Tx-Id"))
	if err != nil {
		return guard.Request{}, fmt.Errorf("%w: X-Seigo-Tx-Id: %v", guard.ErrInvalidGuardInput, err)
	}
	sessionID, err := s.scopeCallerID(principal, r.Header.Get("X-Seigo-Session-Id"))
	if err != nil {
		return guard.Request{}, fmt.Errorf("%w: X-Seigo-Session-Id: %v", guard.ErrInvalidGuardInput, err)
	}
	// Lineage stays inside a tenant: a quarantine follows it.
	parentRunID := strings.TrimSpace(r.Header.Get("X-Seigo-Parent-Run-Id"))
	if parentRunID != "" && principal.Enforced && s.store != nil {
		parent, err := s.store.GetRunByID(r.Context(), parentRunID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return guard.Request{}, fmt.Errorf("X-Seigo-Parent-Run-Id: %w", err)
		}
		if err == nil && !s.canAccessRun(principal, *parent) {
			return guard.Request{}, fmt.Errorf("%w: X-Seigo-Parent-Run-Id: the run belongs to another tenant", guard.ErrInvalidGuardInput)
		}
	}
	resourceKey, err := s.callerResourceKey(principal, r.Header.Get("X-Seigo-Resource-Key"))
	if err != nil {
		return guard.Request{}, fmt.Errorf("%w: X-Seigo-Resource-Key: %v", guard.ErrInvalidGuardInput, err)
	}
	// A lease is spent by its own tenant. One that cannot be read is refused
	// where it is charged.
	rawLease := strings.TrimSpace(r.Header.Get("X-Seigo-Lease"))
	if rawLease != "" {
		if l, err := guard.ParseLease(rawLease); err == nil && !s.canAccessScopedID(principal, l.ID) {
			return guard.Request{}, fmt.Errorf("%w: the lease belongs to another tenant", guard.ErrLeaseDenied)
		}
	}
	req := guard.Request{
		AgentID:         agentID,
		ParentRunID:     parentRunID,
		TxID:            txID,
		SessionID:       sessionID,
		BranchID:        strings.TrimSpace(r.Header.Get("X-Seigo-Branch-Id")),
		ApprovalID:      strings.TrimSpace(r.Header.Get("X-Seigo-Approval-Id")),
		RawLease:        rawLease,
		ResourceKey:     resourceKey,
		Tenant:          s.boundTenant(principal),
		ActionName:      actionName,
		DefaultResource: defaultResource,
		OwnerID:         s.ownerID,
		Method:          r.Method,
		Transport:       transport,
		WorkloadID:      deriveWorkloadID(r, principal, s.auth.Enabled(), MTLSOptions{AllowCNOnly: s.allowCNOnly}),
	}

	if req.SessionID != "" {
		epochStr := strings.TrimSpace(r.Header.Get("X-Seigo-Epoch"))
		callEpoch, err := strconv.ParseUint(epochStr, 10, 64)
		if err != nil || callEpoch == 0 {
			return req, fmt.Errorf("%w: X-Seigo-Epoch must be a positive integer when X-Seigo-Session-Id is set", guard.ErrInvalidGuardInput)
		}
		req.Epoch = callEpoch
	}
	if expStr := strings.TrimSpace(r.Header.Get("X-Seigo-Expected-Version")); expStr != "" {
		v, err := strconv.ParseUint(expStr, 10, 64)
		if err != nil {
			return req, fmt.Errorf("%w: X-Seigo-Expected-Version must be a non-negative integer", guard.ErrInvalidGuardInput)
		}
		req.ExpectedVersion = v
	}
	if ttlStr := strings.TrimSpace(r.Header.Get("X-Seigo-Lock-TTL-Ms")); ttlStr != "" {
		ms, err := strconv.Atoi(ttlStr)
		if err != nil || ms <= 0 {
			return req, fmt.Errorf("%w: X-Seigo-Lock-TTL-Ms must be a positive integer", guard.ErrInvalidGuardInput)
		}
		req.LockTTL = time.Duration(ms) * time.Millisecond
	}
	return req, nil
}

func writeGuardError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, guard.ErrQuarantined):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "quarantined", "detail": err.Error()})
	case errors.Is(err, guard.ErrLeaseDenied):
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "lease_denied", "detail": err.Error()})
	case errors.Is(err, guard.ErrEpochRejected):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "stale_epoch_replay", "detail": err.Error()})
	case errors.Is(err, guard.ErrResourceConflict):
		writeJSON(w, http.StatusConflict, map[string]any{"error": "resource_conflict", "detail": err.Error()})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_guard_input", "detail": err.Error()})
	}
}

func (s *Server) guardPolicyForTarget(target config.TargetConfig, effect config.EffectClass) config.GuardPolicy {
	var global *config.GuardPolicy
	if s.cfg != nil {
		global = s.cfg.Guards
	}
	return guard.ApplyEffect(guard.MergePolicy(global, target.Guards), effect)
}

// enforceIdentityAndEpochGuards enforces Airlock quarantine and Checkpoint Epoch continuity
// BEFORE creating or replaying any run.
func (s *Server) enforceIdentityAndEpochGuards(
	w http.ResponseWriter,
	r *http.Request,
	principal authPrincipal,
	target config.TargetConfig,
	actionName, defaultResource string,
	effect config.EffectClass,
) (*guardContext, bool) {
	req, err := s.buildGuardRequest(r, principal, actionName, defaultResource)
	if err != nil {
		writeGuardError(w, err)
		return nil, false
	}
	gp := s.guardPolicyForTarget(target, effect)
	if err := s.guards.CheckIdentityAndEpoch(req, gp); err != nil {
		writeGuardError(w, err)
		return nil, false
	}
	return &guardContext{req: req, effect: effect}, true
}

// enforceExecutionGuards enforces Resource-Keyed Concurrency Fencing and Capability Leases
// immediately before claiming dispatch and executing an external side effect.
// Returns the error (after writing the HTTP response) so callers can distinguish
// transient resource conflicts (keep run PENDING for retry) from permanent denials.
func (s *Server) enforceExecutionGuards(
	w http.ResponseWriter,
	gc *guardContext,
	target config.TargetConfig,
	params map[string]any,
) error {
	if gc == nil {
		return nil
	}
	gc.req.MinLockTTL = targetTimeout(target) + 30*time.Second
	gp := s.guardPolicyForTarget(target, gc.effect)
	tok, refund, err := s.guards.CheckExecutionWithRefund(gc.req, gp, params)
	if err != nil {
		writeGuardError(w, err)
		return err
	}
	gc.fencingTok, gc.refundLease = tok, refund
	return nil
}

func (s *Server) recordGuardProvenance(gc *guardContext, runID string) {
	if gc == nil {
		return
	}
	_ = s.guards.RecordProvenance(runID, gc.req)
}

func (s *Server) finalizeFencing(gc *guardContext, succeeded bool, failedCleanly bool) error {
	if gc == nil || gc.fencingTok == nil {
		return nil
	}
	if succeeded {
		return s.guards.CommitFence(gc.fencingTok)
	}
	if failedCleanly {
		return s.guards.AbortFence(gc.fencingTok)
	}
	// On UNCERTAIN (succeeded=false, failedCleanly=false), keep the fencing lock held
	// until TTL/reconciliation so concurrent conflicting writes cannot slip through.
	return nil
}

// --- Additional Control Plane Endpoints for v0.6 Primitives ---

func (s *Server) handleTxCommit(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	if err := s.txCoord.CommitTx(saga.TxID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"committed_tx": r.PathValue("id")})
}

// handleLeaseIssue issues a lease of the operator's tenant. The tenant is part
// of the signed lease ID. A lease attenuated from another belongs to its
// parent's tenant.
func (s *Server) handleLeaseIssue(w http.ResponseWriter, r *http.Request) {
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
		ParentLease    *lease.Lease `json:"parent_lease,omitempty"`
		AllowedActions []string     `json:"allowed_actions"`
		ResourcePrefix string       `json:"resource_prefix"`
		MaxCalls       int          `json:"max_calls"`
		MaxAmount      float64      `json:"max_amount"`
		TTLSeconds     int          `json:"ttl_seconds"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	spec := lease.Lease{
		AllowedActions: req.AllowedActions,
		ResourcePrefix: req.ResourcePrefix,
		MaxCalls:       req.MaxCalls,
		MaxAmount:      req.MaxAmount,
		ExpiresAt:      s.now().Add(ttl).Format(time.RFC3339Nano),
	}
	var issued *lease.Lease
	tenant := s.boundTenant(principal)
	if req.ParentLease != nil {
		parentTenant, _, ok := splitScopedID(req.ParentLease.ID)
		if !ok || !s.canAccessScopedID(principal, req.ParentLease.ID) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": "the parent lease belongs to another tenant"})
			return
		}
		tenant = parentTenant
	}
	spec.ID = scopeTenantID(tenant, lease.NewID())
	if req.ParentLease != nil {
		issued, err = s.leases.Attenuate(req.ParentLease, spec)
	} else {
		issued, err = s.leases.Issue(spec)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, issued)
}

func (s *Server) handleLeaseRevoke(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id, ok := s.scopedID(w, principal, r.PathValue("id"))
	if !ok {
		return
	}
	if err := s.leases.Revoke(id); err != nil {
		s.internalError(w, "revoke the lease", err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": s.unscopeForCaller(principal, id)})
}

func (s *Server) handleEpochStart(w http.ResponseWriter, r *http.Request) {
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
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	session, ok := s.scopedID(w, principal, req.SessionID)
	if !ok {
		return
	}
	st, err := s.epochs.StartSession(session)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	// v0.8 B2: the abandonment ledger follows the checkpoint tracker. A lost
	// update is caught up lazily at the next admission.
	_ = s.abandon.EnsureCurrent(r.Context(), session, st.Epoch)
	st.SessionID = s.unscopeForCaller(principal, st.SessionID)
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleEpochAdvance(w http.ResponseWriter, r *http.Request) {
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
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	session, ok := s.scopedID(w, principal, req.SessionID)
	if !ok {
		return
	}
	release, ok := s.lockCheckpoint(w, r, session)
	if !ok {
		return
	}
	defer release()
	cp, err := s.epochs.Advance(session)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.speculation.InvalidateEpoch(session, cp.ParentEpoch)
	if l, lErr := s.abandon.Ledger(r.Context(), session); lErr == nil && l.Current != 0 && l.Current < cp.Epoch {
		_ = s.abandon.Advance(r.Context(), session, l.Current, cp.Epoch)
	}
	cp.SessionID = s.unscopeForCaller(principal, cp.SessionID)
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleEpochRecordApproval(w http.ResponseWriter, r *http.Request) {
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
		SessionID  string `json:"session_id"`
		ApprovalID string `json:"approval_id"`
		Epoch      uint64 `json:"epoch"`
		BranchID   string `json:"branch_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	session, ok := s.scopedID(w, principal, req.SessionID)
	if !ok {
		return
	}
	if err := s.recordEpochApproval(r.Context(), session, req.ApprovalID, req.Epoch); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, epoch.ErrNotCurrentEpoch) || errors.Is(err, epoch.ErrApprovalUnusable) || errors.Is(err, errUnknownCheckpointSession) {
			status = http.StatusConflict
		}
		if status == http.StatusInternalServerError {
			s.internalError(w, "record the epoch approval", err, nil)
			return
		}
		writeJSON(w, status, map[string]any{"error": err.Error()})
		return
	}
	if err := s.epochs.RecordApproval(session, req.ApprovalID, req.Epoch, req.BranchID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"recorded": req.ApprovalID})
}

func (s *Server) handleEpochRollback(w http.ResponseWriter, r *http.Request) {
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
		SessionID string `json:"session_id"`
		ToEpoch   uint64 `json:"to_epoch"`
		NewBranch string `json:"new_branch"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	session, ok := s.scopedID(w, principal, req.SessionID)
	if !ok {
		return
	}
	if req.ToEpoch == 0 {
		req.ToEpoch = 1
	}
	release, ok := s.lockCheckpoint(w, r, session)
	if !ok {
		return
	}
	defer release()
	old, err := s.checkpoint(r.Context(), session)
	if err != nil || req.ToEpoch > old.MaxEpoch {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "invalid rollback checkpoint"})
		return
	}
	if br := strings.TrimSpace(req.NewBranch); br != "" && (br == old.ActiveBranch || old.RolledBack[br]) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("cannot reuse active or previously rolled-back branch %q; choose a fresh branch name", br)})
		return
	}
	rollbackKey, pending, err := s.prepareMemoryRollback(r.Context(), session, req.ToEpoch)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "invalid rollback checkpoint"})
		return
	}
	// v0.8 B2 (T12): abandon the active epoch in the ledger before the
	// tracker forks. Pending intents of the abandoned epoch are cancelled
	// and can never be admitted to egress; their runs are failed below (or
	// by the maintenance sweep after a crash).
	actor := principal.Principal
	if actor == "" {
		actor = "operator"
	}
	if err := s.abandonEpoch(r.Context(), actor, session, old.ActiveEpoch, old.MaxEpoch+1,
		fmt.Sprintf("%s@%d", session, req.ToEpoch), "checkpoint rollback"); err != nil {
		_ = s.clearMemoryRollback(r.Context(), rollbackKey)
		s.internalError(w, "abandon the epoch", err, nil)
		return
	}
	st, err := s.epochs.RollbackAndFork(session, req.ToEpoch, req.NewBranch)
	if err != nil {
		_ = s.clearMemoryRollback(r.Context(), rollbackKey)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.speculation.InvalidateEpoch(session, st.Epoch-1)
	if err := s.memory.RollbackEpoch(r.Context(), memoryTenantOf(pending.SessionID), pending.SessionID, pending.BranchID, pending.FromEpoch); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "checkpoint rolled back; memory recovery pending"})
		return
	}
	_ = s.clearMemoryRollback(r.Context(), rollbackKey)
	if err := s.failCancelledIntents(r.Context(), session); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "checkpoint rolled back; cancelled runs will be failed by the maintenance sweep"})
		return
	}
	st.SessionID = s.unscopeForCaller(principal, st.SessionID)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleConcurrencyStatus(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// The lock of a pivot is the server's own, but an operator may read its version.
	key, err := s.callerResourceKey(principal, r.PathValue("key"))
	if errors.Is(err, errReservedKey) && strings.HasPrefix(r.PathValue("key"), guard.PivotLockPrefix) {
		key, err = r.PathValue("key"), nil
	}
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource_key": key,
		"version":      s.concurrency.Version(guard.LockKey(s.boundTenant(principal), key)),
	})
}
