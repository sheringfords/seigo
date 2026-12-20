package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/lease"
)

type guardContext struct {
	agentID     string
	parentRunID string
	txID        string
	resourceKey string
	fencingTok  *concurrency.FenceToken
}

// enforceIdentityAndEpochGuards enforces Airlock quarantine and Checkpoint Epoch continuity
// BEFORE creating or replaying any run.
func (s *Server) enforceIdentityAndEpochGuards(
	w http.ResponseWriter,
	r *http.Request,
	principal authPrincipal,
) (*guardContext, bool) {
	agentID := strings.TrimSpace(r.Header.Get("X-Seigo-Agent-Id"))
	if agentID == "" {
		agentID = principal.Principal
	}
	parentRunID := strings.TrimSpace(r.Header.Get("X-Seigo-Parent-Run-Id"))
	txID := strings.TrimSpace(r.Header.Get("X-Seigo-Tx-Id"))
	resourceKey := strings.TrimSpace(r.Header.Get("X-Seigo-Resource-Key"))

	// 1. Airlock: Surgical Swarm Blast-Radius Containment.
	if err := s.airlock.CheckAllowed(agentID, parentRunID, txID); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":  "quarantined",
			"detail": err.Error(),
		})
		return nil, false
	}

	// 2. Checkpoint Epoch Continuity Safety.
	sessionID := strings.TrimSpace(r.Header.Get("X-Seigo-Session-Id"))
	if sessionID != "" {
		epochStr := strings.TrimSpace(r.Header.Get("X-Seigo-Epoch"))
		callEpoch, err := strconv.ParseUint(epochStr, 10, 64)
		if err != nil || callEpoch == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":  "invalid_epoch_header",
				"detail": "X-Seigo-Epoch must be a positive integer when X-Seigo-Session-Id is set",
			})
			return nil, false
		}
		branchID := strings.TrimSpace(r.Header.Get("X-Seigo-Branch-Id"))
		approvalID := strings.TrimSpace(r.Header.Get("X-Seigo-Approval-Id"))
		if err := s.epochs.ValidateCall(sessionID, callEpoch, branchID, approvalID); err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":  "stale_epoch_replay",
				"detail": err.Error(),
			})
			return nil, false
		}
	}

	return &guardContext{
		agentID:     agentID,
		parentRunID: parentRunID,
		txID:        txID,
		resourceKey: resourceKey,
	}, true
}

// enforceExecutionGuards enforces Capability Leases and Resource-Keyed Concurrency Fencing
// immediately before claiming dispatch and executing an external side effect.
func (s *Server) enforceExecutionGuards(
	w http.ResponseWriter,
	r *http.Request,
	gc *guardContext,
	actionName string,
	defaultResource string,
	params map[string]any,
) bool {
	if gc == nil {
		return true
	}

	// 3. Monotonic Capability Leases.
	rawLease := strings.TrimSpace(r.Header.Get("X-Seigo-Lease"))
	if rawLease != "" {
		l, err := parseLeaseHeader(rawLease)
		if err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":  "lease_denied",
				"detail": fmt.Sprintf("invalid X-Seigo-Lease: %v", err),
			})
			return false
		}
		resForLease := gc.resourceKey
		if resForLease == "" {
			resForLease = defaultResource
		}
		amount := extractNumericAmount(params)
		if err := s.leases.AuthorizeAndConsume(&l, actionName, resForLease, amount); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":  "lease_denied",
				"detail": err.Error(),
			})
			return false
		}
	}

	// 4. Resource-Keyed Concurrency Control (Fencing).
	if gc.resourceKey != "" {
		var expectedVersion uint64
		if expStr := strings.TrimSpace(r.Header.Get("X-Seigo-Expected-Version")); expStr != "" {
			v, err := strconv.ParseUint(expStr, 10, 64)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error":  "invalid_expected_version",
					"detail": "X-Seigo-Expected-Version must be a non-negative integer",
				})
				return false
			}
			expectedVersion = v
		}
		ttl := 30 * time.Second
		if ttlStr := strings.TrimSpace(r.Header.Get("X-Seigo-Lock-TTL-Ms")); ttlStr != "" {
			ms, err := strconv.Atoi(ttlStr)
			if err != nil || ms <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"error":  "invalid_lock_ttl",
					"detail": "X-Seigo-Lock-TTL-Ms must be a positive integer",
				})
				return false
			}
			ttl = time.Duration(ms) * time.Millisecond
		}
		holderRun := newRunID()
		agent := gc.agentID
		if agent == "" {
			agent = s.ownerID
		}
		tok, err := s.concurrency.Acquire(gc.resourceKey, holderRun, agent, expectedVersion, ttl)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":  "resource_conflict",
				"detail": err.Error(),
			})
			return false
		}
		gc.fencingTok = &tok
	}

	return true
}

func (s *Server) recordGuardProvenance(gc *guardContext, runID, _ string) {
	if gc == nil {
		return
	}
	if gc.agentID != "" || gc.parentRunID != "" || gc.txID != "" {
		_ = s.airlock.RecordProvenance(runID, gc.agentID, gc.parentRunID, gc.txID)
	}
}

func (s *Server) finalizeFencing(gc *guardContext, succeeded bool, failedCleanly bool) {
	if gc == nil || gc.fencingTok == nil {
		return
	}
	if succeeded {
		_, _ = s.concurrency.Commit(*gc.fencingTok)
	} else if failedCleanly {
		s.concurrency.Abort(*gc.fencingTok)
	}
}

func parseLeaseHeader(raw string) (lease.Lease, error) {
	var l lease.Lease
	if strings.HasPrefix(raw, "{") {
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			return lease.Lease{}, err
		}
		return l, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			return lease.Lease{}, err
		}
	}
	if err := json.Unmarshal(decoded, &l); err != nil {
		return lease.Lease{}, err
	}
	return l, nil
}

func extractNumericAmount(params map[string]any) float64 {
	if params == nil {
		return 0
	}
	v, ok := params["amount"]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(n, 64)
		return f
	default:
		return 0
	}
}

// --- Additional Control Plane Endpoints for v0.6 Primitives ---

func (s *Server) handleTxCommit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	if err := s.txCoord.CommitTx(r.PathValue("id")); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"committed_tx": r.PathValue("id")})
}

func (s *Server) handleLeaseIssue(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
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
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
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
		ExpiresAt:      time.Now().UTC().Add(ttl).Format(time.RFC3339Nano),
	}
	var (
		issued *lease.Lease
		err    error
	)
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
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	id := r.PathValue("id")
	s.leases.Revoke(id)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (s *Server) handleEpochStart(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	st, err := s.epochs.StartSession(req.SessionID)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleEpochRollback(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
		ToEpoch   uint64 `json:"to_epoch"`
		NewBranch string `json:"new_branch"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	if req.ToEpoch == 0 {
		req.ToEpoch = 1
	}
	st, err := s.epochs.RollbackAndFork(req.SessionID, req.ToEpoch, req.NewBranch)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleConcurrencyStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireRole(w, r, RoleOperator); !ok {
		return
	}
	key := r.PathValue("key")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource_key": key,
		"version":      s.concurrency.Version(key),
	})
}
