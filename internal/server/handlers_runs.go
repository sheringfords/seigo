package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// listRunsLimit is how many runs GET /v1/runs returns at most.
const listRunsLimit = 100

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// Tenant-scoped: only runs of the operator's bound tenant, unless it is
	// a global operator. The database applies the tenant before the limit, so
	// another tenant's runs cannot take this one's places.
	var runs []store.RunRecord
	var err error
	if !principal.Enforced || s.isGlobalOperator(principal) {
		runs, err = s.store.ListRuns(r.Context(), listRunsLimit)
	} else {
		runs, err = s.store.ListTenantRuns(r.Context(), s.boundTenant(principal), listRunsLimit)
	}
	if err != nil {
		s.internalError(w, "list the runs", err, nil)
		return
	}
	redacted := make([]store.RunRecord, 0, len(runs))
	for _, run := range runs {
		if s.canAccessRun(principal, run) {
			redacted = append(redacted, redactRunRecord(run))
		}
	}
	cs := s.circuitStatus(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"runs":           redacted,
		"open_uncertain": cs.OpenUncertain,
		"circuit_open":   cs.Open,
	})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	id := r.PathValue("id")
	// Observational read-only lookup: never mutates or falsely crashes an active DISPATCHED run.
	run, err := s.engine.GetRunReadOnly(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "read the run", err, nil)
		return
	}
	if !s.canAccessRun(principal, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only inspect their own runs"})
		return
	}
	events, err := s.store.ListEvents(r.Context(), run.ID)
	if err != nil {
		s.internalError(w, "read the run", err, nil)
		return
	}
	if principal.Role == RoleAgent {
		if err := s.recordRunRead(r.Context(), principal, ifcSessionFrom(r, principal), *run); err != nil {
			s.withholdOutput(w, *run, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":    redactRunRecord(*run),
		"events": redactEvents(events),
	})
}

func (s *Server) handleApproveRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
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
		Actor         string `json:"actor"`
		ApprovalToken string `json:"approval_token"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
	}
	// Derive approver identity strictly from authenticated principal when auth is enabled.
	actor := principal.Principal
	if !principal.Enforced {
		actor = strings.TrimSpace(req.Actor)
		if actor == "" {
			actor = "api-operator"
		}
	}

	s.approveRun(w, r, id, principal, actor, req.ApprovalToken)
}

// approveRun approves one AWAITING_APPROVAL run. token is an optional
// signed approval token (see approval_token.go); without one a token is
// minted for actor and consumed here, so every approval is bound to
// (run, input hash, approver) and used once.
func (s *Server) approveRun(w http.ResponseWriter, r *http.Request, id string, principal authPrincipal, actor, token string) {
	// Visibility first: engine.GetRun recovers a stale run (a state change),
	// which a caller of another tenant must not be able to trigger.
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.GetRun(r.Context(), id)
	if err != nil {
		s.internalError(w, "approve the run", err, nil)
		return
	}
	if run.State != engine.StateAwaitingApproval {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("run %s is in state %s (not AWAITING_APPROVAL)", run.ID, run.State)})
		return
	}
	// Reject self-approval when authenticated principal matches run submitter.
	if submitter := run.Inputs["_seigo_submitter"]; principal.Enforced && submitter != "" && submitter == actor {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self_approval_forbidden: submitter cannot approve own run"})
		return
	}

	// If this is a proxied HTTP/MCP run, dispatch the stored request directly.
	targetName, isProxy, tampered := s.proxyRunTarget(*run)
	if tampered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run_metadata_rejected: run carries proxy routing metadata but was not created by the proxy", "run_id": run.ID})
		return
	}
	if !isProxy && !s.allowShell {
		// Refuse before a token is consumed.
		s.refuseShellAction(w, run)
		return
	}
	// A quarantined run, or one whose agent, parent run or saga is
	// quarantined, is refused before a token is consumed.
	if err := s.guards.CheckQuarantine(guard.RestoreFromRun(*run, run.ActionName, s.ownerID)); err != nil {
		writeGuardError(w, err)
		return
	}
	if isProxy {
		if g := s.grantGate(*run); g != nil {
			g.write(w, run.ID)
			return
		}
		if g := s.ruleGate(r.Context(), *run); g != nil {
			g.write(w, run.ID) // the run keeps waiting: the rule may be retired
			return
		}
	}
	// v0.8 B1: refuse an approval whose pinned semantic snapshot drifted,
	// before the one-shot token is consumed. The run stays awaiting
	// approval; the drift is recorded as a signed event.
	if err := s.checkSnapshot(r.Context(), *run); err != nil {
		if d, ok := asDrift(err); ok {
			s.recordSnapshotDrift(r.Context(), *run, "approval-gate", d)
			writeSnapshotDrift(w, *run, d)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "semantic_snapshot_unavailable", "run_id": run.ID})
		return
	}
	// A stored request or IFC context that no longer matches the admitted
	// input hash is not judged at all: the clearance below would be computed
	// from altered data.
	if isProxy {
		if err := verifyStoredRequest(s.cfg.Targets[targetName], *run); err != nil {
			s.kernel().Refuse(r.Context(), *run, actor, &admission.Refusal{Code: codeStoredRequestCorrupt, Detail: err.Error()})
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "run": redactRunRecord(*run)})
			return
		}
	}
	// Likewise a run whose IFC clearance is gone (its child scope was
	// retired, its submitter was tainted since admission).
	if isProxy {
		if g := s.ifcClearanceGate(r.Context(), *run, "approval-gate"); g != nil {
			g.write(w, run.ID)
			return
		}
	}
	approval := s.redeemApprovalToken(w, r, *run, actor, token)
	if approval == nil {
		return
	}
	if isProxy {
		res, status, dispatchErr := s.dispatchApprovedProxyRun(r.Context(), *run, approval, targetName, actor)
		var problem *capturedProblem
		if errors.As(dispatchErr, &problem) {
			problem.write(w)
			return
		}
		if dispatchErr != nil {
			payload := map[string]any{"error": dispatchErr.Error()}
			if res != nil {
				payload["run"] = redactRunRecord(*res)
			} else {
				payload["run"] = redactRunRecord(*run)
			}
			writeJSON(w, status, payload)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approved": true, "approved_by": actor, "run": redactRunRecord(*res)})
		return
	}

	// Otherwise it's a configured CLI shell Action, which executes on this
	// host (refused above unless --allow-shell-actions).
	// Strip internal _guard_* / _seigo_* keys
	// before calling engine.Run so the recomputed InputHash matches the original submission (H-5).
	cleanInputs := make(map[string]string, len(run.Inputs))
	for k, v := range run.Inputs {
		if strings.HasPrefix(k, "_guard_") || strings.HasPrefix(k, "_seigo_") {
			continue
		}
		cleanInputs[k] = v
	}
	if err := approval.Use(*run, actor); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "run_id": run.ID})
		return
	}
	res, err := s.engine.Run(r.Context(), engine.RunRequest{
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		Inputs:         cleanInputs,
		Approve:        true,
		Actor:          actor,
	})
	if err != nil {
		s.internalError(w, "approve the run", err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": true, "approved_by": actor, "run": redactRunRecord(res.Run)})
}

func (s *Server) handleReconcileRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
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
		Disposition string `json:"disposition"`
		Reason      string `json:"reason"`
		Actor       string `json:"actor"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	actor := principal.Principal
	if !principal.Enforced {
		actor = req.Actor
	}
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.Reconcile(r.Context(), engine.ReconcileRequest{
		RunID:       id,
		Disposition: req.Disposition,
		Reason:      req.Reason,
		Actor:       actor,
	})
	if err != nil {
		retryWhenQuiescent(w, err)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.runEpochs().Settle(r.Context(), *run)
	writeJSON(w, http.StatusOK, map[string]any{"run": redactRunRecord(*run)})
}

// retryWhenQuiescent says when a run that may still act can be settled.
func retryWhenQuiescent(w http.ResponseWriter, err error) {
	var nq *engine.NotQuiescentError
	if errors.As(err, &nq) {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(nq.Wait.Seconds()))))
	}
}

func (s *Server) handleProbeRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.GetRun(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "read the run", err, nil)
		return
	}
	var drv reconcile.Driver
	targetName, isProxy, tampered := s.proxyRunTarget(*run)
	if tampered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run_metadata_rejected: run carries proxy routing metadata but was not created by the proxy", "run_id": run.ID})
		return
	}
	if isProxy {
		drv, _ = s.driverForTarget(targetName)
	} else if !s.allowShell {
		// A CLI action's probe driver may run a shell command (cmd/git drivers).
		s.refuseShellAction(w, run)
		return
	}

	res, err := s.engine.AutoReconcileWithDriver(r.Context(), id, drv)
	if err != nil {
		retryWhenQuiescent(w, err)
		var status int
		switch {
		case errors.Is(err, engine.ErrProbeInconclusive):
			status = http.StatusBadGateway
		case errors.Is(err, engine.ErrNotReconcilable), errors.Is(err, engine.ErrNoReconcileDriver), errors.Is(err, engine.ErrNotQuiescent):
			status = http.StatusConflict
		default:
			s.internalError(w, "probe the run", err, map[string]any{"run_id": run.ID})
			return
		}
		payload := map[string]any{"error": err.Error()}
		if res != nil {
			payload["run"] = redactRunRecord(res.Run)
			payload["probe"] = res.Probe
		}
		writeJSON(w, status, payload)
		return
	}
	s.runEpochs().Settle(r.Context(), res.Run)
	writeJSON(w, http.StatusOK, map[string]any{"run": redactRunRecord(res.Run), "probe": res.Probe})
}

func (s *Server) handleProofRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if principal.Enforced {
		run, ok := s.loadVisibleRun(w, r, principal, id)
		if !ok {
			return
		}
		if principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only view proofs for their own runs"})
			return
		}
		if principal.Role == RoleAgent {
			if err := s.recordRunRead(r.Context(), principal, ifcSessionFrom(r, principal), *run); err != nil {
				s.withholdOutput(w, *run, err)
				return
			}
		}
	}
	bundle, err := s.engine.BuildProof(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "build the proof", err, nil)
		return
	}

	// v0.8 C2: ?merkle=<batch> adds signed Merkle epoch roots over the
	// event hashes; &inclusion_seq=<n> adds an O(log batch) proof for event n;
	// &verify=true verifies the bundle, the attestation against it and the
	// inclusion proof, and answers 409 {"valid": false} when any check fails.
	if q := r.URL.Query(); q.Has("merkle") {
		batch, berr := strconv.Atoi(q.Get("merkle"))
		if berr != nil || batch < 1 || batch > proof.MaxMerkleBatch || s.identity == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merkle must be a batch size in [1,4096]"})
			return
		}
		att, merr := proof.BuildMerkleAttestation(s.identity, *bundle, batch)
		if merr != nil {
			s.internalError(w, "build the proof", merr, nil)
			return
		}
		out := map[string]any{"bundle": bundle, "merkle": att}
		if q.Has("inclusion_seq") {
			seq, serr := strconv.Atoi(q.Get("inclusion_seq"))
			inc, ierr := proof.ProveEvent(*bundle, att, seq)
			if serr != nil || ierr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "inclusion_seq names no event"})
				return
			}
			out["inclusion"] = inc
		}
		if q.Get("verify") == "true" {
			vr, chain, verr := verifyMerkleExport(*bundle, att, out["inclusion"])
			if verr != nil {
				writeJSON(w, http.StatusConflict, map[string]any{"valid": false, "error": verr.Error()})
				return
			}
			out["valid"], out["verification"], out["merkle_verification"] = true, vr, chain
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	if r.URL.Query().Get("verify") == "true" {
		vr, verr := proof.VerifyBundle(*bundle)
		if verr != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"valid": false, "error": verr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "verification": vr, "bundle": bundle})
		return
	}

	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "markdown", "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(proof.FormatMarkdown(*bundle)))
	case "terminal":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(proof.FormatTerminal(*bundle)))
	default:
		writeJSON(w, http.StatusOK, bundle)
	}
}

// verifyMerkleExport verifies a bundle, its Merkle attestation and, when
// inclusion is a proof.EventInclusion, that inclusion proof against the
// attestation's signed epoch root.
func verifyMerkleExport(b proof.Bundle, att proof.MerkleAttestation, inclusion any) (*proof.VerifyResult, proof.EpochChain, error) {
	vr, err := proof.VerifyBundle(b)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	chain, err := proof.VerifyMerkleAttestation(b, att)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	inc, ok := inclusion.(proof.EventInclusion)
	if !ok {
		return vr, chain, nil
	}
	pub, err := proof.ParsePublicKeyPEM(b.PublicKeyPEM)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	for _, er := range att.Roots {
		if er.Epoch == inc.Epoch {
			return vr, chain, proof.VerifyEventInclusion(b.Run.RunID, er, inc, pub)
		}
	}
	return nil, proof.EpochChain{}, fmt.Errorf("event #%d is in no attested epoch", inc.Seq)
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// Tenant-scoped stream: events of runs the operator may not access are
	// skipped. Each event names its run's tenant, so a stream keeps no state
	// about the runs it has seen.
	canSee := func(se store.StoredEvent) bool {
		return s.canAccessRun(principal, store.RunRecord{TenantID: se.TenantID})
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	cursor, err := s.store.LatestEventID(r.Context())
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	const sseBatch, ssePoll = 100, 300 * time.Millisecond
	wait := ssePoll
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopping:
			return
		case <-s.after(wait):
			events, err := s.store.ListEventsSince(r.Context(), cursor, sseBatch)
			if err != nil {
				errPayload, _ := json.Marshal(map[string]any{"error": s.hideError("read the events", err), "cursor": cursor})
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", errPayload)
				flusher.Flush()
				return
			}
			// A full batch may have more behind it: read on without waiting.
			wait = ssePoll
			if len(events) == sseBatch {
				wait = 0
			}
			for _, se := range events {
				cursor = se.ID
				if !canSee(se) {
					continue
				}
				se.Event.ActionName = proof.RedactTextSecrets(se.Event.ActionName)
				se.Event.Summary = proof.RedactTextSecrets(se.Event.Summary)
				if len(se.Event.Details) > 0 {
					if m, ok := proof.RedactAny(se.Event.Details).(map[string]any); ok {
						se.Event.Details = m
					}
				}
				b, _ := json.Marshal(se)
				_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", se.ID, b)
			}
			if len(events) > 0 {
				flusher.Flush()
			}
		}
	}
}
