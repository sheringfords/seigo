package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Epoch binding, abandonment and per-resource frontiers (Phase B item 2).
//
//   - A run admitted under a checkpoint session records the server-validated
//     epoch and branch (_seigo_epoch, _seigo_epoch_branch) and the signed
//     admitted event carries them.
//   - Each such run is registered as an intent in the session's abandonment
//     ledger (epoch.Coordinator). Rolling the session back abandons the old
//     epoch: pending intents are cancelled, their runs fail, and an
//     abandoned intent can never be admitted to egress.
//   - A run that names a resource (X-Seigo-Resource-Key) claims the
//     resource's frontier at its epoch immediately before dispatch. A run
//     whose epoch is older than the frontier is refused with 409
//     stale-resource-frontier: an effect planned in an older epoch is never
//     applied after a newer epoch's effect on the same resource.
//
// A frontier is scoped to (tenant, session, resource): epochs of different
// sessions are not comparable, so a session never fences an unrelated one.
// Agents that must be ordered on one resource share one checkpoint session.
//
// An approval named by the call (X-Seigo-Approval-Id) is bound to its epoch
// and consumed by the first intent admitted to egress with it.

const (
	problemTypeQuarantined           = "https://seigo.dev/problems/quarantined"
	problemTypeEpochAbandoned        = "https://seigo.dev/problems/epoch-abandoned"
	problemTypeStaleResourceFrontier = "https://seigo.dev/problems/stale-resource-frontier"
	problemTypeEpochApproval         = "https://seigo.dev/problems/epoch-approval-unusable"
	// EventEpochAbandoned records a run refused because its epoch was abandoned.
	EventEpochAbandoned = "epoch_abandoned"
	// EventStaleResourceFrontier records a run refused by a resource frontier.
	EventStaleResourceFrontier = "stale_resource_frontier"
)

// gateError is a refusal by the pre-dispatch gate.
type gateError struct {
	status      int
	problemType string
	title       string
	code        string
	detail      string
	extras      map[string]any
}

func (g *gateError) Error() string { return g.code + ": " + g.detail }

func (g *gateError) write(w http.ResponseWriter, runID string) {
	extras := map[string]any{"error": g.code, "run_id": runID}
	for k, v := range g.extras {
		extras[k] = v
	}
	if g.problemType == "" {
		writeJSON(w, g.status, extras)
		return
	}
	writeProblem(w, g.status, g.problemType, g.title, g.detail, extras)
}

func runEpoch(run store.RunRecord) uint64 {
	v, err := strconv.ParseUint(run.Inputs["_seigo_epoch"], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// bindRunEpoch records the authoritative epoch and branch of a run admitted
// under a checkpoint session. Called before the run row is written.
func (s *Server) bindRunEpoch(ctx context.Context, inputs map[string]string, gc *guardContext) error {
	if gc == nil || gc.req.SessionID == "" || gc.req.Epoch == 0 {
		return nil
	}
	st, err := s.checkpoint(ctx, gc.req.SessionID)
	if err != nil {
		return err
	}
	if st.ActiveEpoch != gc.req.Epoch {
		return fmt.Errorf("%w: epoch %d is not the session's active epoch %d", epoch.ErrNotCurrentEpoch, gc.req.Epoch, st.ActiveEpoch)
	}
	inputs["_seigo_epoch"] = strconv.FormatUint(gc.req.Epoch, 10)
	inputs["_seigo_epoch_branch"] = st.ActiveBranch
	return nil
}

// syncLedger creates or catches up the session's abandonment ledger to ep,
// which the caller has verified against the checkpoint tracker (the epoch
// authority). A ledger that lags (an advance whose ledger update was lost)
// catches up; a ledger ahead of ep (the epoch is being abandoned) is left
// alone and refuses the operation that follows.
func (s *Server) syncLedger(ctx context.Context, session string, ep uint64) error {
	if err := s.abandon.EnsureCurrent(ctx, session, ep); err != nil {
		return err
	}
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	if l.Current < ep {
		if err := s.abandon.Advance(ctx, session, l.Current, ep); err != nil && !errors.Is(err, epoch.ErrNotCurrentEpoch) {
			return err
		}
	}
	return nil
}

// recordEpochApproval records an approval in the ledger. The approval must
// be issued in the session's current epoch. Recording the same unused
// approval again is a no-op.
func (s *Server) recordEpochApproval(ctx context.Context, session, approvalID string, ep uint64) error {
	st, err := s.checkpoint(ctx, session)
	if err != nil {
		return err
	}
	if ep == 0 || st.ActiveEpoch != ep {
		return fmt.Errorf("%w: epoch %d (active %d)", epoch.ErrNotCurrentEpoch, ep, st.ActiveEpoch)
	}
	if err := s.syncLedger(ctx, session, ep); err != nil {
		return err
	}
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	if a, ok := l.Approvals[approvalID]; ok {
		if a.Epoch == ep && !a.Consumed && !a.Invalidated {
			return nil
		}
		return epoch.ErrApprovalUnusable
	}
	return s.abandon.RecordApproval(ctx, session, approvalID, ep)
}

// settleIntent records in the ledger that a run's outcome is known, so a
// later abandonment does not report it as outstanding. Losing the update is
// harmless: the maintenance sweep repeats it.
func (s *Server) settleIntent(ctx context.Context, run store.RunRecord) {
	session := run.Inputs["_guard_session_id"]
	if session == "" || runEpoch(run) == 0 || !intentResolved(run.State) {
		return
	}
	_ = s.abandon.Settle(ctx, session, run.ID)
}

func intentResolved(state string) bool {
	switch state {
	case store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled:
		return true
	}
	return false
}

// registerRunIntent registers an admitted run in the session's
// abandonment ledger. It fails when the epoch is no longer current.
func (s *Server) registerRunIntent(ctx context.Context, run store.RunRecord) error {
	session, ep := run.Inputs["_guard_session_id"], runEpoch(run)
	if session == "" || ep == 0 {
		return nil
	}
	if err := s.syncLedger(ctx, session, ep); err != nil { // bindRunEpoch verified ep
		return err
	}
	return s.abandon.RegisterIntent(ctx, session, run.ID, ep, run.Inputs["_guard_approval_id"])
}

// epochGate refuses a run whose admitting epoch was superseded or abandoned,
// whose resource frontier is newer, or whose epoch approval is unusable. The
// frontier claim comes last, so a refused run never becomes the frontier's
// recorded owner:
//
//  1. read the frontier and refuse a stale run;
//  2. admit the intent to egress, which consumes the epoch approval;
//  3. claim the frontier. If that fails (a newer epoch claimed it since step
//     1, or storage failed), nothing was sent, so step 2 is undone and the
//     approval stays usable.
func (s *Server) epochGate(ctx context.Context, run store.RunRecord) *gateError {
	session, ep := run.Inputs["_guard_session_id"], runEpoch(run)
	if session == "" || ep == 0 {
		return nil
	}
	abandoned := func(why string) *gateError {
		_, _ = s.store.AppendEvent(ctx, s.identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: EventEpochAbandoned, TimestampUTC: s.nowUTC(), Actor: "epoch-gate",
			Summary: "epoch " + strconv.FormatUint(ep, 10) + " of session " + session + " " + why + "; not dispatched",
			Details: map[string]any{"session": session, "epoch": ep, "branch": run.Inputs["_seigo_epoch_branch"]},
		})
		return &gateError{status: http.StatusConflict, problemType: problemTypeEpochAbandoned, title: "Epoch Abandoned",
			code: "epoch_abandoned", detail: "the run's admitting epoch " + why}
	}
	st, err := s.checkpoint(ctx, session)
	if err != nil {
		return &gateError{status: http.StatusInternalServerError, code: "epoch_state_unavailable", detail: err.Error()}
	}
	if st.SupersededEpoch[ep] || st.RolledBack[run.Inputs["_seigo_epoch_branch"]] {
		return abandoned("was rolled back")
	}
	if g := s.frontierGate(ctx, run, false); g != nil {
		return g
	}
	admitted := false
	switch err := s.abandon.AdmitEgress(ctx, session, run.ID); {
	case err == nil:
		admitted = true
	case errors.Is(err, epoch.ErrEpochAbandoned):
		return abandoned("was abandoned")
	case errors.Is(err, epoch.ErrApprovalUnusable):
		return &gateError{status: http.StatusConflict, problemType: problemTypeEpochApproval, title: "Epoch Approval Unusable",
			code: "epoch_approval_unusable", detail: "approval " + strconv.Quote(run.Inputs["_guard_approval_id"]) + " was already used, was invalidated, or was not issued in the run's epoch"}
	case errors.Is(err, epoch.ErrIntentPhase):
		// Already admitted to egress (a retry of the same intent) or a run
		// admitted before the ledger was wired; the tracker check above
		// still applies.
	default:
		return &gateError{status: http.StatusInternalServerError, code: "epoch_ledger_unavailable", detail: err.Error()}
	}
	if g := s.frontierGate(ctx, run, true); g != nil {
		// An intent admitted by an earlier attempt stays admitted: that
		// attempt may have been sent. If the release fails, the approval
		// stays consumed.
		if admitted {
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = s.abandon.ReleaseEgress(relCtx, session, run.ID)
		}
		return g
	}
	return nil
}

// frontierKey is the stored resource key of a frontier: the resource inside
// one checkpoint session.
func frontierKey(session, resource string) string {
	return "s:" + url.PathEscape(session) + "/" + resource
}

// frontierGate checks the resource frontier of a run that names a resource
// and was admitted in an epoch, and claims it when claim is set.
func (s *Server) frontierGate(ctx context.Context, run store.RunRecord, claim bool) *gateError {
	resource, ep := strings.TrimSpace(run.Inputs["_guard_resource_key"]), runEpoch(run)
	if resource == "" || ep == 0 {
		return nil
	}
	key := frontierKey(run.Inputs["_guard_session_id"], resource)
	var f store.ResourceFrontier
	var err error
	if claim {
		f, err = s.store.ClaimResourceFrontier(ctx, run.TenantID, key, ep, run.ID, s.nowUTC())
	} else if f, _, err = s.store.GetResourceFrontier(ctx, run.TenantID, key); err == nil && f.Epoch > ep {
		err = store.ErrStaleResourceFrontier
	}
	if errors.Is(err, store.ErrStaleResourceFrontier) {
		detail := fmt.Sprintf("resource %q is at epoch %d (run %s); this run was admitted in epoch %d", resource, f.Epoch, f.RunID, ep)
		_, _ = s.store.AppendEvent(ctx, s.identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: EventStaleResourceFrontier, TimestampUTC: s.nowUTC(), Actor: "frontier-gate",
			Summary: detail + "; not dispatched",
			Details: map[string]any{"resource": resource, "frontier_epoch": f.Epoch, "frontier_run": f.RunID, "run_epoch": ep},
		})
		return &gateError{status: http.StatusConflict, problemType: problemTypeStaleResourceFrontier, title: "Stale Resource Frontier",
			code: "stale_resource_frontier", detail: detail, extras: map[string]any{"frontier_epoch": f.Epoch}}
	}
	if err != nil {
		return &gateError{status: http.StatusInternalServerError, code: "resource_frontier_unavailable", detail: err.Error()}
	}
	return nil
}

// preDispatchGate is the last check before a claimed run's bytes leave the
// gateway: quarantine, semantic snapshot, IFC clearance, epoch abandonment,
// epoch approval, resource frontier.
func (s *Server) preDispatchGate(ctx context.Context, run store.RunRecord) *gateError {
	if err := s.guards.CheckQuarantine(guard.RestoreFromRun(run, run.ActionName, s.ownerID)); err != nil {
		return &gateError{status: http.StatusForbidden, problemType: problemTypeQuarantined, title: "Quarantined",
			code: "quarantined", detail: err.Error()}
	}
	if err := s.checkSnapshot(ctx, run); err != nil {
		if d, ok := asDrift(err); ok {
			s.recordSnapshotDrift(ctx, run, "dispatch-gate", d)
			return &gateError{status: http.StatusConflict, problemType: problemTypeSemanticSnapshotDrift, title: "Semantic Snapshot Drift",
				code: "semantic_snapshot_drift", detail: d.Error(), extras: map[string]any{"fields": d.Fields}}
		}
		return &gateError{status: http.StatusInternalServerError, code: "semantic_snapshot_unavailable", detail: err.Error()}
	}
	if g := s.ifcClearanceGate(ctx, run, "dispatch-gate"); g != nil {
		return g
	}
	return s.epochGate(ctx, run)
}

// failCancelledIntents fails every not-yet-dispatched run whose intent the
// session's abandonment ledger cancelled, and settles admitted intents whose
// run has a known outcome.
func (s *Server) failCancelledIntents(ctx context.Context, session string) error {
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	tenant, _, _ := splitScopedID(session)
	for id, in := range l.Intents {
		if in.Phase != epoch.PhaseCancelled && in.Phase != epoch.PhaseEgressAdmitted {
			continue
		}
		run, err := s.store.GetRunByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if runTenant(*run) != tenant {
			continue // never act on another tenant's run
		}
		if in.Phase == epoch.PhaseEgressAdmitted {
			s.settleIntent(ctx, *run) // no-op while the outcome is unknown
			continue
		}
		for _, from := range []string{store.StateAwaitingApproval, store.StatePending, store.StateRetryableConflict} {
			if run.State != from {
				continue
			}
			ok, err := s.store.TransitionRunState(ctx, run.ID, from, store.StateFailed, "epoch abandoned before dispatch", s.nowUTC())
			if err != nil {
				return err
			}
			if ok {
				_, _ = s.store.AppendEvent(ctx, s.identity, proof.Event{
					RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
					EventType: EventEpochAbandoned, TimestampUTC: s.nowUTC(), Actor: "epoch-abandonment",
					Summary: fmt.Sprintf("epoch %d of session %s abandoned; intent cancelled before dispatch", in.Epoch, session),
					Details: map[string]any{"session": session, "epoch": in.Epoch},
				})
			}
		}
	}
	return nil
}

// abandonEpoch records, in the session's abandonment ledger, that
// oldActive is abandoned in favour of successor. It runs BEFORE the
// checkpoint tracker forks, so a crash in between leaves the session fail
// closed (no new intent can register in the abandoned epoch) rather than
// letting pending intents of the abandoned epoch reach egress.
func (s *Server) abandonEpoch(ctx context.Context, actor, session string, oldActive, successor uint64, checkpoint, reason string) error {
	if err := s.abandon.EnsureCurrent(ctx, session, oldActive); err != nil {
		return err
	}
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	if l.Current < oldActive {
		if err := s.abandon.Advance(ctx, session, l.Current, oldActive); err != nil {
			return err
		}
	} else if l.Current > oldActive {
		return nil // already abandoned by an earlier, interrupted rollback
	}
	c := *s.abandon
	c.Authorities = []string{actor}
	_, err = c.Abandon(ctx, actor, session, oldActive, successor, checkpoint, reason)
	return err
}

// recoverEpochAbandonments fails runs whose intents an abandonment
// cancelled, completing a rollback interrupted after the ledger update.
// Run by the maintenance sweep.
func (s *Server) recoverEpochAbandonments(ctx context.Context) error {
	ledgers, err := s.store.ListKV(ctx, epoch.AbandonNamespace)
	if err != nil {
		return err
	}
	sessions := make([]string, 0, len(ledgers))
	for k := range ledgers {
		sessions = append(sessions, k)
	}
	slices.Sort(sessions)
	for _, session := range sessions {
		if err := s.failCancelledIntents(ctx, session); err != nil {
			return err
		}
	}
	return nil
}

// admitSemantics computes the run's semantic snapshot and binds its epoch
// into inputs. It writes the error response and returns false on failure.
func (s *Server) admitSemantics(w http.ResponseWriter, ctx context.Context, targetName string, target config.TargetConfig, tool string, isMCP bool, gc *guardContext, inputs map[string]string) (string, bool) {
	snapshot, err := s.admissionSnapshot(ctx, targetName, target, tool, isMCP, gc)
	if err != nil {
		_ = s.finalizeFencing(gc, false, true)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "semantic_snapshot_unavailable"})
		return "", false
	}
	if err := s.bindRunEpoch(ctx, inputs, gc); err != nil {
		_ = s.finalizeFencing(gc, false, true)
		if errors.Is(err, epoch.ErrNotCurrentEpoch) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "stale_epoch_replay", "detail": err.Error()})
			return "", false
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "epoch_state_unavailable"})
		return "", false
	}
	return snapshot, true
}

// registerAdmittedIntent registers a freshly created run's intent in the
// abandonment ledger; on failure the run is failed and a 409 is written.
func (s *Server) registerAdmittedIntent(w http.ResponseWriter, ctx context.Context, run store.RunRecord, gc *guardContext) bool {
	err := s.registerRunIntent(ctx, run)
	if err == nil {
		return true
	}
	_ = s.failPolicyRun(ctx, run, "epoch intent registration failed: "+err.Error())
	_ = s.finalizeFencing(gc, false, true)
	if errors.Is(err, epoch.ErrNotCurrentEpoch) || errors.Is(err, epoch.ErrEpochAbandoned) {
		writeProblem(w, http.StatusConflict, problemTypeEpochAbandoned, "Epoch Abandoned",
			"the run's epoch is no longer the session's current epoch", map[string]any{"error": "epoch_abandoned", "run_id": run.ID})
		return false
	}
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "epoch_ledger_unavailable", "run_id": run.ID})
	return false
}
