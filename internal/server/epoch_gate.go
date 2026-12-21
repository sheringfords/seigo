package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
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
// Assumption: frontier epochs of one resource come from one epoch
// authority (one checkpoint session, or one orchestrator session shared by
// the agents writing that resource).

const (
	problemTypeEpochAbandoned        = "https://seigo.dev/problems/epoch-abandoned"
	problemTypeStaleResourceFrontier = "https://seigo.dev/problems/stale-resource-frontier"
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

// registerRunIntent registers an admitted run in the session's
// abandonment ledger. It fails when the epoch is no longer current.
func (s *Server) registerRunIntent(ctx context.Context, run store.RunRecord) error {
	session, ep := run.Inputs["_guard_session_id"], runEpoch(run)
	if session == "" || ep == 0 {
		return nil
	}
	if err := s.abandon.EnsureCurrent(ctx, session, ep); err != nil {
		return err
	}
	// The checkpoint tracker is the epoch authority and bindRunEpoch
	// verified ep is its active epoch. A ledger that lags (an advance whose
	// ledger update was lost) catches up; a ledger ahead of ep (the epoch
	// is being abandoned) refuses.
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	if l.Current < ep {
		if err := s.abandon.Advance(ctx, session, l.Current, ep); err != nil && !errors.Is(err, epoch.ErrNotCurrentEpoch) {
			return err
		}
	}
	return s.abandon.RegisterIntent(ctx, session, run.ID, ep, "")
}

// epochGate refuses a run whose admitting epoch was superseded or
// abandoned, and admits its intent to egress otherwise.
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
	switch err := s.abandon.AdmitEgress(ctx, session, run.ID); {
	case err == nil:
	case errors.Is(err, epoch.ErrEpochAbandoned):
		return abandoned("was abandoned")
	case errors.Is(err, epoch.ErrIntentPhase):
		// Already admitted to egress (a retry of the same intent) or a run
		// admitted before the ledger was wired; the tracker check above
		// still applies.
	default:
		return &gateError{status: http.StatusInternalServerError, code: "epoch_ledger_unavailable", detail: err.Error()}
	}
	return nil
}

// frontierGate claims the resource frontier for a run that names a
// resource and was admitted in an epoch.
func (s *Server) frontierGate(ctx context.Context, run store.RunRecord) *gateError {
	resource, ep := strings.TrimSpace(run.Inputs["_guard_resource_key"]), runEpoch(run)
	if resource == "" || ep == 0 {
		return nil
	}
	f, err := s.store.ClaimResourceFrontier(ctx, run.TenantID, resource, ep, run.ID, s.nowUTC())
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
// gateway: semantic snapshot, epoch abandonment, resource frontier.
func (s *Server) preDispatchGate(ctx context.Context, run store.RunRecord) *gateError {
	if err := s.checkSnapshot(ctx, run); err != nil {
		if d, ok := asDrift(err); ok {
			s.recordSnapshotDrift(ctx, run, "dispatch-gate", d)
			return &gateError{status: http.StatusConflict, problemType: problemTypeSemanticSnapshotDrift, title: "Semantic Snapshot Drift",
				code: "semantic_snapshot_drift", detail: d.Error(), extras: map[string]any{"fields": d.Fields}}
		}
		return &gateError{status: http.StatusInternalServerError, code: "semantic_snapshot_unavailable", detail: err.Error()}
	}
	if g := s.epochGate(ctx, run); g != nil {
		return g
	}
	return s.frontierGate(ctx, run)
}

// failCancelledIntents fails every not-yet-dispatched run whose intent the
// session's abandonment ledger cancelled.
func (s *Server) failCancelledIntents(ctx context.Context, session string) error {
	l, err := s.abandon.Ledger(ctx, session)
	if err != nil {
		return err
	}
	for id, in := range l.Intents {
		if in.Phase != epoch.PhaseCancelled {
			continue
		}
		run, err := s.store.GetRunByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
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
