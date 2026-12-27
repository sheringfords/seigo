package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Epoch binding, abandonment and per-resource frontiers (Phase B item 2) on
// the HTTP routes. The rules, and the code that enforces them on every
// transport, are in internal/admission; this file maps a refusal to a problem
// response and carries out rollbacks.

const (
	problemTypeQuarantined           = "https://seigo.dev/problems/quarantined"
	problemTypeEpochAbandoned        = "https://seigo.dev/problems/epoch-abandoned"
	problemTypeStaleResourceFrontier = "https://seigo.dev/problems/stale-resource-frontier"
	problemTypeEpochApproval         = "https://seigo.dev/problems/epoch-approval-unusable"
	// EventEpochAbandoned records a run refused because its epoch was abandoned.
	EventEpochAbandoned = admission.EventEpochAbandoned
	// EventStaleResourceFrontier records a run refused by a resource frontier.
	EventStaleResourceFrontier = admission.EventStaleResourceFrontier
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

// bindRunEpoch records the authoritative epoch and branch of a run admitted
// under a checkpoint session. Called before the run row is written.
func (s *Server) bindRunEpoch(ctx context.Context, inputs map[string]string, gc *guardContext) error {
	if gc == nil {
		return nil
	}
	return s.runEpochs().Bind(ctx, inputs, gc.req)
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
	if err := s.runEpochs().SyncLedger(ctx, session, ep); err != nil {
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

func (s *Server) runEpochs() *admission.Epochs {
	return &admission.Epochs{Store: s.store, Identity: s.identity, Ledger: s.abandon, NowUTC: s.nowUTC}
}

func frontierKey(session, resource string) string { return admission.FrontierKey(session, resource) }

// epochGate maps a refusal by the shared epoch gate to its problem response.
func (s *Server) epochGate(ctx context.Context, run store.RunRecord) *gateError {
	ref := s.runEpochs().Gate(ctx, run)
	if ref == nil {
		return nil
	}
	g := &gateError{status: http.StatusConflict, code: ref.Code, detail: ref.Detail, extras: ref.Extras}
	switch ref.Code {
	case admission.CodeEpochAbandoned:
		g.problemType, g.title = problemTypeEpochAbandoned, "Epoch Abandoned"
	case admission.CodeEpochApprovalUnusable:
		g.problemType, g.title = problemTypeEpochApproval, "Epoch Approval Unusable"
	case admission.CodeStaleResourceFrontier:
		g.problemType, g.title = problemTypeStaleResourceFrontier, "Stale Resource Frontier"
	default:
		return s.gateUnavailable(ref.Code, "check the epoch of the run", errors.New(ref.Detail))
	}
	return g
}

// preDispatchGate is the last check before a claimed run's bytes leave the
// gateway: quarantine, grants, rules, semantic snapshot, IFC clearance, epoch abandonment,
// epoch approval, resource frontier.
func (s *Server) preDispatchGate(ctx context.Context, run store.RunRecord) *gateError {
	if err := s.guards.CheckQuarantine(guard.RestoreFromRun(run, run.ActionName, s.ownerID)); err != nil {
		return &gateError{status: http.StatusForbidden, problemType: problemTypeQuarantined, title: "Quarantined",
			code: "quarantined", detail: err.Error()}
	}
	if g := s.grantGate(run); g != nil {
		return g
	}
	if g := s.ruleGate(ctx, run); g != nil {
		if g.code == feedback.CodeRulesUnavailable {
			g.code = feedback.CodeRulesLost
		}
		return g
	}
	if err := s.checkSnapshot(ctx, run); err != nil {
		if d, ok := asDrift(err); ok {
			s.recordSnapshotDrift(ctx, run, "dispatch-gate", d)
			return &gateError{status: http.StatusConflict, problemType: problemTypeSemanticSnapshotDrift, title: "Semantic Snapshot Drift",
				code: "semantic_snapshot_drift", detail: d.Error(), extras: map[string]any{"fields": d.Fields}}
		}
		return s.gateUnavailable("semantic_snapshot_unavailable", "check the semantic snapshot", err)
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
			s.runEpochs().Settle(ctx, *run) // no-op while the outcome is unknown
			continue
		}
		for _, from := range []string{store.StateAwaitingApproval, store.StatePending, store.StateRetryableConflict} {
			if run.State != from {
				continue
			}
			if _, err := s.store.TransitionWithEvent(ctx, s.identity, run.ID, from, store.StateFailed, "epoch abandoned before dispatch", s.nowUTC(), proof.Event{
				RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
				EventType: EventEpochAbandoned, TimestampUTC: s.nowUTC(), Actor: "epoch-abandonment",
				Summary: fmt.Sprintf("epoch %d of session %s abandoned; intent cancelled before dispatch", in.Epoch, session),
				Details: map[string]any{"session": session, "epoch": in.Epoch},
			}); err != nil {
				return err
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
	var errs []error
	for _, session := range sessions {
		errs = append(errs, s.sweepRow(ctx, epoch.AbandonNamespace, session, func() error { return s.failCancelledIntents(ctx, session) }))
	}
	return errors.Join(errs...)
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
	err := s.runEpochs().Register(ctx, run)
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
