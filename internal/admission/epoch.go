package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/logging"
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
	// EventEpochAbandoned records a run refused because its epoch was abandoned.
	EventEpochAbandoned = "epoch_abandoned"
	// EventStaleResourceFrontier records a run refused by a resource frontier.
	EventStaleResourceFrontier = "stale_resource_frontier"
)

// Codes of a Refusal.
const (
	CodeEpochAbandoned        = "epoch_abandoned"
	CodeEpochApprovalUnusable = "epoch_approval_unusable"
	CodeStaleResourceFrontier = "stale_resource_frontier"
	CodeEpochStateUnavailable = "epoch_state_unavailable"
	CodeEpochLedger           = "epoch_ledger_unavailable"
	CodeFrontierUnavailable   = "resource_frontier_unavailable"
)

// Refusal is a refusal by a check of Seigo's own. The run was not sent.
type Refusal struct {
	Code   string
	Detail string
	// Extras are further machine-readable members (frontier_epoch).
	Extras map[string]any
	// Pause is true when nothing is decided about the call: the check could not be
	// made, and the same call may try again.
	Pause bool
	// Cause is for the surface that answers.
	Cause error
}

func (r *Refusal) Error() string { return r.Code + ": " + r.Detail }

// CheckpointState is the state of a checkpoint session.
type CheckpointState struct {
	ActiveEpoch     uint64          `json:"active_epoch"`
	ActiveBranch    string          `json:"active_branch"`
	MaxEpoch        uint64          `json:"max_epoch"`
	SupersededEpoch map[uint64]bool `json:"superseded_epoch"`
	RolledBack      map[string]bool `json:"rolled_back_br"`
}

// ErrUnknownSession: the session was never started.
var ErrUnknownSession = errors.New("unknown checkpoint session")

// Epochs binds runs to checkpoint epochs and gates their dispatch.
type Epochs struct {
	Store    store.Backend
	Identity *proof.Identity
	Ledger   *epoch.Coordinator
	NowUTC   func() string
	Log      *slog.Logger // nil is standard error
}

// Checkpoint reads the state of a session.
func (e *Epochs) Checkpoint(ctx context.Context, session string) (CheckpointState, error) {
	raw, exists, err := e.Store.GetKV(ctx, "checkpoint_epochs", session)
	if err != nil {
		return CheckpointState{}, err
	}
	if !exists {
		return CheckpointState{}, ErrUnknownSession
	}
	var st CheckpointState
	err = json.Unmarshal(raw, &st)
	return st, err
}

// RunEpoch is the epoch a run was admitted in, 0 when none.
func RunEpoch(run store.RunRecord) uint64 {
	v, err := strconv.ParseUint(run.Inputs["_seigo_epoch"], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// Bind records the authoritative epoch and branch of a run admitted
// under a checkpoint session. Called before the run row is written.
func (e *Epochs) Bind(ctx context.Context, inputs map[string]string, req guard.Request) error {
	if req.SessionID == "" || req.Epoch == 0 {
		return nil
	}
	st, err := e.Checkpoint(ctx, req.SessionID)
	if err != nil {
		return err
	}
	if st.ActiveEpoch != req.Epoch {
		return fmt.Errorf("%w: epoch %d is not the session's active epoch %d", epoch.ErrNotCurrentEpoch, req.Epoch, st.ActiveEpoch)
	}
	inputs["_seigo_epoch"] = strconv.FormatUint(req.Epoch, 10)
	inputs["_seigo_epoch_branch"] = st.ActiveBranch
	return nil
}

// SyncLedger creates or catches up the session's abandonment ledger to ep,
// which the caller has verified against the checkpoint tracker (the epoch
// authority). A ledger that lags (an advance whose ledger update was lost)
// catches up; a ledger ahead of ep (the epoch is being abandoned) is left
// alone and refuses the operation that follows.
func (e *Epochs) SyncLedger(ctx context.Context, session string, ep uint64) error {
	if err := e.Ledger.EnsureCurrent(ctx, session, ep); err != nil {
		return err
	}
	l, err := e.Ledger.Ledger(ctx, session)
	if err != nil {
		return err
	}
	if l.Current < ep {
		if err := e.Ledger.Advance(ctx, session, l.Current, ep); err != nil && !errors.Is(err, epoch.ErrNotCurrentEpoch) {
			return err
		}
	}
	return nil
}

// Settle records in the ledger that a run's outcome is known, so a
// later abandonment does not report it as outstanding. Losing the update is
// harmless: the maintenance sweep repeats it.
func (e *Epochs) Settle(ctx context.Context, run store.RunRecord) {
	session := run.Inputs["_guard_session_id"]
	if session == "" || RunEpoch(run) == 0 || !IntentResolved(run.State) {
		return
	}
	if err := e.Ledger.Settle(ctx, session, run.ID); err != nil {
		logging.Or(e.Log).Warn("the epoch ledger does not have the outcome of a run yet; the next sweep repeats it", "run_id", run.ID, "error", err)
	}
}

// IntentResolved reports whether a run in this state has a known outcome.
func IntentResolved(state string) bool {
	switch state {
	case store.StateReported, store.StateVerified, store.StateFailed, store.StateReconciled:
		return true
	}
	return false
}

// Register registers an admitted run in the session's
// abandonment ledger. It fails when the epoch is no longer current.
func (e *Epochs) Register(ctx context.Context, run store.RunRecord) error {
	session, ep := run.Inputs["_guard_session_id"], RunEpoch(run)
	if session == "" || ep == 0 {
		return nil
	}
	if err := e.SyncLedger(ctx, session, ep); err != nil { // Bind verified ep
		return err
	}
	return e.Ledger.RegisterIntent(ctx, session, run.ID, ep, run.Inputs["_guard_approval_id"])
}

// Gate refuses a run whose admitting epoch was superseded or abandoned,
// whose resource frontier is newer, or whose epoch approval is unusable. The
// frontier claim comes last, so a refused run never becomes the frontier's
// recorded owner:
//
//  1. read the frontier and refuse a stale run;
//  2. admit the intent to egress, which consumes the epoch approval;
//  3. claim the frontier. If that fails (a newer epoch claimed it since step
//     1, or storage failed), nothing was sent, so step 2 is undone and the
//     approval stays usable.
func (e *Epochs) Gate(ctx context.Context, run store.RunRecord) *Refusal {
	session, ep := run.Inputs["_guard_session_id"], RunEpoch(run)
	if session == "" || ep == 0 {
		return nil
	}
	abandoned := func(why string) *Refusal {
		store.RecordAudit(ctx, e.Store, e.Identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: EventEpochAbandoned, TimestampUTC: e.NowUTC(), Actor: "epoch-gate",
			Summary: "epoch " + strconv.FormatUint(ep, 10) + " of session " + session + " " + why + "; not dispatched",
			Details: map[string]any{"session": session, "epoch": ep, "branch": run.Inputs["_seigo_epoch_branch"]},
		})
		return &Refusal{Code: CodeEpochAbandoned, Detail: "the run's admitting epoch " + why}
	}
	st, err := e.Checkpoint(ctx, session)
	if err != nil {
		return &Refusal{Code: CodeEpochStateUnavailable, Detail: err.Error()}
	}
	if st.SupersededEpoch[ep] || st.RolledBack[run.Inputs["_seigo_epoch_branch"]] {
		return abandoned("was rolled back")
	}
	if g := e.frontierGate(ctx, run, false); g != nil {
		return g
	}
	admitted := false
	switch err := e.Ledger.AdmitEgress(ctx, session, run.ID); {
	case err == nil:
		admitted = true
	case errors.Is(err, epoch.ErrEpochAbandoned):
		return abandoned("was abandoned")
	case errors.Is(err, epoch.ErrApprovalUnusable):
		return &Refusal{Code: CodeEpochApprovalUnusable, Detail: "approval " + strconv.Quote(run.Inputs["_guard_approval_id"]) + " was already used, was invalidated, or was not issued in the run's epoch"}
	case errors.Is(err, epoch.ErrIntentPhase):
		// Already admitted to egress (a retry of the same intent) or a run
		// admitted before the ledger was wired; the tracker check above
		// still applies.
	default:
		return &Refusal{Code: CodeEpochLedger, Detail: err.Error()}
	}
	if g := e.frontierGate(ctx, run, true); g != nil {
		// An intent admitted by an earlier attempt stays admitted: that
		// attempt may have been sent. If the release fails, the approval
		// stays consumed.
		if admitted {
			relCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := e.Ledger.ReleaseEgress(relCtx, session, run.ID); err != nil {
				logging.Or(e.Log).Warn("a refused run keeps its admission, and its epoch approval stays used", "run_id", run.ID, "error", err)
			}
		}
		return g
	}
	return nil
}

// FrontierKey is the stored resource key of a frontier: the resource inside
// one checkpoint session.
func FrontierKey(session, resource string) string {
	return "s:" + url.PathEscape(session) + "/" + resource
}

// frontierGate checks the resource frontier of a run that names a resource
// and was admitted in an epoch, and claims it when claim is set.
func (e *Epochs) frontierGate(ctx context.Context, run store.RunRecord, claim bool) *Refusal {
	resource, ep := strings.TrimSpace(run.Inputs["_guard_resource_key"]), RunEpoch(run)
	if resource == "" || ep == 0 {
		return nil
	}
	key := FrontierKey(run.Inputs["_guard_session_id"], resource)
	var f store.ResourceFrontier
	var err error
	if claim {
		f, err = e.Store.ClaimResourceFrontier(ctx, run.TenantID, key, ep, run.ID, e.NowUTC())
	} else if f, _, err = e.Store.GetResourceFrontier(ctx, run.TenantID, key); err == nil && f.Epoch > ep {
		err = store.ErrStaleResourceFrontier
	}
	if errors.Is(err, store.ErrStaleResourceFrontier) {
		detail := fmt.Sprintf("resource %q is at epoch %d (run %s); this run was admitted in epoch %d", resource, f.Epoch, f.RunID, ep)
		store.RecordAudit(ctx, e.Store, e.Identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: EventStaleResourceFrontier, TimestampUTC: e.NowUTC(), Actor: "frontier-gate",
			Summary: detail + "; not dispatched",
			Details: map[string]any{"resource": resource, "frontier_epoch": f.Epoch, "frontier_run": f.RunID, "run_epoch": ep},
		})
		return &Refusal{Code: CodeStaleResourceFrontier, Detail: detail, Extras: map[string]any{"frontier_epoch": f.Epoch}}
	}
	if err != nil {
		return &Refusal{Code: CodeFrontierUnavailable, Detail: err.Error()}
	}
	return nil
}

// Pruned is the refusal of a call whose key belongs to a run that was pruned. err is the
// store.PrunedError.
func Pruned(left *store.RunRecord, err error) *Refusal {
	extras := map[string]any{"run_id": left.ID, "state": left.State}
	if left.ReconciliationDisposition != "" {
		extras["reconciliation_disposition"] = left.ReconciliationDisposition
	}
	return &Refusal{Code: feedback.CodeRunPruned, Detail: "the run of this key is over and was moved to an epoch bundle", Extras: extras, Cause: err}
}
