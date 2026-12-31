package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

func (s *Server) lockCheckpoint(w http.ResponseWriter, r *http.Request, session string) (func(), bool) {
	token, err := s.concurrency.Acquire(r.Context(), guard.CheckpointLockPrefix+session, newRunID(), "control-plane", 0, 30*time.Second)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "checkpoint update in progress"})
		return func() {}, false
	}
	return func() {
		ctx, cancel := store.Detached(r.Context())
		defer cancel()
		_ = s.concurrency.Abort(ctx, token)
	}, true
}

type checkpointState = admission.CheckpointState

// errUnknownCheckpointSession: the session was never started.
var errUnknownCheckpointSession = admission.ErrUnknownSession

func (s *Server) checkpoint(ctx context.Context, session string) (checkpointState, error) {
	return s.runEpochs().Checkpoint(ctx, session)
}

type memoryRollback struct {
	SessionID   string `json:"session_id"`
	BranchID    string `json:"branch_id"`
	FromEpoch   uint64 `json:"from_epoch"`
	TargetEpoch uint64 `json:"target_epoch,omitempty"`
}

func (s *Server) prepareMemoryRollback(ctx context.Context, session string, to uint64) (string, memoryRollback, error) {
	old, err := s.checkpoint(ctx, session)
	if err != nil {
		return "", memoryRollback{}, err
	}
	if to == 0 || to > old.MaxEpoch || to == ^uint64(0) {
		return "", memoryRollback{}, errors.New("invalid rollback epoch")
	}
	pending := memoryRollback{SessionID: session, BranchID: old.ActiveBranch, FromEpoch: to + 1, TargetEpoch: to}
	key := session + ":" + old.ActiveBranch + ":" + newRunID()
	err = s.store.UpdateKV(ctx, "server_memory_rollbacks", key, func(_ []byte, _ bool) ([]byte, error) { return json.Marshal(pending) })
	return key, pending, err
}

func (s *Server) clearMemoryRollback(ctx context.Context, key string) error {
	if key == "" {
		return nil
	}
	return s.store.UpdateKV(ctx, "server_memory_rollbacks", key, func(_ []byte, _ bool) ([]byte, error) { return nil, nil })
}

// errMalformedRow: a stored row cannot be read, so recovery cannot act on it.
var errMalformedRow = errors.New("malformed row")

func decodeRow(raw []byte, v any) error {
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%w: %w", errMalformedRow, err)
	}
	return nil
}

// sweepRow runs the recovery of one stored row. A row that cannot be read is
// left as it is and written to the log once; it is not an error of the sweep,
// because all other rows still need it. Other failures are returned, and the
// caller goes on with the next row.
func (s *Server) sweepRow(ctx context.Context, kind, key string, recoverRow func() error) error {
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("%w: %v", errMalformedRow, p)
			}
		}()
		return recoverRow()
	}()
	var syntax *json.SyntaxError
	var typed *json.UnmarshalTypeError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errMalformedRow), errors.Is(err, errUnknownCheckpointSession), errors.Is(err, store.ErrMalformedRun), errors.As(err, &syntax), errors.As(err, &typed):
		if _, seen := s.skippedRows.LoadOrStore(kind+"\x00"+key, true); !seen {
			s.log.Warn("recovery skips a row that it cannot read", "kind", kind, "key", key, "error", err)
		}
		return nil
	}
	return fmt.Errorf("recover %s %q: %w", kind, key, err)
}

func (s *Server) sweepKV(ctx context.Context, namespace string, recoverRow func(key string, raw []byte) error) error {
	rows, err := s.store.ListKV(ctx, namespace)
	if err != nil {
		return err
	}
	var errs []error
	for key, raw := range rows {
		if ctx.Err() != nil {
			return errors.Join(append(errs, ctx.Err())...)
		}
		errs = append(errs, s.sweepRow(ctx, namespace, key, func() error { return recoverRow(key, raw) }))
	}
	return errors.Join(errs...)
}

func (s *Server) recoverMemoryRollbacks(ctx context.Context) error {
	return s.sweepKV(ctx, "server_memory_rollbacks", func(key string, raw []byte) error {
		var pending memoryRollback
		if err := decodeRow(raw, &pending); err != nil {
			return err
		}
		st, err := s.checkpoint(ctx, pending.SessionID)
		if err != nil {
			return err
		}
		if !st.RolledBack[pending.BranchID] {
			return nil
		}
		// Verify that pending.FromEpoch was actually superseded by the rollback.
		// If a crash occurred between prepareMemoryRollback and a failed
		// RollbackAndFork, and a later rollback rewound to a higher target_epoch,
		// pending.FromEpoch will NOT be in SupersededEpoch; clear the stale record
		// rather than over-fencing valid epochs.
		stale := pending.TargetEpoch > 0 && st.SupersededEpoch != nil && !st.SupersededEpoch[pending.FromEpoch]
		if !stale {
			if err := s.memory.RollbackEpoch(ctx, memoryTenantOf(pending.SessionID), pending.SessionID, pending.BranchID, pending.FromEpoch); err != nil {
				return err
			}
		}
		return s.clearMemoryRollback(ctx, key)
	})
}

func (s *Server) recoverSagaMemory(ctx context.Context) error {
	applied, err := s.store.ListKV(ctx, "server_saga_memory_rollbacks")
	if err != nil {
		return err
	}
	// Read the durable saga source directly so backend failures are not swallowed
	// by Coordinator.List's convenience API.
	return s.sweepKV(ctx, "sagas", func(key string, raw []byte) error {
		var saga tx.Saga
		if err := decodeRow(raw, &saga); err != nil {
			return err
		}
		if saga.TxID != key {
			return fmt.Errorf("%w: it names saga %q", errMalformedRow, saga.TxID)
		}
		if _, done := applied[saga.TxID]; done {
			return nil
		}
		switch saga.State {
		case tx.StateCompensating, tx.StateCompensated, tx.StateCompensationUncertain, tx.StateAborted:
			if err := s.memory.RollbackTx(ctx, memoryTenantOf(saga.TxID), saga.TxID); err != nil {
				return err
			}
			return s.store.UpdateKV(ctx, "server_saga_memory_rollbacks", saga.TxID, func(_ []byte, _ bool) ([]byte, error) {
				return []byte(`{"applied":true}`), nil
			})
		}
		return nil
	})
}

// Sweep performs recovery only, never retries an ambiguous external effect.
// Each of its transactions checks in the database that leadership is still the
// one in force, so a leader that was paused changes nothing after another took
// over. The mutations also use state CAS or the generation of the dispatch owner.
// The one exception is the outcome of a call or delivery that was sent: its claim
// protects that, and only its holder knows it.
// The parts do not depend on each other: one that fails does not stop the rest.
func (s *Server) Sweep(ctx context.Context, leadership store.Leadership) error {
	if !s.active.enter() {
		return context.Canceled // the server is stopping
	}
	defer s.active.leave()
	// ExpiresAt is in the time of the database, so what is left is measured on the
	// monotonic clock of this process.
	left := time.Until(leadership.Deadline)
	if leadership.Name == "" || leadership.Owner == "" || leadership.Epoch == 0 || left <= 0 {
		return store.ErrLeadershipLost
	}
	sweepCtx, cancel := context.WithTimeout(ctx, left)
	defer cancel()
	// Each transaction checks in the database that this server still leads.
	sweepCtx = store.WithLeadership(sweepCtx, leadership)
	if err := s.authority.Lead(sweepCtx, leadership.Epoch); err != nil {
		// Recovery works on what the database has, so it goes on. If the database
		// went back or the checkpoint cannot be written, Current fails, and with
		// it every lease and approval token.
		s.warnf("authority: %v", err)
	}
	s.watchDisk()
	errs := []error{
		s.recoverOpenRuns(sweepCtx), // first: it is what callers wait for
		s.expireApprovals(sweepCtx),
		s.recoverMemoryRollbacks(sweepCtx),
		s.recoverSagaMemory(sweepCtx),
		s.recoverEpochAbandonments(sweepCtx),
	}
	if s.notifyWebhook != nil {
		errs = append(errs, s.recoverCallbacks(sweepCtx), s.moveLegacyOutbox(sweepCtx))
		// Drain the durable relational webhook_outbox asynchronously with bounded
		// concurrency, exponential backoff, max retries, and TTL pruning.
		_, err := notify.DrainOutbox(sweepCtx, s.store, s.notifyWebhook, notify.DefaultOutboxConcurrency, s.now(), s.undelivered)
		errs = append(errs, err)
	}
	// Last, because receivers can be slow.
	errs = append(errs, s.tellCallers(sweepCtx))
	return errors.Join(errs...)
}

func (s *Server) recoverCallbacks(ctx context.Context) error {
	callbacks, unreadable, err := s.notifyWebhook.AcceptedCallbacks(ctx)
	if err != nil {
		return err
	}
	for _, key := range unreadable {
		_ = s.sweepRow(ctx, "webhook callback", key, func() error { return errMalformedRow })
	}
	var errs []error
	for _, callback := range callbacks {
		if callback.Kind != notify.ApprovalPending || !s.callbackOperator(callback.Approver) {
			continue
		}
		errs = append(errs, s.sweepRow(ctx, "webhook callback of run", callback.EventID, func() error {
			run, err := s.store.GetRunByID(ctx, callback.EventID)
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrRunPruned) {
				return nil
			}
			if err != nil || run.State != store.StateAwaitingApproval {
				return err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/webhooks/callback", nil)
			if err != nil {
				return err
			}
			// Recovery goes through exactly the same authorization and transition path.
			s.applyWebhookCallback(discardResponse{header: make(http.Header)}, req, callback)
			return nil
		}))
	}
	return errors.Join(errs...)
}

// moveLegacyOutbox moves the notifications that versions before v0.8 kept in
// the KV store into webhook_outbox, where a sweeper claims a row before it
// sends it. The row keeps the key, so a second move of an entry adds nothing.
func (s *Server) moveLegacyOutbox(ctx context.Context) error {
	_, relational := s.store.(store.RelationalStore)
	return s.sweepKV(ctx, "server_notify_outbox", func(key string, raw []byte) error {
		var delivery notificationDelivery
		if err := decodeRow(raw, &delivery); err != nil {
			return err
		}
		if !relational {
			// Delivery failures stay in the outbox; other recovery work still runs.
			if err := s.deliverNotification(ctx, key, delivery); err != nil {
				s.undelivered(notify.Failure{ID: key, EventID: delivery.Event.ID, Kind: delivery.Event.Kind, Attempt: 1, Err: err})
			}
			return nil
		}
		if delivery.Delivered || !delivery.Event.ExpiresAt.After(s.now()) {
			return nil
		}
		if err := notify.EnqueueOutbox(ctx, s.store, key, s.webhookURL, s.webhookFormat, s.webhookChatID, delivery.Event, s.now()); err != nil {
			return err
		}
		delivery.Delivered = true // handed over
		return s.store.UpdateKV(ctx, "server_notify_outbox", key, func([]byte, bool) ([]byte, error) { return json.Marshal(delivery) })
	})
}

// undelivered logs and counts a notification or a callback that did not arrive.
func (s *Server) undelivered(f notify.Failure) {
	channel := metrics.Notification
	if f.Callback {
		channel = metrics.Callback
	}
	s.metrics.AlertFailed(channel, f.Dropped)
	f.Log(s.log)
}

// openRunPage is how many open runs a sweep reads at a time.
const openRunPage = 500

// recoverOpenRuns settles the runs that a stopped process left PENDING or
// DISPATCHED. It reads those runs only, so its cost does not grow with the runs that
// are finished.
func (s *Server) recoverOpenRuns(ctx context.Context) error {
	return s.sweepRuns(ctx, func(after string) ([]store.RunRecord, error) {
		return s.store.ListOpenRuns(ctx, after, openRunPage)
	}, s.recoverOpenRun)
}

// expireApprovals fails the runs that waited for an approval until their total
// deadline.
func (s *Server) expireApprovals(ctx context.Context) error {
	now := s.now()
	return s.sweepRuns(ctx, func(after string) ([]store.RunRecord, error) {
		return s.store.ListOverdueApprovals(ctx, now, after, openRunPage)
	}, func(ctx context.Context, run *store.RunRecord) error {
		if run.Malformed != nil {
			return run.Malformed
		}
		return s.kernel().Expire(ctx, run)
	})
}

// sweepRuns does settle for every run that list returns, a page at a time by ID.
func (s *Server) sweepRuns(ctx context.Context, list func(after string) ([]store.RunRecord, error), settle func(context.Context, *store.RunRecord) error) error {
	var errs []error
	for after := ""; ; {
		runs, err := list(after)
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		for i := range runs {
			if err = ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			run := &runs[i]
			after = run.ID
			errs = append(errs, s.sweepRow(ctx, "run", run.ID, func() error { return settle(ctx, run) }))
		}
		if len(runs) < openRunPage {
			return errors.Join(errs...)
		}
	}
}

func (s *Server) recoverOpenRun(ctx context.Context, run *store.RunRecord) error {
	if run.Malformed != nil {
		return run.Malformed
	}
	if run.State == store.StatePending {
		if _, err := time.Parse(time.RFC3339Nano, run.UpdatedAt); err != nil {
			return fmt.Errorf("%w: updated_at: %w", errMalformedRow, err)
		}
		_, err := store.RecoverStalePending(ctx, s.store, run, s.pendingStaleAfter, s.now())
		return err
	}
	if run.State != store.StateDispatched || run.DispatchOwner == "" || run.DispatchGeneration <= 0 {
		return nil
	}
	if _, err := time.Parse(time.RFC3339Nano, run.LeaseExpiresAt); err != nil {
		return fmt.Errorf("%w: lease_expires_at: %w", errMalformedRow, err)
	}
	// Whether the lease is over is for the clock of the store to say.
	return s.kernel().Recover(ctx, run)
}

type discardResponse struct{ header http.Header }

func (d discardResponse) Header() http.Header         { return d.header }
func (d discardResponse) WriteHeader(int)             {}
func (d discardResponse) Write(b []byte) (int, error) { return len(b), nil }
