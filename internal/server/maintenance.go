package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

func (s *Server) lockCheckpoint(w http.ResponseWriter, r *http.Request, session string) (func(), bool) {
	token, err := s.concurrency.Acquire(guard.CheckpointLockPrefix+session, newRunID(), "control-plane", 0, 30*time.Second)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "checkpoint update in progress"})
		return func() {}, false
	}
	return func() { _ = s.concurrency.Abort(token) }, true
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
func (s *Server) recoverMemoryRollbacks(ctx context.Context) error {
	rows, err := s.store.ListKV(ctx, "server_memory_rollbacks")
	if err != nil {
		return err
	}
	for key, raw := range rows {
		var pending memoryRollback
		if err = json.Unmarshal(raw, &pending); err != nil {
			return err
		}
		st, err := s.checkpoint(ctx, pending.SessionID)
		if err != nil {
			return err
		}
		if !st.RolledBack[pending.BranchID] {
			continue
		}
		// Verify that pending.FromEpoch was actually superseded by the rollback.
		// If a crash occurred between prepareMemoryRollback and a failed
		// RollbackAndFork, and a later rollback rewound to a higher target_epoch,
		// pending.FromEpoch will NOT be in SupersededEpoch; clear the stale record
		// rather than over-fencing valid epochs.
		if pending.TargetEpoch > 0 && st.SupersededEpoch != nil && !st.SupersededEpoch[pending.FromEpoch] {
			if err = s.store.UpdateKV(ctx, "server_memory_rollbacks", key, func(_ []byte, _ bool) ([]byte, error) { return nil, nil }); err != nil {
				return err
			}
			continue
		}
		if err = s.memory.RollbackEpoch(ctx, memoryTenantOf(pending.SessionID), pending.SessionID, pending.BranchID, pending.FromEpoch); err != nil {
			return err
		}
		if err = s.store.UpdateKV(ctx, "server_memory_rollbacks", key, func(_ []byte, _ bool) ([]byte, error) { return nil, nil }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) recoverSagaMemory(ctx context.Context) error {
	// Read the durable saga source directly so backend failures are not swallowed
	// by Coordinator.List's convenience API.
	sagas, err := s.store.ListKV(ctx, "sagas")
	if err != nil {
		return err
	}
	applied, err := s.store.ListKV(ctx, "server_saga_memory_rollbacks")
	if err != nil {
		return err
	}
	for _, raw := range sagas {
		var saga tx.Saga
		if err = json.Unmarshal(raw, &saga); err != nil {
			return err
		}
		if _, done := applied[saga.TxID]; done {
			continue
		}
		switch saga.State {
		case tx.StateCompensating, tx.StateCompensated, tx.StateCompensationUncertain, tx.StateAborted:
			if err = s.memory.RollbackTx(ctx, memoryTenantOf(saga.TxID), saga.TxID); err != nil {
				return err
			}
			if err = s.store.UpdateKV(ctx, "server_saga_memory_rollbacks", saga.TxID, func(_ []byte, _ bool) ([]byte, error) {
				return []byte(`{"applied":true}`), nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// Sweep performs recovery only, never retries an ambiguous external effect.
// Each mutation uses state CAS or the dispatch owner's generation. Leadership
// reduces duplicate scans; correctness survives overlapping sweeper epochs.
func (s *Server) Sweep(ctx context.Context, leadership store.Leadership) error {
	if leadership.Owner == "" || leadership.Epoch == 0 || !leadership.ExpiresAt.After(s.now()) {
		return store.ErrLeadershipLost
	}
	// The deadline is the leadership's remaining duration on the server's own
	// clock; a wall-clock deadline from an injected-clock expiry aborted
	// recovery immediately (found by the T15 heal phase).
	sweepCtx, cancel := context.WithTimeout(ctx, leadership.ExpiresAt.Sub(s.now()))
	defer cancel()
	if err := s.recoverMemoryRollbacks(sweepCtx); err != nil {
		return err
	}
	if err := s.recoverSagaMemory(sweepCtx); err != nil {
		return err
	}
	if err := s.recoverEpochAbandonments(sweepCtx); err != nil {
		return err
	}
	if err := s.recoverOpenRuns(sweepCtx); err != nil {
		return err
	}
	if s.notifyWebhook != nil {
		callbacks, err := s.notifyWebhook.AcceptedCallbacks(sweepCtx)
		if err != nil {
			return err
		}
		for _, callback := range callbacks {
			if callback.Kind != notify.ApprovalPending || !s.callbackOperator(callback.Approver) {
				continue
			}
			run, err := s.store.GetRunByID(sweepCtx, callback.EventID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if run.State != store.StateAwaitingApproval {
				continue
			}
			req, _ := http.NewRequestWithContext(sweepCtx, http.MethodPost, "http://localhost/v1/webhooks/callback", nil)
			// Recovery goes through exactly the same authorization and transition path.
			s.applyWebhookCallback(discardResponse{header: make(http.Header)}, req, callback)
		}
		if err := s.moveLegacyOutbox(sweepCtx); err != nil {
			return err
		}
		// Drain the durable relational webhook_outbox asynchronously with bounded
		// concurrency, exponential backoff, max retries, and TTL pruning.
		_, _ = notify.DrainOutbox(sweepCtx, s.store, s.notifyWebhook, notify.DefaultOutboxConcurrency, s.now())
	}
	return nil
}

// moveLegacyOutbox moves the notifications that versions before v0.8 kept in
// the KV store into webhook_outbox, where a sweeper claims a row before it
// sends it. The row keeps the key, so a second move of an entry adds nothing.
func (s *Server) moveLegacyOutbox(ctx context.Context) error {
	entries, err := s.store.ListKV(ctx, "server_notify_outbox")
	if err != nil {
		return err
	}
	_, relational := s.store.(store.RelationalStore)
	for key, raw := range entries {
		var delivery notificationDelivery
		if err = json.Unmarshal(raw, &delivery); err != nil {
			return err
		}
		if !relational {
			// Delivery failures stay in the outbox; other recovery work still runs.
			_ = s.deliverNotification(ctx, key, delivery)
			continue
		}
		if delivery.Delivered || !delivery.Event.ExpiresAt.After(s.now()) {
			continue
		}
		if err = notify.EnqueueOutbox(ctx, s.store, key, s.webhookURL, s.webhookFormat, s.webhookChatID, delivery.Event, s.now()); err != nil {
			return err
		}
		delivery.Delivered = true // handed over
		if err = s.store.UpdateKV(ctx, "server_notify_outbox", key, func([]byte, bool) ([]byte, error) { return json.Marshal(delivery) }); err != nil {
			return err
		}
	}
	return nil
}

// openRunPage is how many open runs a sweep reads at a time.
const openRunPage = 500

// recoverOpenRuns settles the runs that a stopped process left PENDING or
// DISPATCHED. It reads those runs only, a page at a time by ID, so its cost
// does not grow with the runs that are finished.
func (s *Server) recoverOpenRuns(ctx context.Context) error {
	for after := ""; ; {
		runs, err := s.store.ListOpenRuns(ctx, after, openRunPage)
		if err != nil {
			return err
		}
		for i := range runs {
			if err = ctx.Err(); err != nil {
				return err
			}
			run := &runs[i]
			after = run.ID
			if run.State == store.StatePending {
				if _, err = store.RecoverStalePending(ctx, s.store, run, s.pendingStaleAfter, s.now()); err != nil {
					return err
				}
			} else if run.State == store.StateDispatched && run.DispatchOwner != "" && run.DispatchGeneration > 0 {
				expiry, parseErr := time.Parse(time.RFC3339Nano, run.LeaseExpiresAt)
				if parseErr == nil && !expiry.After(s.now()) {
					if err = s.markProxyUncertain(ctx, run, "dispatch lease expired; reconciliation required"); err != nil && !errors.Is(err, store.ErrLeaseLost) {
						return err
					}
				}
			}
		}
		if len(runs) < openRunPage {
			return nil
		}
	}
}

type discardResponse struct{ header http.Header }

func (d discardResponse) Header() http.Header         { return d.header }
func (d discardResponse) WriteHeader(int)             {}
func (d discardResponse) Write(b []byte) (int, error) { return len(b), nil }
