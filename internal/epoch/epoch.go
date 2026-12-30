package epoch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrSessionExists      = errors.New("checkpoint session already exists")
	ErrUnknownSession     = errors.New("unknown checkpoint session")
	ErrStaleEpoch         = errors.New("stale or mismatched checkpoint epoch rejected")
	ErrRolledBackApproval = errors.New("approval from rolled-back checkpoint branch cannot be reused")
)

const kvNamespace = "checkpoint_epochs"

// Checkpoint identifies a monotonic agent execution epoch on a specific branch.
type Checkpoint struct {
	SessionID   string `json:"session_id"`
	Epoch       uint64 `json:"epoch"`
	ParentEpoch uint64 `json:"parent_epoch"`
	BranchID    string `json:"branch_id"`
}

type approvalBinding struct {
	Epoch    uint64 `json:"epoch"`
	BranchID string `json:"branch_id"`
}

type sessionState struct {
	ActiveEpoch     uint64                     `json:"active_epoch"`
	ActiveBranch    string                     `json:"active_branch"`
	MaxEpoch        uint64                     `json:"max_epoch"`
	SupersededEpoch map[uint64]bool            `json:"superseded_epoch"`
	RolledBackBr    map[string]bool            `json:"rolled_back_br"`
	Approvals       map[string]approvalBinding `json:"approvals"`
}

func newSessionState() *sessionState {
	return &sessionState{
		ActiveEpoch:     1,
		ActiveBranch:    "main",
		MaxEpoch:        1,
		SupersededEpoch: make(map[uint64]bool),
		RolledBackBr:    make(map[string]bool),
		Approvals:       make(map[string]approvalBinding),
	}
}

// Tracker enforces checkpoint/rollback continuity safety across agent orchestrator
// rewinds. When backed by store.Backend, session epoch state is durable across
// restarts and shared across SQLite/PostgreSQL workers.
type Tracker struct {
	mu       sync.Mutex
	be       store.Backend
	sessions map[string]*sessionState
}

func NewTracker() *Tracker {
	return &Tracker{sessions: make(map[string]*sessionState)}
}

func NewTrackerWithBackend(be store.Backend) *Tracker {
	return &Tracker{be: be, sessions: make(map[string]*sessionState)}
}

func (t *Tracker) mutateSession(ctx context.Context, sessionID string, createOnly bool, fn func(*sessionState) error) error {
	if t.be != nil {
		return t.be.UpdateKV(ctx, kvNamespace, sessionID, func(cur []byte, exists bool) ([]byte, error) {
			if createOnly {
				if exists {
					return nil, fmt.Errorf("%w: %s", ErrSessionExists, sessionID)
				}
				st := newSessionState()
				if err := fn(st); err != nil {
					return nil, err
				}
				return json.Marshal(st)
			}
			if !exists {
				return nil, fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
			}
			var st sessionState
			if err := json.Unmarshal(cur, &st); err != nil {
				return nil, err
			}
			if st.SupersededEpoch == nil {
				st.SupersededEpoch = make(map[uint64]bool)
			}
			if st.RolledBackBr == nil {
				st.RolledBackBr = make(map[string]bool)
			}
			if st.Approvals == nil {
				st.Approvals = make(map[string]approvalBinding)
			}
			if err := fn(&st); err != nil {
				return nil, err
			}
			return json.Marshal(&st)
		})
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if createOnly {
		if _, exists := t.sessions[sessionID]; exists {
			return fmt.Errorf("%w: %s", ErrSessionExists, sessionID)
		}
		st := newSessionState()
		if err := fn(st); err != nil {
			return err
		}
		t.sessions[sessionID] = st
		return nil
	}
	st, ok := t.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	return fn(st)
}

// StartSession initializes a new session at epoch 1 on branch "main".
// Fails closed with ErrSessionExists if sessionID already exists (never wipes history).
func (t *Tracker) StartSession(ctx context.Context, sessionID string) (Checkpoint, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return Checkpoint{}, errors.New("session_id is required")
	}
	err := t.mutateSession(ctx, sid, true, func(_ *sessionState) error { return nil })
	if err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{SessionID: sid, Epoch: 1, ParentEpoch: 0, BranchID: "main"}, nil
}

// Advance moves the active branch to the next monotonic epoch.
func (t *Tracker) Advance(ctx context.Context, sessionID string) (Checkpoint, error) {
	var cp Checkpoint
	err := t.mutateSession(ctx, sessionID, false, func(st *sessionState) error {
		parent := st.ActiveEpoch
		st.MaxEpoch++
		st.ActiveEpoch = st.MaxEpoch
		cp = Checkpoint{
			SessionID:   sessionID,
			Epoch:       st.ActiveEpoch,
			ParentEpoch: parent,
			BranchID:    st.ActiveBranch,
		}
		return nil
	})
	return cp, err
}

// RollbackAndFork rewinds a session to toEpoch, marking the previous branch and
// all epochs > toEpoch as superseded, and opens a clean new forked branch.
func (t *Tracker) RollbackAndFork(ctx context.Context, sessionID string, toEpoch uint64, newBranchID string) (Checkpoint, error) {
	var cp Checkpoint
	err := t.mutateSession(ctx, sessionID, false, func(st *sessionState) error {
		if toEpoch == 0 || toEpoch > st.MaxEpoch {
			return fmt.Errorf("invalid rollback target epoch %d (max=%d)", toEpoch, st.MaxEpoch)
		}
		br := strings.TrimSpace(newBranchID)
		if br == "" {
			br = fmt.Sprintf("fork-%d", st.MaxEpoch+1)
		}
		if br == st.ActiveBranch || st.RolledBackBr[br] {
			return fmt.Errorf("cannot reuse active or previously rolled-back branch %q; choose a fresh branch name", br)
		}
		st.RolledBackBr[st.ActiveBranch] = true
		for e := toEpoch + 1; e <= st.MaxEpoch; e++ {
			st.SupersededEpoch[e] = true
		}
		st.MaxEpoch++
		st.ActiveEpoch = st.MaxEpoch
		st.ActiveBranch = br
		cp = Checkpoint{
			SessionID:   sessionID,
			Epoch:       st.ActiveEpoch,
			ParentEpoch: toEpoch,
			BranchID:    st.ActiveBranch,
		}
		return nil
	})
	return cp, err
}

// RecordApproval binds an approval token to its issuing epoch and branch.
func (t *Tracker) RecordApproval(ctx context.Context, sessionID, approvalID string, epoch uint64, branchID string) error {
	return t.mutateSession(ctx, sessionID, false, func(st *sessionState) error {
		st.Approvals[approvalID] = approvalBinding{Epoch: epoch, BranchID: branchID}
		return nil
	})
}

// ValidateCall requires exact equality with the active checkpoint epoch and branch,
// deterministically rejecting stale/future/superseded epochs and rolled-back approvals.
func (t *Tracker) ValidateCall(ctx context.Context, sessionID string, callEpoch uint64, branchID string, approvalID string) error {
	check := func(st *sessionState) error {
		if st.RolledBackBr[branchID] {
			return fmt.Errorf("%w: branch %q was rolled back (active=%q epoch=%d)", ErrStaleEpoch, branchID, st.ActiveBranch, st.ActiveEpoch)
		}
		if st.SupersededEpoch[callEpoch] || callEpoch != st.ActiveEpoch || branchID != st.ActiveBranch {
			return fmt.Errorf("%w: call epoch=%d branch=%q does not match active epoch=%d branch=%q",
				ErrStaleEpoch, callEpoch, branchID, st.ActiveEpoch, st.ActiveBranch)
		}
		if strings.TrimSpace(approvalID) != "" {
			ab, exists := st.Approvals[approvalID]
			if !exists {
				return fmt.Errorf("%w: unknown approval %q", ErrRolledBackApproval, approvalID)
			}
			if st.RolledBackBr[ab.BranchID] || st.SupersededEpoch[ab.Epoch] || ab.BranchID != st.ActiveBranch {
				return fmt.Errorf("%w: approval %q belonged to rolled-back branch %q (epoch %d)",
					ErrRolledBackApproval, approvalID, ab.BranchID, ab.Epoch)
			}
		}
		return nil
	}

	if t.be != nil {
		cur, exists, err := t.be.GetKV(ctx, kvNamespace, sessionID)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
		}
		var st sessionState
		if err := json.Unmarshal(cur, &st); err != nil {
			return err
		}
		return check(&st)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	return check(st)
}
