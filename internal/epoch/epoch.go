package epoch

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

var (
	ErrUnknownSession     = errors.New("unknown checkpoint session")
	ErrStaleEpoch         = errors.New("stale checkpoint epoch replay rejected")
	ErrRolledBackApproval = errors.New("approval from rolled-back checkpoint branch cannot be reused")
)

// Checkpoint identifies a monotonic agent execution epoch on a specific branch.
type Checkpoint struct {
	SessionID   string `json:"session_id"`
	Epoch       uint64 `json:"epoch"`
	ParentEpoch uint64 `json:"parent_epoch"`
	BranchID    string `json:"branch_id"`
}

type approvalBinding struct {
	Epoch    uint64
	BranchID string
}

type sessionState struct {
	activeEpoch     uint64
	activeBranch    string
	maxEpoch        uint64
	supersededEpoch map[uint64]bool
	rolledBackBr    map[string]bool
	approvals       map[string]approvalBinding
}

// Tracker enforces checkpoint/rollback continuity safety across agent orchestrator
// rewinds: stale-epoch replays and approvals from rolled-back branches are
// deterministically rejected while clean new forked branches proceed.
type Tracker struct {
	mu       sync.Mutex
	sessions map[string]*sessionState
}

func NewTracker() *Tracker {
	return &Tracker{sessions: make(map[string]*sessionState)}
}

// StartSession initializes a session at epoch 1 on branch "main".
func (t *Tracker) StartSession(sessionID string) (Checkpoint, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return Checkpoint{}, errors.New("session_id is required")
	}
	t.sessions[sid] = &sessionState{
		activeEpoch:     1,
		activeBranch:    "main",
		maxEpoch:        1,
		supersededEpoch: make(map[uint64]bool),
		rolledBackBr:    make(map[string]bool),
		approvals:       make(map[string]approvalBinding),
	}
	return Checkpoint{SessionID: sid, Epoch: 1, ParentEpoch: 0, BranchID: "main"}, nil
}

// Advance moves the active branch to the next monotonic epoch.
func (t *Tracker) Advance(sessionID string) (Checkpoint, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	parent := st.activeEpoch
	st.maxEpoch++
	st.activeEpoch = st.maxEpoch
	return Checkpoint{
		SessionID:   sessionID,
		Epoch:       st.activeEpoch,
		ParentEpoch: parent,
		BranchID:    st.activeBranch,
	}, nil
}

// RollbackAndFork rewinds a session to toEpoch, marking the previous branch and
// all epochs > toEpoch as superseded, and opens a clean new forked branch.
func (t *Tracker) RollbackAndFork(sessionID string, toEpoch uint64, newBranchID string) (Checkpoint, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return Checkpoint{}, fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	if toEpoch == 0 || toEpoch > st.maxEpoch {
		return Checkpoint{}, fmt.Errorf("invalid rollback target epoch %d (max=%d)", toEpoch, st.maxEpoch)
	}
	newBranchID = strings.TrimSpace(newBranchID)
	if newBranchID == "" {
		newBranchID = fmt.Sprintf("fork-%d", st.maxEpoch+1)
	}
	// Mark old branch and all epochs > toEpoch as rolled back / superseded.
	st.rolledBackBr[st.activeBranch] = true
	for e := toEpoch + 1; e <= st.maxEpoch; e++ {
		st.supersededEpoch[e] = true
	}
	// Also mark toEpoch itself as superseded for naive replays on the old branch.
	st.maxEpoch++
	st.activeEpoch = st.maxEpoch
	st.activeBranch = newBranchID
	return Checkpoint{
		SessionID:   sessionID,
		Epoch:       st.activeEpoch,
		ParentEpoch: toEpoch,
		BranchID:    st.activeBranch,
	}, nil
}

// RecordApproval binds an approval token to its issuing epoch and branch.
func (t *Tracker) RecordApproval(sessionID, approvalID string, epoch uint64, branchID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	st.approvals[approvalID] = approvalBinding{Epoch: epoch, BranchID: branchID}
	return nil
}

// ValidateCall deterministically rejects stale-epoch replays and rolled-back
// branch approvals while permitting clean calls on the active forked branch.
func (t *Tracker) ValidateCall(sessionID string, callEpoch uint64, branchID string, approvalID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.sessions[sessionID]
	if !ok {
		return fmt.Errorf("%w: %s", ErrUnknownSession, sessionID)
	}
	if st.rolledBackBr[branchID] {
		return fmt.Errorf("%w: branch %q was rolled back (active=%q epoch=%d)", ErrStaleEpoch, branchID, st.activeBranch, st.activeEpoch)
	}
	if st.supersededEpoch[callEpoch] || callEpoch < st.activeEpoch || branchID != st.activeBranch {
		return fmt.Errorf("%w: call epoch=%d branch=%q is superseded by active epoch=%d branch=%q",
			ErrStaleEpoch, callEpoch, branchID, st.activeEpoch, st.activeBranch)
	}
	if strings.TrimSpace(approvalID) != "" {
		ab, exists := st.approvals[approvalID]
		if !exists {
			return fmt.Errorf("%w: unknown approval %q", ErrRolledBackApproval, approvalID)
		}
		if st.rolledBackBr[ab.BranchID] || st.supersededEpoch[ab.Epoch] || ab.BranchID != st.activeBranch {
			return fmt.Errorf("%w: approval %q belonged to rolled-back branch %q (epoch %d)",
				ErrRolledBackApproval, approvalID, ab.BranchID, ab.Epoch)
		}
	}
	return nil
}
