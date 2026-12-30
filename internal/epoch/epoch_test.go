package epoch_test

import (
	"errors"
	"testing"

	"github.com/sheringfords/seigo/internal/epoch"
)

func TestRollbackRejectsStaleEpochAndRolledBackApprovalsAllowsCleanFork(t *testing.T) {
	tr := epoch.NewTracker()
	cp1, err := tr.StartSession(t.Context(), "sess_1")
	if err != nil {
		t.Fatal(err)
	}
	cp2, _ := tr.Advance(t.Context(), "sess_1")
	_ = tr.RecordApproval(t.Context(), "sess_1", "appr_old", cp2.Epoch, cp2.BranchID)

	// Rewind to epoch 1 and fork branch "fork-clean".
	forkCP, err := tr.RollbackAndFork(t.Context(), "sess_1", cp1.Epoch, "fork-clean")
	if err != nil {
		t.Fatalf("RollbackAndFork: %v", err)
	}
	if forkCP.ParentEpoch != cp1.Epoch || forkCP.BranchID != "fork-clean" {
		t.Fatalf("unexpected fork checkpoint: %+v", forkCP)
	}

	// Naive replay from superseded epoch 2 on old branch MUST be rejected!
	if err := tr.ValidateCall(t.Context(), "sess_1", cp2.Epoch, cp2.BranchID, ""); !errors.Is(err, epoch.ErrStaleEpoch) {
		t.Fatalf("expected ErrStaleEpoch for superseded epoch 2, got %v", err)
	}
	// Naive replay from epoch 1 on old branch MUST be rejected!
	if err := tr.ValidateCall(t.Context(), "sess_1", cp1.Epoch, cp1.BranchID, ""); !errors.Is(err, epoch.ErrStaleEpoch) {
		t.Fatalf("expected ErrStaleEpoch for rolled-back branch, got %v", err)
	}
	// Reusing approval from rolled-back branch on the new fork MUST be rejected!
	if err := tr.ValidateCall(t.Context(), "sess_1", forkCP.Epoch, forkCP.BranchID, "appr_old"); !errors.Is(err, epoch.ErrRolledBackApproval) {
		t.Fatalf("expected ErrRolledBackApproval, got %v", err)
	}
	// Clean call on new forked branch with fresh approval MUST succeed!
	_ = tr.RecordApproval(t.Context(), "sess_1", "appr_new", forkCP.Epoch, forkCP.BranchID)
	if err := tr.ValidateCall(t.Context(), "sess_1", forkCP.Epoch, forkCP.BranchID, "appr_new"); err != nil {
		t.Fatalf("expected clean forked branch call to succeed, got %v", err)
	}
}
