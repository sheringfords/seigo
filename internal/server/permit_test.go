package server

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/store"
)

// approvalOf redeems a new token of approver for run, as the approve endpoint does.
func approvalOf(t *testing.T, s *Server, run store.RunRecord, approver string) *permit.ApprovalPermit {
	t.Helper()
	p, err := permit.Redeem(context.Background(), s.store, permit.Approval{TokenID: "test-" + newRunID(), RunID: run.ID, InputHash: run.InputHash, Approver: approver})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestApprovalPermitDispatchesOnce(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"gated": {RequireApproval: true}})
	run := store.RunRecord{ID: "r", InputHash: "h"}
	p := approvalOf(t, e.s, run, "supervisor")
	if err := p.Use(run, "supervisor"); err != nil {
		t.Fatal(err)
	}
	for _, given := range []*permit.ApprovalPermit{nil, p} {
		_, status, err := e.s.dispatchApprovedProxyRun(context.Background(), run, given, "gated", "supervisor")
		if status != http.StatusConflict || !errors.Is(err, permit.ErrNone) && !errors.Is(err, permit.ErrUsed) {
			t.Fatalf("dispatch without a permit that is good: %d %v", status, err)
		}
	}
}
