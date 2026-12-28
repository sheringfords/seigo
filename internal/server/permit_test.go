package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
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

// One claim sends one request, however many goroutines hold it, and a claim that
// is void sends none.
func TestDispatchClaimSendsOnce(t *testing.T) {
	var sent atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	target := config.TargetConfig{BaseURL: upstream.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": target}}, Auth: AuthConfig{
		AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor"}}})
	ctx := context.Background()
	claimed := func(id string) (store.RunRecord, *permit.DispatchClaim) {
		t.Helper()
		run := store.RunRecord{ID: id, ActionName: "http:pay", IdempotencyKey: "key-" + id, InputHash: "hash-" + id, State: store.StatePending,
			Inputs: map[string]string{"_target": "pay"}, CreatedAt: s.nowUTC(), UpdatedAt: s.nowUTC()}
		if err := s.store.CreateRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		claim, err := permit.Dispatch(ctx, s.store, &run, store.StatePending, permit.Lease{Owner: s.ownerID, ExpiresAt: s.now().Add(time.Minute).Format(time.RFC3339Nano), Now: s.nowUTC()})
		if err != nil || claim == nil {
			t.Fatalf("claim: %v %v", claim, err)
		}
		return run, claim
	}
	send := func(run store.RunRecord, claim *permit.DispatchClaim) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.dispatchRESTClaimed(w, ctx, run, claim, target, http.MethodPost, upstream.URL+"/charge", "application/json", []byte(`{}`), false, nil)
		return w
	}
	state := func(id string) string {
		t.Helper()
		run, err := s.store.GetRunByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return run.State
	}

	run, claim := claimed("once")
	var wg sync.WaitGroup
	var ok atomic.Int64
	for range 8 {
		wg.Go(func() {
			if send(run, claim).Code == http.StatusOK {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if sent.Load() != 1 || ok.Load() != 1 || state("once") != store.StateReported {
		t.Fatalf("sent %d times, %d answers, state %s", sent.Load(), ok.Load(), state("once"))
	}

	// No claim, and one of another run: refused, and the run is settled.
	run, _ = claimed("without")
	if w := send(run, nil); w.Code != http.StatusConflict || state("without") != store.StateFailed {
		t.Fatalf("no claim: %d %s, state %s", w.Code, w.Body, state("without"))
	}
	// Another server starts between the claim and the call.
	run, claim = claimed("old-life")
	if err := s.authority.Start(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if w := send(run, claim); w.Code != http.StatusConflict || state("old-life") != store.StateFailed {
		t.Fatalf("a claim of the life before: %d %s, state %s", w.Code, w.Body, state("old-life"))
	}
	settled, _ := s.store.GetRunByID(ctx, "old-life")
	if feedback.RefusedBefore(*settled) != feedback.CodeClaimRefused {
		t.Fatalf("the refusal is not told as one: %q", settled.ErrorSummary)
	}
	if sent.Load() != 1 {
		t.Fatalf("sent %d times", sent.Load())
	}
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
