package server

// Multi-probe witness conflict escalation through the real /probe route
// (Phase A item 5): a primary probe that sees the refund and a ledger
// witness that does not leave the run UNCERTAIN with CONFLICTING_EVIDENCE
// in a signed event, and nothing is re-dispatched.
//
// Evidence class: implementation (real handler, real HTTP probes, SQLite).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

func TestWitnessConflict_ProbeKeepsRunUncertain(t *testing.T) {
	var dispatched atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dispatched.Add(1)
		// Drop the connection after the request arrived: the outcome is unknown.
		hj, _ := w.(http.Hijacker)
		c, _, _ := hj.Hijack()
		_ = c.Close()
	}))
	defer upstream.Close()
	refundsAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"committed"}`)) }))
	defer refundsAPI.Close()
	ledger := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer ledger.Close()

	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
		BaseURL: upstream.URL,
		Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: refundsAPI.URL + "/refunds/{{.run_id}}",
			Witnesses: []config.ReconcileConfig{{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: ledger.URL + "/entries/{{.run_id}}"}}},
	}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	e := &rbacEnv{s: s, ts: ts, applied: &dispatched}

	e.do(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", `{"order":"o-1","amount":5}`)
	runs, _ := s.store.ListRuns(context.Background(), 1)
	if len(runs) != 1 || runs[0].State != store.StateUncertain {
		t.Fatalf("setup: want one UNCERTAIN run, got %+v", runs)
	}
	id := runs[0].ID
	st, body := e.do(t, http.MethodPost, "/v1/runs/"+id+"/probe", "operator-test-token", nil)
	if st != http.StatusBadGateway {
		t.Fatalf("conflicting witnesses: want 502 (inconclusive), got %d %v", st, body)
	}
	if got := mustRun(t, e, id).State; got != store.StateUncertain {
		t.Fatalf("run left UNCERTAIN on conflicting evidence: %s", got)
	}
	if dispatched.Load() != 1 {
		t.Fatalf("re-dispatched on conflicting evidence: %d", dispatched.Load())
	}
	evs, _ := s.store.ListEvents(context.Background(), id)
	found := false
	for _, ev := range evs {
		if strings.Contains(ev.Summary, reconcile.ReasonConflictingEvidence) {
			found = true
		}
		if r, ok := ev.Details["reason"].(string); ok && strings.HasPrefix(r, reconcile.ReasonConflictingEvidence) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no signed event records CONFLICTING_EVIDENCE: %+v", evs)
	}
}
