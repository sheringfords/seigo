package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/store"
)

// A call under the key of a pruned run is refused on every route, and nothing is sent.
func TestCallUnderAPrunedKeyIsRefused(t *testing.T) {
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			path, body := way(`{"order":"o1"}`)
			w := newIntentWorld(t, config.TargetConfig{})
			w.wants("the first call", w.post(path, body, "X-Seigo-Key", "k1"), http.StatusOK, "", 1)
			run := w.runs()[0]
			w.now = w.now.Add(40 * 24 * time.Hour)
			if err := store.PruneTestRuns(t.Context(), w.s.store, w.s.identity, w.now, run.ID); err != nil {
				t.Fatal(err)
			}
			got := w.wants("the same key", w.post(path, body, "X-Seigo-Key", "k1"), http.StatusConflict, feedback.CodeRunPruned, 1)
			if !strings.Contains(got.raw, run.ID) || !strings.Contains(got.raw, run.State) {
				t.Errorf("the refusal does not say what became of the run:\n%s", got.raw)
			}
			if n := len(w.runs()); n != 0 {
				t.Errorf("the refused call left %d runs", n)
			}
			w.wants("another key", w.post(path, body, "X-Seigo-Key", "k2"), http.StatusOK, "", 2)

			get := func(token string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodGet, "/v1/runs/"+run.ID, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				rec := httptest.NewRecorder()
				w.s.ServeHTTP(rec, r)
				return rec
			}
			if rec := get("agent-test-token"); rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), feedback.CodeRunPruned) {
				t.Errorf("GET of the run: %d %s", rec.Code, rec.Body)
			}
		})
	}
}

// Whoever could not see a run does not learn that it was there.
func TestPrunedRunIsShownToItsOwnerOnly(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{})
	left := store.RunRecord{ID: "r", State: store.StateVerified, TenantID: "default", PrincipalID: "agent-a"}
	cause := &store.PrunedError{Run: left}
	for _, c := range []struct {
		who  string
		p    authPrincipal
		want int
	}{
		{"its principal", authPrincipal{Enforced: true, Role: RoleAgent, Principal: "agent-a"}, http.StatusGone},
		{"another agent", authPrincipal{Enforced: true, Role: RoleAgent, Principal: "agent-b"}, http.StatusNotFound},
		{"an operator", authPrincipal{Enforced: true, Role: RoleOperator, Principal: "op"}, http.StatusGone},
	} {
		rec := httptest.NewRecorder()
		w.s.showPruned(rec, c.p, left, cause)
		if rec.Code != c.want {
			t.Errorf("%s: %d %s", c.who, rec.Code, rec.Body)
		}
	}
	foreign := left
	foreign.TenantID = "team"
	rec := httptest.NewRecorder()
	if w.s.showPruned(rec, authPrincipal{Enforced: true, Role: RoleOperator, Principal: "op"}, foreign, cause); rec.Code != http.StatusNotFound {
		t.Errorf("an operator of another tenant: %d %s", rec.Code, rec.Body)
	}
}

// The ledger of a session can name a run that was pruned since. The run was over, so its
// egress is settled, and the sweep goes on.
func TestSweepSettlesTheEgressOfAPrunedRun(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{})
	if err := w.s.abandon.EnsureCurrent(t.Context(), "s", 1); err != nil {
		t.Fatal(err)
	}
	at := w.now.UTC().Format(time.RFC3339Nano)
	for _, id := range []string{"sent", "cancelled"} {
		r := store.RunRecord{ID: id, ActionName: "a", IdempotencyKey: id, InputHash: "h", State: store.StateVerified, CreatedAt: at, UpdatedAt: at}
		if _, _, err := w.s.store.CreateRunWithEventIfNotExists(t.Context(), w.s.identity, r, store.AdmittedEvent(r, "test")); err != nil {
			t.Fatal(err)
		}
		if err := w.s.abandon.RegisterIntent(t.Context(), "s", id, 1, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.s.abandon.AdmitEgress(t.Context(), "s", "sent"); err != nil {
		t.Fatal(err)
	}
	if err := w.s.abandonEpoch(t.Context(), "supervisor", "s", 1, 2, "s@1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneTestRuns(t.Context(), w.s.store, w.s.identity, w.now.Add(40*24*time.Hour), "sent", "cancelled"); err != nil {
		t.Fatal(err)
	}
	if err := w.s.failCancelledIntents(t.Context(), "s"); err != nil {
		t.Fatal(err)
	}
	if l, err := w.s.abandon.Ledger(t.Context(), "s"); err != nil || l.Intents["sent"].Phase != epoch.PhaseSettled || l.Intents["cancelled"].Phase != epoch.PhaseCancelled {
		t.Errorf("%+v %v", l.Intents, err)
	}
}
