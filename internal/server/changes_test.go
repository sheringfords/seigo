package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
)

// One list shows held calls and shadow sessions, to operators of the tenant
// only.
func TestChangesList(t *testing.T) {
	w := newShadowWorld(t)
	stripe := w.cfg.Targets["stripe"]
	stripe.Policy.RequireApprovalIf = []string{"amount > 100"}
	support := w.cfg.Shadow.Apps["support"]
	support.API = nil // so that the target takes direct calls
	w.cfg.Shadow.Apps = map[string]config.ShadowApp{"support": support}
	w.srv = New(w.opts)
	held := w.do("agent", "POST", "/proxy/stripe/v1/refunds", `{"amount":500,"card":"4242"}`, "Content-Type", "application/json", "Idempotency-Key", "k1")
	runID := ""
	list := func(who string) change.List {
		t.Helper()
		r := w.do(who, "GET", "/v1/changes", "")
		if r.code != 200 {
			t.Fatalf("%s: %d %s", who, r.code, r.raw)
		}
		var l change.List
		if err := json.Unmarshal(r.raw, &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	id, _ := w.create("support")
	l := list("operator")
	if len(l.Changes) != 2 || l.Waiting != 1 || l.Changes[0].Status != change.StatusApproval || l.Changes[1].ID != id || l.Changes[0].Title != "stripe: POST /v1/refunds" {
		t.Fatalf("held %d: %+v", held.code, l)
	}
	runID = l.Changes[0].ID
	if l := list("foreign-steward"); len(l.Changes) != 0 {
		t.Fatalf("another tenant sees %+v", l)
	}
	for _, path := range []string{"/v1/changes", "/v1/changes/" + runID, "/v1/changes/" + id} {
		if r := w.do("agent", "GET", path, ""); r.code != 403 {
			t.Errorf("an agent reads %s: %d", path, r.code)
		}
		rec := httptest.NewRecorder()
		w.srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 401 {
			t.Errorf("anybody reads %s: %d", path, rec.Code)
		}
	}
	for _, one := range []string{runID, id} {
		if r := w.do("foreign-steward", "GET", "/v1/changes/"+one, ""); r.code != 404 {
			t.Errorf("another tenant reads %s: %d %s", one, r.code, r.raw)
		}
		r := w.do("operator", "GET", "/v1/changes/"+one, "")
		var d change.Detail
		if err := json.Unmarshal(r.raw, &d); err != nil || r.code != 200 || d.Change.ID != one || (d.Run == nil) == (d.Session == nil) {
			t.Errorf("%s: %d %v %s", one, r.code, err, r.raw)
		}
	}
	if r := w.do("operator", "GET", "/v1/changes/run_none", ""); r.code != 404 {
		t.Errorf("unknown: %d", r.code)
	}
}
