package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/tenancy"
	"github.com/sheringfords/seigo/internal/tx"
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

func TestChangesNonDefaultTenantSaga(t *testing.T) {
	w := newShadowWorld(t)
	// Add a global operator and an operator in a tenant name requiring escaping.
	w.opts.Auth.OperatorTokens["tok-global-op"] = "global-op"
	w.opts.Auth.PrincipalTenants["global-op"] = "default"
	w.opts.Auth.GlobalOperators = map[string]bool{"global-op": true}
	w.opts.Auth.OperatorTokens["tok-corp-op"] = "corp-op"
	w.opts.Auth.PrincipalTenants["corp-op"] = "acme corp"
	w.srv = New(w.opts)

	makeUncertain := func(tenant, bare string) string {
		t.Helper()
		scopedID := tenancy.Scope(tenant, bare)
		if _, err := w.srv.txCoord.Begin(t.Context(), scopedID); err != nil {
			t.Fatal(err)
		}
		if err := w.srv.txCoord.AddStep(t.Context(), scopedID, tx.Step{ID: "s1", Action: "refund", CompensateAction: "undo_refund"}); err != nil {
			t.Fatal(err)
		}
		raw, exists, err := w.srv.store.GetKV(t.Context(), "sagas", scopedID)
		if err != nil || !exists {
			t.Fatalf("get saga kv: exists=%v err=%v", exists, err)
		}
		var saga tx.Saga
		if err := json.Unmarshal(raw, &saga); err != nil {
			t.Fatal(err)
		}
		saga.State = tx.StateCompensationUncertain
		saga.Steps["s1"].State = tx.StepCompensationUncertain
		updated, err := json.Marshal(&saga)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.srv.store.UpdateKV(t.Context(), "sagas", scopedID, func([]byte, bool) ([]byte, error) { return updated, nil }); err != nil {
			t.Fatal(err)
		}
		return scopedID
	}

	acmeID := makeUncertain("acme", "tx-uncertain-1")
	corpID := makeUncertain("acme corp", "tx-uncertain-2")

	// Tenant operator ("foreign-steward" in tenant "acme") sees and opens acme's saga.
	r := w.do("foreign-steward", "GET", "/v1/changes", "")
	if r.code != 200 {
		t.Fatalf("list acme: %d %s", r.code, r.raw)
	}
	var l change.List
	if err := json.Unmarshal(r.raw, &l); err != nil {
		t.Fatal(err)
	}
	if len(l.Changes) != 1 || l.Changes[0].ID != acmeID || l.Changes[0].Tenant != "acme" || !l.Changes[0].Waits {
		t.Fatalf("unexpected acme list: %+v", l)
	}

	escapedAcme := "/v1/changes/" + url.PathEscape(acmeID)
	r = w.do("foreign-steward", "GET", escapedAcme, "")
	if r.code != 200 {
		t.Fatalf("open escaped %s: %d %s", escapedAcme, r.code, r.raw)
	}
	var d change.Detail
	if err := json.Unmarshal(r.raw, &d); err != nil {
		t.Fatal(err)
	}
	if d.Change.ID != acmeID || d.Transaction == nil || d.Transaction.State != tx.StateCompensationUncertain {
		t.Fatalf("unexpected detail: %+v", d)
	}

	// Tenant with spaces requiring escaping.
	escapedCorp := "/v1/changes/" + url.PathEscape(corpID)
	r = w.do("", "GET", escapedCorp, "", "Authorization", "Bearer tok-corp-op")
	if r.code != 200 {
		t.Fatalf("open escaped corp %s: %d %s", escapedCorp, r.code, r.raw)
	}
	// Global operator can open both.
	for _, path := range []string{escapedAcme, escapedCorp} {
		if r := w.do("", "GET", path, "", "Authorization", "Bearer tok-global-op"); r.code != 200 {
			t.Fatalf("global-op open %s: %d %s", path, r.code, r.raw)
		}
	}

	// Default-tenant operator cannot open acme's saga.
	if r := w.do("operator", "GET", escapedAcme, ""); r.code != 404 {
		t.Fatalf("default-tenant operator opened acme saga: %d %s", r.code, r.raw)
	}
	// Unescaped slashes must not match /v1/changes/{id}.
	if r := w.do("foreign-steward", "GET", "/v1/changes/"+acmeID, ""); r.code != 404 {
		t.Fatalf("unescaped path matched: %d %s", r.code, r.raw)
	}
}

func TestChangesSagaReadAndDecodeErrors(t *testing.T) {
	t.Run("corrupt saga JSON fails inbox and detail", func(t *testing.T) {
		w := newShadowWorld(t)
		if err := w.srv.store.UpdateKV(t.Context(), "sagas", "tx-corrupt", func([]byte, bool) ([]byte, error) {
			return []byte("{not-json"), nil
		}); err != nil {
			t.Fatal(err)
		}
		if r := w.do("operator", "GET", "/v1/changes", ""); r.code != http.StatusInternalServerError {
			t.Fatalf("GET /v1/changes with corrupt saga: got %d %s, want 500", r.code, r.raw)
		}
		if r := w.do("operator", "GET", "/v1/changes/tx-corrupt", ""); r.code != http.StatusInternalServerError {
			t.Fatalf("GET /v1/changes/tx-corrupt: got %d %s, want 500", r.code, r.raw)
		}
		if r := w.do("operator", "GET", "/v1/tx", ""); r.code != http.StatusInternalServerError {
			t.Fatalf("GET /v1/tx with corrupt saga: got %d %s, want 500", r.code, r.raw)
		}
	})

	t.Run("corrupt saga in one tenant does not break another tenant inbox and logs key", func(t *testing.T) {
		w := newShadowWorld(t)
		var warnBuf strings.Builder
		w.opts.Warnings = &warnBuf
		w.srv = New(w.opts)

		badKey := tenancy.Scope("acme", "tx-bad")
		if err := w.srv.store.UpdateKV(t.Context(), "sagas", badKey, func([]byte, bool) ([]byte, error) {
			return []byte("{corrupt"), nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.srv.txCoord.Begin(t.Context(), "tx-default-ok"); err != nil {
			t.Fatal(err)
		}

		// Default-tenant operator's inbox and tx list succeed despite acme's corrupt row.
		r := w.do("operator", "GET", "/v1/changes", "")
		if r.code != http.StatusOK {
			t.Fatalf("default-tenant GET /v1/changes with acme corrupt saga: got %d %s, want 200", r.code, r.raw)
		}
		var l change.List
		if err := json.Unmarshal(r.raw, &l); err != nil {
			t.Fatal(err)
		}
		if len(l.Changes) != 1 || l.Changes[0].ID != "tx-default-ok" {
			t.Fatalf("unexpected default-tenant list: %+v", l)
		}
		if r := w.do("operator", "GET", "/v1/tx", ""); r.code != http.StatusOK {
			t.Fatalf("default-tenant GET /v1/tx: got %d %s, want 200", r.code, r.raw)
		}

		// Acme operator fails closed with 500, and server warnings log the corrupt key.
		if r := w.do("foreign-steward", "GET", "/v1/changes", ""); r.code != http.StatusInternalServerError {
			t.Fatalf("acme GET /v1/changes with acme corrupt saga: got %d %s, want 500", r.code, r.raw)
		}
		if !strings.Contains(warnBuf.String(), badKey) {
			t.Fatalf("expected server warnings to name corrupt key %q, got %q", badKey, warnBuf.String())
		}
	})

	t.Run("failing saga backend fails inbox", func(t *testing.T) {
		w := newShadowWorld(t)
		// Close the underlying store so ListKV fails on the saga coordinator while
		// confirming GET /v1/changes never returns a clean HTTP 200 empty inbox.
		if err := w.srv.store.Close(); err != nil {
			t.Fatal(err)
		}
		if r := w.do("operator", "GET", "/v1/changes", ""); r.code != http.StatusInternalServerError {
			t.Fatalf("GET /v1/changes with failing store: got %d %s, want 500", r.code, r.raw)
		}
	})
}
