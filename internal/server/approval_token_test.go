package server

// Signed one-shot approval tokens and tenant-scoped operator RBAC
// (Phase A item 4).
//
// Evidence class: implementation, through the real HTTP handlers, real
// Ed25519 signing and a real SQLite store; the upstream counts executions.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type rbacEnv struct {
	s       *Server
	ts      *httptest.Server
	applied *atomic.Int64
}

func newRBACEnv(t *testing.T) *rbacEnv {
	t.Helper()
	return newRBACEnvOn(t, nil)
}

// newRBACEnvOn is newRBACEnv on this store, or on a new SQLite database.
func newRBACEnvOn(t *testing.T, be store.Backend) *rbacEnv {
	t.Helper()
	applied := &atomic.Int64{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(upstream.Close)
	s := v07Server(t, Options{
		Store:  be,
		Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {BaseURL: upstream.URL, RequireApproval: true}}},
		Auth: AuthConfig{
			AgentTokens:      map[string]string{"t-acme-agent": "acme-agent", "t-globex-agent": "globex-agent"},
			OperatorTokens:   map[string]string{"t-acme-op": "acme-op", "t-acme-op2": "acme-op2", "t-globex-op": "globex-op", "t-root": "root"},
			PrincipalTenants: map[string]string{"acme-agent": "acme", "acme-op": "acme", "acme-op2": "acme", "globex-agent": "globex", "globex-op": "globex", "root": "default"},
			GlobalOperators:  map[string]bool{"root": true},
		},
	})
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return &rbacEnv{s: s, ts: ts, applied: applied}
}

func (e *rbacEnv) do(t *testing.T, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := testintent.Do(e.ts.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

// submit creates one AWAITING_APPROVAL run as agentToken and returns its ID.
func (e *rbacEnv) submit(t *testing.T, agentToken, order string) string {
	t.Helper()
	return e.submitKeyed(t, agentToken, order, "refund-of-"+order)
}

// submitKeyed submits with an explicit idempotency key, so two runs can
// carry the same descriptor (input hash).
func (e *rbacEnv) submitKeyed(t *testing.T, agentToken, order, key string) string {
	t.Helper()
	before, _ := e.s.store.ListRuns(context.Background(), 1000)
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/proxy/payments/refunds", strings.NewReader(`{"order":"`+order+`","amount":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+agentToken)
	req.Header.Set("Idempotency-Key", key)
	if resp, err := testintent.Do(e.ts.Client(), req); err == nil {
		_ = resp.Body.Close()
	}
	after, _ := e.s.store.ListRuns(context.Background(), 1000)
	if len(after) != len(before)+1 {
		t.Fatalf("submit %s: no new run", order)
	}
	run := after[0]
	if run.State != store.StateAwaitingApproval {
		t.Fatalf("run %s state %s", run.ID, run.State)
	}
	return run.ID
}

// submitNoFatal is submit for use off the test goroutine: it returns ""
// instead of failing the test.
func (e *rbacEnv) submitNoFatal(agentToken, order string) string {
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/proxy/payments/refunds", strings.NewReader(`{"order":"`+order+`","amount":5}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+agentToken)
	resp, err := testintent.Do(e.ts.Client(), req)
	if err != nil {
		return ""
	}
	_ = resp.Body.Close()
	runs, err := e.s.store.ListRuns(context.Background(), 1)
	if err != nil || len(runs) == 0 {
		return ""
	}
	return runs[0].ID
}

func (e *rbacEnv) mint(t *testing.T, runID, opToken string) string {
	t.Helper()
	st, body := e.do(t, http.MethodPost, "/v1/runs/"+runID+"/approval-token", opToken, nil)
	if st != http.StatusOK {
		t.Fatalf("mint: %d %v", st, body)
	}
	return body["approval_token"].(string)
}

func (e *rbacEnv) state(t *testing.T, runID string) string {
	t.Helper()
	r, err := e.s.store.GetRunByID(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	return r.State
}

// Both databases keep the same promises about a token: its one use, its run, its
// approver and its end.
func TestApprovalToken_OneShotBoundToRunApproverAndIncarnation(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		approvalTokenIsOneShot(t, newRBACEnvOn(t, open()))
	})
}

func approvalTokenIsOneShot(t *testing.T, e *rbacEnv) {
	a := e.submit(t, "t-acme-agent", "o-1")
	b := e.submit(t, "t-acme-agent", "o-2")
	tokA := e.mint(t, a, "t-acme-op")

	// Cross-run substitution: A's token cannot approve B.
	if st, body := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": tokA}); st != http.StatusForbidden || body["error"] != "approval_token_invalid" {
		t.Fatalf("cross-run token: %d %v", st, body)
	}
	// Same descriptor, different run: the token is bound to run_id, not
	// only to the input hash.
	a2 := e.submitKeyed(t, "t-acme-agent", "o-1", "second-refund-of-o-1")
	if mustRun(t, e, a2).InputHash != mustRun(t, e, a).InputHash {
		t.Fatal("test setup: expected identical input hashes")
	}
	if st, body := e.do(t, http.MethodPost, "/v1/runs/"+a2+"/approve", "t-acme-op", map[string]any{"approval_token": tokA}); st != http.StatusForbidden || body["error"] != "approval_token_invalid" {
		t.Fatalf("token for a run with the same descriptor: %d %v", st, body)
	}
	// Another approver cannot present it.
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+a+"/approve", "t-acme-op2", map[string]any{"approval_token": tokA}); st != http.StatusForbidden {
		t.Fatalf("token presented by another approver: %d", st)
	}
	// A forged payload (run_id swapped, signature kept) is rejected.
	parts := strings.Split(tokA, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[0])
	forged := base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), a, b, 1))) + "." + parts[1]
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": forged}); st != http.StatusForbidden {
		t.Fatalf("forged token: %d", st)
	}
	if e.applied.Load() != 0 || e.state(t, b) != store.StateAwaitingApproval || e.state(t, a2) != store.StateAwaitingApproval {
		t.Fatalf("rejected tokens had an effect: applied=%d state=%s", e.applied.Load(), e.state(t, b))
	}

	// The valid token approves A exactly once.
	if st, body := e.do(t, http.MethodPost, "/v1/runs/"+a+"/approve", "t-acme-op", map[string]any{"approval_token": tokA}); st != http.StatusOK {
		t.Fatalf("approve with token: %d %v", st, body)
	}
	if e.applied.Load() != 1 {
		t.Fatalf("applied=%d", e.applied.Load())
	}
	evs, _ := e.s.store.ListEvents(context.Background(), a)
	var consumed int
	for _, ev := range evs {
		if ev.EventType == EventApprovalTokenConsumed && ev.Details["presented"] == true && ev.Actor == "acme-op" {
			consumed++
		}
	}
	if consumed != 1 {
		t.Fatalf("want one signed approval_token_consumed event, got %d", consumed)
	}

	// Reuse: a token whose jti was consumed is refused even while its run
	// is still awaiting approval.
	tokB := e.mint(t, b, "t-acme-op")
	p, err := e.s.verifyApprovalToken(context.Background(), tokB, mustRun(t, e, b), "acme-op")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := permit.Redeem(context.Background(), e.s.store, permit.Approval{TokenID: p.JTI, RunID: p.RunID, InputHash: p.InputHash, Approver: p.Approver}); err != nil {
		t.Fatal(err)
	}
	if st, body := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": tokB}); st != http.StatusConflict || body["error"] != "approval_token_reused" {
		t.Fatalf("reused token: %d %v", st, body)
	}
	if e.applied.Load() != 1 || e.state(t, b) != store.StateAwaitingApproval {
		t.Fatal("reused token had an effect")
	}

	// Rotated authority incarnation and expiry invalidate a token.
	tokB2 := e.mint(t, b, "t-acme-op")
	if err := e.s.authority.Start(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": tokB2}); st != http.StatusForbidden {
		t.Fatalf("token from an older authority incarnation: %d", st)
	}
	// So does another signing key, which is what an operator can rotate.
	tokB2, old := e.mint(t, b, "t-acme-op"), e.s.identity
	next, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.s.identity = next
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": tokB2}); st != http.StatusForbidden {
		t.Fatalf("token of the old signing key: %d", st)
	}
	e.s.identity = old
	tokB3 := e.mint(t, b, "t-acme-op")
	e.s.nowFn = func() time.Time { return time.Now().Add(time.Hour) }
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", map[string]any{"approval_token": tokB3}); st != http.StatusForbidden {
		t.Fatalf("expired token: %d", st)
	}
	if e.applied.Load() != 1 || e.state(t, b) != store.StateAwaitingApproval {
		t.Fatalf("a refused token had an effect: applied=%d state=%s", e.applied.Load(), e.state(t, b))
	}
	e.s.nowFn = nil
	// A changed descriptor (input hash) invalidates a token.
	tokB4 := e.mint(t, b, "t-acme-op")
	other := mustRun(t, e, b)
	other.InputHash = "sha256:different"
	if _, err := e.s.verifyApprovalToken(context.Background(), tokB4, other, "acme-op"); err == nil {
		t.Fatal("token accepted for a run whose input hash changed")
	}
	// Without a token, approval mints and consumes one internally.
	if st, body := e.do(t, http.MethodPost, "/v1/runs/"+b+"/approve", "t-acme-op", nil); st != http.StatusOK {
		t.Fatalf("approve without token: %d %v", st, body)
	}
	if e.applied.Load() != 2 {
		t.Fatalf("applied=%d", e.applied.Load())
	}
}

func mustRun(t *testing.T, e *rbacEnv, id string) store.RunRecord {
	t.Helper()
	r, err := e.s.store.GetRunByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return *r
}

func TestOperatorRBAC_TenantScopedByDefaultGlobalByOptIn(t *testing.T) {
	e := newRBACEnv(t)
	acmeRun := e.submit(t, "t-acme-agent", "o-1")
	globexRun := e.submit(t, "t-globex-agent", "o-2")

	listIDs := func(tok string) map[string]bool {
		st, body := e.do(t, http.MethodGet, "/v1/runs", tok, nil)
		if st != http.StatusOK {
			t.Fatalf("list: %d", st)
		}
		ids := map[string]bool{}
		runs, _ := body["runs"].([]any)
		for _, r := range runs {
			ids[r.(map[string]any)["ID"].(string)] = true
		}
		return ids
	}
	if ids := listIDs("t-globex-op"); ids[acmeRun] || !ids[globexRun] {
		t.Fatalf("globex operator list: %v", ids)
	}
	if ids := listIDs("t-acme-op"); !ids[acmeRun] || ids[globexRun] {
		t.Fatalf("acme operator list: %v", ids)
	}
	if ids := listIDs("t-root"); !ids[acmeRun] || !ids[globexRun] {
		t.Fatalf("global operator list: %v", ids)
	}

	// Every per-run operator route answers 404 across tenants.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/v1/runs/" + acmeRun},
		{http.MethodPost, "/v1/runs/" + acmeRun + "/approve"},
		{http.MethodPost, "/v1/runs/" + acmeRun + "/approval-token"},
		{http.MethodPost, "/v1/runs/" + acmeRun + "/reconcile"},
		{http.MethodPost, "/v1/runs/" + acmeRun + "/probe"},
		{http.MethodGet, "/v1/runs/" + acmeRun + "/proof"},
		{http.MethodGet, "/v1/runs/" + acmeRun + "/receipt"},
	} {
		var body any
		if strings.HasSuffix(c.path, "/reconcile") {
			body = map[string]any{"disposition": "CONFIRMED_ABSENT", "reason": "x"}
		}
		if st, b := e.do(t, c.method, c.path, "t-globex-op", body); st != http.StatusNotFound {
			t.Fatalf("%s %s across tenants: want 404, got %d %v", c.method, c.path, st, b)
		}
	}
	if e.applied.Load() != 0 || e.state(t, acmeRun) != store.StateAwaitingApproval {
		t.Fatal("cross-tenant operator affected the run")
	}
	// A token minted by the right tenant's operator is still bound to that
	// operator: the other tenant cannot use it either.
	tok := e.mint(t, acmeRun, "t-acme-op")
	if st, _ := e.do(t, http.MethodPost, "/v1/runs/"+acmeRun+"/approve", "t-globex-op", map[string]any{"approval_token": tok}); st != http.StatusNotFound {
		t.Fatalf("cross-tenant approve with stolen token: %d", st)
	}
	// The global operator may act across tenants.
	if st, b := e.do(t, http.MethodPost, "/v1/runs/"+globexRun+"/approve", "t-root", nil); st != http.StatusOK {
		t.Fatalf("global operator approve: %d %v", st, b)
	}
	if e.applied.Load() != 1 {
		t.Fatalf("applied=%d", e.applied.Load())
	}
}

func TestOperatorRBAC_EventStreamIsTenantScoped(t *testing.T) {
	e := newRBACEnv(t)
	read := func(tok string, during func() string) (string, string) {
		created := make(chan string, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.ts.URL+"/v1/events", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := testintent.Do(e.ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out strings.Builder
		sc := bufio.NewScanner(resp.Body)
		connected := false
		for sc.Scan() {
			line := sc.Text()
			out.WriteString(line + "\n")
			if !connected && strings.HasPrefix(line, ": connected") {
				connected = true
				go func() { created <- during() }()
			}
		}
		return out.String(), <-created
	}
	got, acmeRun := read("t-globex-op", func() string { return e.submitNoFatal("t-acme-agent", "o-sse") })
	if acmeRun == "" || strings.Contains(got, acmeRun) {
		t.Fatalf("globex operator stream leaked acme run %q:\n%s", acmeRun, got)
	}
	got, acmeRun2 := read("t-root", func() string { return e.submitNoFatal("t-acme-agent", "o-sse2") })
	if acmeRun2 == "" || !strings.Contains(got, acmeRun2) {
		t.Fatalf("global operator stream missing run %q:\n%s", acmeRun2, got)
	}
}

// A key names its principal, so no key of a request finds the run of somebody else.
// If a row says otherwise, the caller learns nothing about that run. The one whose
// run it is, is told which one has the key.
func TestForeignKeySaysNothingAboutTheRun(t *testing.T) {
	ctx := context.Background()
	first := newRBACEnv(t)
	id := first.submitKeyed(t, "t-acme-agent", "o-1", "key-1")
	row, err := first.s.store.GetRunByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{store.StateAwaitingApproval, store.StateUncertain} {
		for _, submitter := range []string{"acme-agent", "somebody"} {
			t.Run(submitter+"/"+state, func(t *testing.T) {
				e := newRBACEnv(t)
				run := *row
				run.State, run.Inputs = state, maps.Clone(row.Inputs)
				run.Inputs["_seigo_submitter"] = submitter
				if err := e.s.store.CreateRun(ctx, run); err != nil {
					t.Fatal(err)
				}
				req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/proxy/payments/refunds", strings.NewReader(`{"order":"o-2","amount":5}`))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer t-acme-agent")
				req.Header.Set("Idempotency-Key", "key-1")
				resp, err := testintent.Do(e.ts.Client(), req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				raw, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatal(err)
				}
				code, body, h := resp.StatusCode, string(raw), resp.Header
				if submitter == "acme-agent" {
					if code != http.StatusUnprocessableEntity || !strings.Contains(body, id) {
						t.Fatalf("the owner of the key got %d %s", code, body)
					}
					return
				}
				if code != http.StatusForbidden || !strings.Contains(body, "idempotency_key_forbidden") {
					t.Fatalf("%d %s", code, body)
				}
				if strings.Contains(body, id) || h.Get("X-Seigo-Run-Id") != "" || h.Get("X-Seigo-State") != "" {
					t.Fatalf("tells about the run of somebody else: %v %s", h, body)
				}
			})
		}
	}
}
