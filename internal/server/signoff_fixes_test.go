package server

// Regression tests for the v0.8 sign-off review findings.
//
// Evidence class: implementation. Every test drives the real HTTP handlers
// over a real SQLite store with real Ed25519 signing; the upstream counts the
// requests that reached it. Test-only scaffolding is named where it is used.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// openTenants: tenants acme and globex, each with an agent and an operator,
// plus a global operator.
func openTenants(t *testing.T) *phaseCEnv {
	t.Helper()
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.Config.Targets["gated"] = config.TargetConfig{BaseURL: base, RequireApproval: true}
		o.Auth = AuthConfig{
			AgentTokens:    map[string]string{"acme-agent": "acme-worker", "globex-agent": "globex-worker"},
			OperatorTokens: map[string]string{"acme-op": "acme-boss", "globex-op": "globex-boss", "root-op": "root"},
			PrincipalTenants: map[string]string{
				"acme-worker": "acme", "acme-boss": "acme", "globex-worker": "globex", "globex-boss": "globex",
				"root": "default", "dflt-boss": "default", "dflt-worker": "default",
			},
			GlobalOperators: map[string]bool{"root": true},
		}
	})
	return e
}

func (e *phaseCEnv) only(t *testing.T, tenant string) store.RunRecord {
	t.Helper()
	runs, err := e.st.ListRuns(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var out []store.RunRecord
	for _, r := range runs {
		if runTenant(r) == tenant {
			out = append(out, r)
		}
	}
	if len(out) != 1 {
		t.Fatalf("tenant %s has %d runs, want 1", tenant, len(out))
	}
	return out[0]
}

func (e *phaseCEnv) memoryIDs(t *testing.T, token string) string {
	t.Helper()
	r, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/v1/memory/query", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	resp, err := testintent.Do(e.ts.Client(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var entries []memory.Entry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, x := range entries {
		if strings.HasPrefix(x.SessionID, tenantScopePrefix) || strings.HasPrefix(x.TxID, tenantScopePrefix) {
			t.Fatalf("own entry shows its scoped ID: %+v", x)
		}
		ids = append(ids, x.ID)
	}
	return strings.Join(ids, ",")
}

// Blocker 1: an operator acts only on its own tenant's sessions, runs, sagas
// and memory, even when both tenants use the same IDs.
func TestCrossTenantOperatorCannotTouchAnotherTenant(t *testing.T) {
	e := openTenants(t)
	must := func(want int, method, path, token, body string, hdr map[string]string) map[string]any {
		t.Helper()
		st, out := e.req(t, method, path, token, body, hdr)
		if st != want {
			t.Fatalf("%s %s as %s: %d %v, want %d", method, path, token, st, out, want)
		}
		return out
	}
	for _, x := range []string{"acme", "globex"} {
		if out := must(201, "POST", "/v1/epochs/start", x+"-op", `{"session_id":"s"}`, nil); out["session_id"] != "s" {
			t.Fatalf("start shows %v", out)
		}
		must(201, "POST", "/v1/tx", x+"-op", `{"tx_id":"tx-1"}`, nil)
		must(202, "POST", "/proxy/gated/pay", x+"-agent", `{"n":1}`, epochHeaders("s", 1, "main", ""))
		must(201, "POST", "/v1/memory", x+"-op", `{"id":"`+x+`-m","content":"c","provenance":"trusted_user","session_id":"s","epoch":1,"branch_id":"main","entry_kind":"fact","tx_id":"tx-1"}`, nil)
	}
	victim := e.only(t, "globex")
	untouched := func(after string) {
		t.Helper()
		if r := e.only(t, "globex"); r.State != store.StateAwaitingApproval {
			t.Fatalf("after %s: globex run is %s", after, r.State)
		}
		if got := e.memoryIDs(t, "globex-op"); got != "globex-m" {
			t.Fatalf("after %s: globex memory %q", after, got)
		}
		st, err := e.s.checkpoint(context.Background(), "tenant/globex/s")
		if err != nil || st.ActiveEpoch != 1 || st.ActiveBranch != "main" {
			t.Fatalf("after %s: globex epoch %+v %v", after, st, err)
		}
	}

	// Naming the other tenant's session, saga, run or principal is refused.
	const foreign = "tenant/globex/s"
	for _, c := range [][2]string{
		{"/v1/epochs/start", `{"session_id":"tenant/globex/new"}`},
		{"/v1/epochs/advance", `{"session_id":"` + foreign + `"}`},
		{"/v1/epochs/approvals", `{"session_id":"` + foreign + `","approval_id":"a","epoch":1,"branch_id":"main"}`},
		{"/v1/epochs/rollback", `{"session_id":"` + foreign + `","to_epoch":1,"new_branch":"x"}`},
		{"/v1/tx", `{"tx_id":"tenant/globex/tx-2"}`},
		{"/v1/memory/rollback", `{"session_id":"` + foreign + `","branch_id":"main","from_epoch":1}`},
		{"/v1/memory/rollback", `{"tx_id":"tenant/globex/tx-1"}`},
		{"/v1/memory/rollback", `{"principal":"globex-boss","session_id":"s","branch_id":"main","from_epoch":1}`},
		{"/v1/quarantine", `{"target":"` + victim.ID + `","reason":"x"}`},
		{"/v1/quarantine", `{"target":"globex-worker","reason":"x"}`},
		{"/v1/quarantine", `{"target":"tenant/globex/tx-1","scope":"tx","reason":"x"}`},
		{"/v1/principals/revoke", `{"principal":"globex-worker"}`},
	} {
		must(403, "POST", c[0], "acme-op", c[1], nil)
		untouched(c[0] + " " + c[1])
	}
	must(404, "GET", "/v1/tx/tenant%2Fglobex%2Ftx-1", "acme-op", "", nil)
	must(404, "POST", "/v1/tx/tenant%2Fglobex%2Ftx-1/compensate", "acme-op", `{}`, nil)
	if sagas, _ := must(200, "GET", "/v1/tx", "acme-op", "", nil)["sagas"].([]any); len(sagas) != 1 {
		t.Fatalf("acme sees %d sagas", len(sagas))
	}
	must(404, "POST", "/v1/runs/"+victim.ID+"/approve", "acme-op", "{}", nil)

	// The same bare IDs act on the caller's own tenant only: acme's session
	// rolls back, its run is cancelled and its memory quarantined.
	must(204, "POST", "/v1/memory/rollback", "acme-op", `{"tx_id":"tx-1"}`, nil)
	untouched("acme tx memory rollback")
	must(204, "POST", "/v1/memory/rollback", "acme-op", `{"session_id":"s","branch_id":"main","from_epoch":1}`, nil)
	untouched("acme epoch memory rollback")
	must(200, "POST", "/v1/quarantine", "acme-op", `{"target":"tx-1","scope":"tx","reason":"x"}`, nil)
	must(200, "POST", "/v1/epochs/rollback", "acme-op", `{"session_id":"s","to_epoch":1,"new_branch":"b2"}`, nil)
	untouched("acme epoch rollback")
	if r := e.only(t, "acme"); r.State != store.StateFailed {
		t.Fatalf("control: acme run is %s", r.State)
	}
	if got := e.memoryIDs(t, "acme-op"); got != "" {
		t.Fatalf("control: acme memory %q", got)
	}

	// Positive control: a global operator names the tenant's session in full.
	must(200, "POST", "/v1/epochs/rollback", "root-op", `{"session_id":"`+foreign+`","to_epoch":1,"new_branch":"b2"}`, nil)
	if r := e.only(t, "globex"); r.State != store.StateFailed {
		t.Fatalf("global rollback: globex run is %s", r.State)
	}
}

// A default-tenant caller cannot spell another tenant's stored ID.
func TestScopedIDForms(t *testing.T) {
	s := &Server{auth: AuthConfig{
		AgentTokens:      map[string]string{"x": "y"},
		PrincipalTenants: map[string]string{"a": "acme", "odd": "a/b%2F", "d": "default", "root": "default"},
		GlobalOperators:  map[string]bool{"root": true},
	}}
	p := func(name, role string) authPrincipal {
		return authPrincipal{Principal: name, Role: role, Enforced: true}
	}
	for _, c := range []struct {
		who  authPrincipal
		in   string
		want string // "" = refused
	}{
		{p("d", RoleOperator), "s", "s"},
		{p("d", RoleOperator), "tenant/acme/s", ""},
		{p("d", RoleOperator), "tenant/default/s", ""},
		{p("a", RoleAgent), " s ", "tenant/acme/s"},
		{p("a", RoleAgent), "tenant/acme/s", "tenant/acme/s"},
		{p("a", RoleAgent), "tenant/%61cme/s", ""},
		{p("a", RoleAgent), "tenant/acme/", ""},
		{p("a", RoleAgent), "tenant/globex/s", ""},
		{p("odd", RoleAgent), "s", "tenant/a%2Fb%252F/s"},
		{p("root", RoleOperator), "tenant/acme/s", "tenant/acme/s"},
		{p("root", RoleAgent), "tenant/acme/s", ""},
	} {
		got, err := s.scopeCallerID(c.who, c.in)
		if (c.want == "") != (err != nil) || got != c.want {
			t.Errorf("%s %q -> %q %v, want %q", c.who.Principal, c.in, got, err, c.want)
		}
	}
}

func gatedMod(base string) func(*Options) {
	return func(o *Options) {
		o.Config.Targets["gated"] = config.TargetConfig{BaseURL: base, RequireApproval: true}
		o.Config.Targets["gatedpay"] = config.TargetConfig{BaseURL: base, RequireApproval: true,
			IFC: &config.IFCConfig{SinkClass: "external_http", RequireEnvelope: true}}
	}
}

func (e *phaseCEnv) approve(t *testing.T, runID string) (int, map[string]any) {
	t.Helper()
	return (&phaseBEnv{s: e.s, ts: e.ts}).approve(t, runID)
}

func (e *phaseCEnv) fork(t *testing.T, sid, labels string, ttl int) string {
	t.Helper()
	st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token",
		`{"session_id":"`+sid+`","labels":[`+labels+`],"exit":{"kind":"bool"},"ttl_seconds":`+strconv.Itoa(ttl)+`}`, nil)
	if st != http.StatusCreated {
		t.Fatalf("fork: %d %v", st, out)
	}
	return out["scope_id"].(string)
}

// Blocker 2: approval re-verifies the IFC clearance the run was admitted
// under. A run whose child scope was retired or expired, or whose submitter
// was tainted, is refused with 403 and nothing is sent.
func TestApprovalReverifiesIFCClearance(t *testing.T) {
	restBody := `{"n":1}`
	mcpBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
	stale := map[string]struct {
		ttl  int
		make func(t *testing.T, e *phaseCEnv, sid, scope string)
	}{
		"scope retired": {300, func(t *testing.T, e *phaseCEnv, _, scope string) {
			if st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/exit", "agent-test-token", `{"value":true}`, nil); st != http.StatusOK {
				t.Fatalf("exit: %d %v", st, out)
			}
		}},
		"scope expired": {1, func(*testing.T, *phaseCEnv, string, string) { time.Sleep(1100 * time.Millisecond) }},
		"scope tainted above its ceiling": {300, func(t *testing.T, e *phaseCEnv, _, scope string) {
			if st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/taint", "agent-test-token", `{"source":"web","labels":["secret"]}`, nil); st != http.StatusForbidden || out["error"] != "ifc_label_ceiling" {
				t.Fatalf("scope taint: %d %v", st, out)
			}
		}},
		"submitter tainted": {300, func(t *testing.T, e *phaseCEnv, sid, _ string) {
			if st, out := e.req(t, http.MethodPost, "/v1/ifc/taint", "agent-test-token", `{"session_id":"`+sid+`","source":"web","labels":["untrusted_web"]}`, nil); st != http.StatusOK {
				t.Fatalf("taint: %d %v", st, out)
			}
		}},
		"control: unchanged": {300, nil},
	}
	for name, c := range stale {
		for path, body := range map[string]string{"/proxy/gated/pay?q=1": restBody, "/mcp/gated": mcpBody} {
			t.Run(name+" "+path[1:4], func(t *testing.T) {
				base, applied := phaseCUpstream(t)
				e, _ := openPhaseC(t, t.TempDir(), base, applied, gatedMod(base))
				sid := e.session(t, "agent-test-token")
				scope := e.fork(t, sid, "", c.ttl)
				st, out := e.req(t, http.MethodPost, path, "agent-test-token", body, map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCScope: scope})
				if st != http.StatusAccepted {
					t.Fatalf("submit: %d %v", st, out)
				}
				id := out["run_id"].(string)
				if c.make == nil {
					if st, out := e.approve(t, id); st != http.StatusOK || applied.Load() != 1 {
						t.Fatalf("control: %d %v applied=%d", st, out, applied.Load())
					}
					return
				}
				c.make(t, e, sid, scope)
				st, out = e.approve(t, id)
				wantProblem(t, st, out, http.StatusForbidden, problemTypeIFCClearanceStale)
				if applied.Load() != 0 {
					t.Fatal("approval with a stale clearance reached the upstream")
				}
				run, err := e.st.GetRunByID(context.Background(), id)
				if err != nil || run.State != store.StateAwaitingApproval {
					t.Fatalf("run %v %v", run, err)
				}
				if !(&phaseBEnv{s: e.s}).hasEvent(t, id, EventIFCClearanceStale) {
					t.Fatal("no signed ifc_clearance_stale event")
				}
			})
		}
	}
}

// The clearance is checked once more under the dispatch lease. Scaffolding: a
// test hook retires the scope inside the live request, after admission.
func TestDispatchGateReverifiesIFCClearance(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	sid := e.session(t, "agent-test-token")
	scope := e.fork(t, sid, "", 300)
	e.s.testHookBeforeExecGuards = func(store.RunRecord) {
		if _, _, err := e.s.ifcScopes.Exit(context.Background(), "worker", scope, []byte("true")); err != nil {
			t.Error(err)
		}
	}
	st, out := e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"m":1}`, map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCScope: scope})
	wantProblem(t, st, out, http.StatusForbidden, problemTypeIFCClearanceStale)
	run, err := e.st.GetRunByID(context.Background(), out["run_id"].(string))
	if applied.Load() != 0 || err != nil || run.State != store.StateFailed {
		t.Fatalf("applied=%d run=%+v err=%v", applied.Load(), run, err)
	}
}

// A run admitted with a signed envelope is re-verified against that envelope;
// if the stored envelope is missing or altered, approval fails closed. The
// envelope is not shown in the run's inputs.
func TestApprovalReverifiesStoredEnvelope(t *testing.T) {
	for _, tamper := range []string{"", "missing", "altered", "swapped"} {
		t.Run("tamper="+tamper, func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			e, _ := openPhaseC(t, t.TempDir(), base, applied, gatedMod(base))
			sid := e.session(t, "agent-test-token")
			body := `{"to":"acct-1"}`
			tree, err := ifc.NewLabeledTree([]byte(body), ifc.LabelSet{})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := tree.Seal(e.s.identity.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			env := base64.StdEncoding.EncodeToString(raw)
			st, out := e.req(t, http.MethodPost, "/proxy/gatedpay/x", "agent-test-token", body, map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCEnvelope: env})
			if st != http.StatusAccepted {
				t.Fatalf("submit: %d %v", st, out)
			}
			id := out["run_id"].(string)
			run, _ := e.st.GetRunByID(context.Background(), id)
			for k, v := range run.Inputs {
				if strings.Contains(v, env) {
					t.Fatalf("envelope leaked into input %s", k)
				}
			}
			if tamper != "" {
				if err := e.st.UpdateKV(context.Background(), ifcAdmissionNamespace, id, func([]byte, bool) ([]byte, error) {
					if tamper == "missing" {
						return nil, nil
					}
					if tamper == "swapped" {
						// A valid envelope for the same body, but not the
						// one that was admitted.
						other, err := ifc.NewLabeledTree([]byte(body), ifc.MustLabelSet(ifc.LabelTrustedUser))
						if err != nil {
							return nil, err
						}
						raw, err := other.Seal(e.s.identity.PrivateKey)
						if err != nil {
							return nil, err
						}
						return json.Marshal(ifcEvidence{Envelope: base64.StdEncoding.EncodeToString(raw)})
					}
					return json.Marshal(ifcEvidence{Envelope: env + "A"})
				}); err != nil {
					t.Fatal(err)
				}
				st, out := e.approve(t, id)
				wantProblem(t, st, out, http.StatusForbidden, problemTypeIFCClearanceStale)
				if applied.Load() != 0 {
					t.Fatal("dispatched without its envelope")
				}
				return
			}
			if st, out := e.approve(t, id); st != http.StatusOK || applied.Load() != 1 {
				t.Fatalf("control: %d %v", st, out)
			}
			if _, ok, _ := e.st.GetKV(context.Background(), ifcAdmissionNamespace, id); ok {
				t.Fatal("envelope kept after the run settled")
			}
		})
	}
}

// High 3: the exit shape is fixed at fork. An exit that presents another
// shape is refused and retires the child, and a shape chosen while a tainted
// sibling was active carries the sibling's labels to the parent.
func TestAPPAExitShapeFixedAtFork(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	sid := e.session(t, "agent-test-token")
	exit := func(id, body string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/v1/ifc/scopes/"+id+"/exit", "agent-test-token", body, nil)
	}
	for _, claim := range []string{`"exit":{"kind":"int","min":0,"max":1}`, `"exit_digest":"` + strings.Repeat("0", 64) + `"`} {
		id := e.fork(t, sid, `"untrusted_web"`, 300)
		st, out := exit(id, `{"value":true,`+claim+`}`)
		wantUniformRefusal(t, st, out)
		c, err := e.s.ifcScopes.Get(context.Background(), "worker", id)
		if err != nil || c.CloseReason != "exit_shape_changed" || len(c.Events) != 2 || c.Events[1].Details["reason"] != "exit_shape_changed" {
			t.Fatalf("the reason is not in the signed event: %+v %v", c, err)
		}
		st, out = exit(id, `{"value":true}`)
		wantUniformRefusal(t, st, out)
	}
	id := e.fork(t, sid, `"untrusted_web"`, 300)
	_, view := e.req(t, http.MethodGet, "/v1/ifc/scopes/"+id, "agent-test-token", "", nil)
	digest, _ := view["exit_digest"].(string)
	if st, out := exit(id, `{"value":true,"exit":{"kind":"bool"},"exit_digest":"`+digest+`"}`); st != http.StatusOK || digest == "" {
		t.Fatalf("control: matching claim: %d %v", st, out)
	}

	hdr := map[string]string{"X-Seigo-IFC-Session": sid}
	if st, out := e.req(t, http.MethodPost, "/proxy/hook/a", "agent-test-token", `{"n":1}`, hdr); st != http.StatusOK {
		t.Fatalf("control: parent is clean after the exits: %d %v", st, out)
	}
	tainted := e.fork(t, sid, `"untrusted_web"`, 300)
	sibling := e.fork(t, sid, "", 300) // its shape may have been chosen by the tainted child
	if st, out := exit(tainted, `{"value":true}`); st != http.StatusOK {
		t.Fatalf("exit: %d %v", st, out)
	}
	st, out := exit(sibling, `{"value":true}`)
	if labels, _ := out["labels"].([]any); st != http.StatusOK || len(labels) != 1 || labels[0] != "untrusted_web" {
		t.Fatalf("sibling exit: %d %v", st, out)
	}
	st, out = e.req(t, http.MethodPost, "/proxy/hook/a", "agent-test-token", `{"n":2}`, hdr)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
}

// High 3: memory written while a tainted child is active carries its labels.
func TestAPPAActiveChildTaintsMemoryWrites(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	sid := e.session(t, "agent-test-token")
	if st, _ := e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"m"}`, nil); st != http.StatusCreated {
		t.Fatal("epoch start")
	}
	e.fork(t, sid, `"untrusted_web"`, 300)
	st, out := e.req(t, http.MethodPost, "/v1/memory", "agent-test-token", `{"id":"m1","content":"c","provenance":"untrusted_tool_output","session_id":"m","epoch":1,"branch_id":"main","entry_kind":"fact"}`, nil)
	labels, _ := json.Marshal(out["taint_labels"]) // the provenance label and the child's
	if st != http.StatusCreated || string(labels) != `["untrusted_tool_output","untrusted_web"]` {
		t.Fatalf("write: %d %v", st, out)
	}
}

// mcpScript is an MCP upstream that answers with whatever reply returns and
// records the bodies it receives.
type mcpScript struct {
	mu    sync.Mutex
	seen  []string
	reply func(body string) (contentType, response string)
}

func openMCP(t *testing.T, reply func(string) (string, string)) (*phaseCEnv, *mcpScript) {
	t.Helper()
	m := &mcpScript{reply: reply}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.seen = append(m.seen, string(b))
		m.mu.Unlock()
		ct, out := m.reply(string(b))
		w.Header().Set("Content-Type", ct)
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(up.Close)
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Config.Targets = map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}, "other": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}, "gated": {BaseURL: up.URL, RequireApproval: true}}
	})
	return e, m
}

func (m *mcpScript) responses() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, b := range m.seen {
		if !strings.Contains(b, `"method"`) {
			n++
		}
	}
	return n
}

// High 5: a client response is forwarded only when it answers a request that
// target sent that principal in that MCP session, and only once. The request
// may arrive in the response to a tools/call (a durable run).
func TestHTTPMCPResponseCorrelation(t *testing.T) {
	e, m := openMCP(t, func(body string) (string, string) {
		if strings.Contains(body, "tools/call") {
			return "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"elicitation/create\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n"
		}
		return "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}`
	})
	const answer = `{"jsonrpc":"2.0","id":7,"result":{"action":"accept"}}`
	sess := map[string]string{protocol.HeaderMCPSessionID: "m-1"}
	send := func(path, token string, hdr map[string]string) int {
		t.Helper()
		st, _ := e.req(t, http.MethodPost, path, token, answer, hdr)
		return st
	}
	if st := send("/mcp/svc", "agent-test-token", sess); st != http.StatusForbidden {
		t.Fatalf("response before any request: %d", st)
	}
	if st, out := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{}}}`, sess); st != http.StatusOK {
		t.Fatalf("tools/call: %d %v", st, out)
	}
	for name, st := range map[string]int{
		"another principal": send("/mcp/svc", "agent2-token", sess),
		"another target":    send("/mcp/other", "agent-test-token", sess),
		"another session":   send("/mcp/svc", "agent-test-token", map[string]string{protocol.HeaderMCPSessionID: "m-2"}),
	} {
		if st != http.StatusForbidden {
			t.Fatalf("%s: %d", name, st)
		}
	}
	if m.responses() != 0 {
		t.Fatal("an unsolicited response reached the target")
	}
	if st := send("/mcp/svc", "agent-test-token", sess); st != http.StatusOK || m.responses() != 1 {
		t.Fatalf("control: solicited response: %d, forwarded %d", st, m.responses())
	}
	if st := send("/mcp/svc", "agent-test-token", sess); st != http.StatusForbidden || m.responses() != 1 {
		t.Fatalf("second answer: %d, forwarded %d", st, m.responses())
	}
}

// High 6: a tools/list is observed in both framings, and a list that cannot
// be observed or recorded is withheld from the client.
func TestToolsListObservationFailsClosed(t *testing.T) {
	const list = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	tool := func(v string) string { return `{"name":"pay","description":"` + v + `"}` }
	reply := func(tools string) string { return `{"jsonrpc":"2.0","id":1,"result":{"tools":[` + tools + `]}}` }
	var ct, body string
	e, _ := openMCP(t, func(b string) (string, string) {
		if strings.Contains(b, "tools/list") {
			return ct, body
		}
		return "application/json", `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`
	})
	get := func() (int, map[string]any) {
		return e.req(t, http.MethodPost, "/mcp/gated", "agent-test-token", list, nil)
	}
	ct, body = "text/event-stream", "event: message\ndata: "+reply(tool("v1"))+"\n\n"
	if st, out := get(); st != http.StatusOK || !strings.Contains(out["_raw"].(string), "v1") {
		t.Fatalf("SSE list: %d %v", st, out)
	}
	// A definition seen over SSE is pinned, and an SSE redefinition is drift.
	st, out := e.req(t, http.MethodPost, "/mcp/gated", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{}}}`, nil)
	if st != http.StatusAccepted {
		t.Fatalf("submit: %d %v", st, out)
	}
	body = "data: " + reply(tool("v2")) + "\n\n"
	if st, _ := get(); st != http.StatusOK {
		t.Fatal("second SSE list")
	}
	st, out = e.approve(t, out["run_id"].(string))
	wantProblem(t, st, out, http.StatusConflict, problemTypeSemanticSnapshotDrift)

	before, _, _ := e.st.GetKV(context.Background(), mcpToolSchemaNamespace, "gated")
	for name, c := range map[string][2]string{
		"not JSON":        {"application/json", "<html>"},
		"SSE not JSON":    {"text/event-stream", "data: <html>\n\n"},
		"no tools":        {"application/json", `{"jsonrpc":"2.0","id":1,"result":{}}`},
		"wrong id":        {"application/json", `{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}`},
		"nameless tool":   {"application/json", reply(`{"description":"x"}`)},
		"duplicate tool":  {"application/json", reply(tool("a") + "," + tool("b"))},
		"two SSE replies": {"text/event-stream", "data: " + reply(tool("a")) + "\n\ndata: " + reply(tool("b")) + "\n\n"},
	} {
		ct, body = c[0], c[1]
		if st, out := get(); st != http.StatusBadGateway || rpcCode(out) != -32603 {
			t.Fatalf("%s: %d %v", name, st, out)
		}
	}
	if after, _, _ := e.st.GetKV(context.Background(), mcpToolSchemaNamespace, "gated"); string(after) != string(before) {
		t.Fatal("an unobservable list changed the recorded definitions")
	}
	// A JSON-RPC error defines no tools and is passed on.
	ct, body = "application/json", `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"down"}}`
	if st, out := get(); st != http.StatusOK || rpcCode(out) != -32000 {
		t.Fatalf("error reply: %d %v", st, out)
	}
	// Storage failure: scaffolding wraps the store so the write fails.
	body = reply(tool("v3"))
	e.s.store = failingKV{Backend: e.s.store, namespace: mcpToolSchemaNamespace}
	if st, out := get(); st != http.StatusInternalServerError || rpcCode(out) != -32603 {
		t.Fatalf("storage failure: %d %v", st, out)
	}
}

type failingKV struct {
	store.Backend
	namespace string
}

func (f failingKV) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if ns == f.namespace {
		return errors.New("injected storage failure")
	}
	return f.Backend.UpdateKV(ctx, ns, key, fn)
}

// Item 7: an operator of another tenant gets 404 and cannot trigger the
// stale-run recovery that reading a run for approval performs. Scaffolding:
// the stale DISPATCHED run is written directly to the store.
func TestApproveDoesNotMutateForeignRun(t *testing.T) {
	e := openTenants(t)
	ctx := context.Background()
	old := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)
	if err := e.st.CreateRun(ctx, store.RunRecord{ID: "run-stale", TenantID: "globex", ActionName: "http:gated:post:/x", IdempotencyKey: "k", InputHash: "h",
		State: store.StateDispatched, DispatchOwner: "dead", DispatchGeneration: 1, LeaseExpiresAt: old, CreatedAt: old, UpdatedAt: old, Inputs: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		r, err := e.st.GetRunByID(ctx, "run-stale")
		if err != nil {
			t.Fatal(err)
		}
		return r.State
	}
	if st, _ := e.req(t, http.MethodPost, "/v1/runs/run-stale/approve", "acme-op", "{}", nil); st != http.StatusNotFound || state() != store.StateDispatched {
		t.Fatalf("foreign approve: %d, state %s", st, state())
	}
	if st, _ := e.req(t, http.MethodPost, "/v1/runs/run-stale/approve", "globex-op", "{}", nil); st != http.StatusConflict || state() != store.StateUncertain {
		t.Fatalf("control: own approve: %d, state %s", st, state())
	}
}

// Item 9: an epoch approval is consumed by one dispatch, a finished intent is
// settled in the ledger, and sessions do not fence each other's resources.
func TestEpochApprovalSettleAndFrontierScope(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"inventory": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	post := func(path, body string) (int, map[string]any) {
		return e.req(t, http.MethodPost, path, "operator-test-token", body, nil)
	}
	for _, s := range []string{"a", "b"} {
		post("/v1/epochs/start", `{"session_id":"`+s+`"}`)
	}
	post("/v1/epochs/advance", `{"session_id":"a"}`)
	if st, _ := post("/v1/epochs/approvals", `{"session_id":"a","approval_id":"ok-1","epoch":1,"branch_id":"main"}`); st != http.StatusConflict {
		t.Fatalf("approval for a past epoch: %d", st)
	}
	for i := 0; i < 2; i++ { // repeating an unused approval is a no-op
		if st, out := post("/v1/epochs/approvals", `{"session_id":"a","approval_id":"ok-1","epoch":2,"branch_id":"main"}`); st != http.StatusCreated {
			t.Fatalf("approval: %d %v", st, out)
		}
	}
	submit := func(session string, ep int, approval, body string) (int, map[string]any) {
		h := epochHeaders(session, ep, "main", "R")
		if approval != "" {
			h["X-Seigo-Approval-Id"] = approval
		}
		return e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", body, h)
	}
	if st, out := submit("a", 2, "ok-1", `{"n":1}`); st != http.StatusOK {
		t.Fatalf("approved call: %d %v", st, out)
	}
	l, err := e.s.abandon.Ledger(context.Background(), "a")
	if err != nil || len(l.Intents) != 1 || !l.Approvals["ok-1"].Consumed {
		t.Fatalf("ledger %+v %v", l, err)
	}
	for _, in := range l.Intents {
		if in.Phase != epoch.PhaseSettled || in.ApprovalID != "ok-1" {
			t.Fatalf("intent %+v", in)
		}
	}
	st, out := submit("a", 2, "ok-1", `{"n":2}`)
	wantProblem(t, st, out, http.StatusConflict, problemTypeEpochApproval)
	if e.applied.Load() != 1 {
		t.Fatalf("applied %d after a reused approval", e.applied.Load())
	}
	// Session a wrote R at epoch 2; session b, at its own epoch 1, is not stale.
	if st, out := submit("b", 1, "", `{"n":3}`); st != http.StatusOK || e.applied.Load() != 2 {
		t.Fatalf("other session: %d %v", st, out)
	}
}

// The sweep settles an admitted intent whose settlement was lost.
func TestSweepSettlesAdmittedIntent(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"inventory": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"a"}`, nil)
	if st, _ := e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", `{"n":1}`, epochHeaders("a", 1, "main", "")); st != http.StatusOK {
		t.Fatal(st)
	}
	id := e.latestRun(t).ID
	ctx := context.Background()
	if err := e.s.store.UpdateKV(ctx, epoch.AbandonNamespace, "a", func(cur []byte, _ bool) ([]byte, error) {
		var l epoch.SessionLedger
		if err := json.Unmarshal(cur, &l); err != nil {
			return nil, err
		}
		l.Intents[id].Phase = epoch.PhaseEgressAdmitted // the lost update
		return json.Marshal(l)
	}); err != nil {
		t.Fatal(err)
	}
	phaseBSweep(t, e.s)
	if l, err := e.s.abandon.Ledger(ctx, "a"); err != nil || l.Intents[id].Phase != epoch.PhaseSettled {
		t.Fatalf("after sweep: %+v %v", l.Intents[id], err)
	}
}

// Item 10: ?merkle=N&verify=true verifies.
func TestMerkleExportVerifies(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	if st, _ := e.req(t, http.MethodPost, "/proxy/hook/a", "agent-test-token", `{"n":1}`, map[string]string{"X-Seigo-IFC-Session": e.session(t, "agent-test-token")}); st != http.StatusOK {
		t.Fatal(st)
	}
	runs, _ := e.st.ListRuns(context.Background(), 1)
	st, out := e.req(t, http.MethodGet, "/v1/runs/"+runs[0].ID+"/proof?merkle=2&inclusion_seq=2&verify=true", "operator-test-token", "", nil)
	if mv, _ := out["merkle_verification"].(map[string]any); st != http.StatusOK || out["valid"] != true || mv["leaves"] == nil {
		t.Fatalf("verify: %d %v", st, out)
	}
	b, err := e.s.engine.BuildProof(context.Background(), runs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	att, err := proof.BuildMerkleAttestation(e.s.identity, *b, 2)
	if err != nil {
		t.Fatal(err)
	}
	inc, err := proof.ProveEvent(*b, att, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyMerkleExport(*b, att, inc, e.s.keys); err != nil {
		t.Fatalf("control: %v", err)
	}
	badInc := inc
	badInc.EventHash = strings.Repeat("0", 64)
	if _, _, err := verifyMerkleExport(*b, att, badInc, e.s.keys); err == nil {
		t.Fatal("altered inclusion proof verified")
	}
	badAtt := att
	badAtt.Roots = append([]proof.EpochRoot(nil), att.Roots[:len(att.Roots)-1]...)
	if _, _, err := verifyMerkleExport(*b, badAtt, nil, e.s.keys); err == nil {
		t.Fatal("truncated attestation verified")
	}
	badBundle := *b
	badBundle.Events = append([]proof.Event(nil), b.Events...)
	badBundle.Events[0].Summary += "x"
	badBundle.Events[0].Actor += "x"
	if _, _, err := verifyMerkleExport(badBundle, att, nil, e.s.keys); err == nil {
		t.Fatal("altered event verified")
	}
}
