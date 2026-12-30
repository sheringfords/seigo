package server

// Regression tests for the third to sixth v0.8 sign-off reviews.
//
// Evidence class: implementation. The tests drive the real HTTP handlers over
// a real SQLite store. Rows, lineage and frontiers that the API cannot
// produce are written directly, and named as scaffolding where that happens.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// High 1: a run awaiting approval that is quarantined by its own ID cannot be
// approved, and the refusal uses up no approval token.
func TestQuarantinedRunCannotBeApproved(t *testing.T) {
	for path, body := range map[string]string{
		"/proxy/gated/pay": `{"n":1}`,
		"/mcp/gated":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`,
	} {
		t.Run(path[1:4], func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			e, _ := openPhaseC(t, t.TempDir(), base, applied, gatedMod(base))
			submit := func(key string) string {
				st, out := e.req(t, http.MethodPost, path, "agent-test-token", body, map[string]string{"Idempotency-Key": key})
				if st != http.StatusAccepted {
					t.Fatalf("submit: %d %v", st, out)
				}
				return out["run_id"].(string)
			}
			bad, good := submit("k-bad"), submit("k-good")
			if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "operator-test-token", `{"target":"`+bad+`"}`, nil); st != http.StatusOK {
				t.Fatalf("quarantine: %d %v", st, out)
			}
			st, out := e.approve(t, bad)
			wantDeny(t, st, out, "quarantined")
			pb := &phaseBEnv{s: e.s}
			if applied.Load() != 0 || pb.run(t, bad).State != store.StateAwaitingApproval || pb.hasEvent(t, bad, "approval_token_consumed") {
				t.Fatalf("applied=%d state=%s", applied.Load(), pb.run(t, bad).State)
			}
			// The dispatch path refuses on its own too.
			if _, status, err := e.s.dispatchApprovedProxyRun(context.Background(), pb.run(t, bad), approvalOf(t, e.s, pb.run(t, bad), "supervisor"), "gated", "supervisor"); err == nil || status != http.StatusForbidden || applied.Load() != 0 {
				t.Fatalf("dispatch: %d %v applied=%d", status, err, applied.Load())
			}
			if st, out := e.approve(t, good); st != http.StatusOK || applied.Load() != 1 {
				t.Fatalf("control: another run of the same agent: %d %v", st, out)
			}
		})
	}
}

// High 1: a quarantine that lands after admission and before egress stops
// the run at the pre-dispatch gate.
func TestDispatchGateChecksQuarantine(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.Config.Targets["plain"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base}
	})
	e.s.testHookBeforeExecGuards = func(run store.RunRecord) {
		if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "operator-test-token", `{"target":"`+run.ID+`"}`, nil); st != http.StatusOK {
			t.Errorf("quarantine: %d %v", st, out)
		}
	}
	st, out := e.req(t, http.MethodPost, "/proxy/plain/notify", "agent-test-token", `{"m":1}`, nil)
	wantProblem(t, st, out, http.StatusForbidden, problemTypeQuarantined)
	if run := (&phaseBEnv{s: e.s}).run(t, out["run_id"].(string)); applied.Load() != 0 || run.State != store.StateFailed {
		t.Fatalf("applied=%d state=%s", applied.Load(), run.State)
	}
	e.s.testHookBeforeExecGuards = nil
	if st, out := e.req(t, http.MethodPost, "/proxy/plain/notify", "agent-test-token", `{"m":2}`, nil); st != http.StatusOK || applied.Load() != 1 {
		t.Fatalf("control: %d %v", st, out)
	}
}

// High 2: only an explicit wildcard request by a global operator fences every
// agent. No principal, agent or recorded ancestor named "*" does.
func TestWildcardQuarantineNeedsGlobalOperator(t *testing.T) {
	e := openTenants(t)
	ctx := context.Background()
	healthy := func(after string) {
		t.Helper()
		if err := e.s.airlock.CheckAllowed(ctx, "globex-worker", "", ""); err != nil {
			t.Fatalf("after %s: everyone is quarantined: %v", after, err)
		}
	}
	for _, p := range []authPrincipal{{Principal: "*", Role: RoleAgent, Enforced: true}, {Principal: "*", Role: RoleOperator}} {
		if _, err := (tenantQuarantiner{e.s, p}).Quarantine(ctx, "*", "ifc"); err == nil {
			t.Fatal(`automatic quarantine of a principal named "*" succeeded`)
		}
		healthy("automatic quarantine")
	}
	// Scaffolding: lineage recorded under an agent named "*".
	if err := e.s.airlock.RecordProvenance(ctx, "run-star", "*", "", ""); err != nil {
		t.Fatal(err)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "root-op", `{"target":"run-star"}`, nil); st != http.StatusOK {
		t.Fatalf("%d %v", st, out)
	}
	healthy("quarantine of a run of agent *")

	// A principal named "*" never authenticates, and is refused at startup.
	e.s.auth.AgentTokens["star"], e.s.auth.OperatorTokens["star-op"] = "*", " * "
	e.s.auth.GlobalOperators["*"] = true
	for _, token := range []string{"star", "star-op"} {
		if st, out := e.req(t, http.MethodGet, "/v1/runs", token, "", nil); st != http.StatusUnauthorized {
			t.Fatalf("%s: %d %v", token, st, out)
		}
	}
	for name, a := range map[string]AuthConfig{
		"agent":    {AgentTokens: map[string]string{"t": "*"}},
		"operator": {OperatorTokens: map[string]string{"t": " * "}},
		"tenant":   {PrincipalTenants: map[string]string{"*": "acme"}},
		"global":   {GlobalOperators: map[string]bool{"*": true}},
		"mtls":     {MTLSOperators: map[string]bool{"*": true}},
	} {
		if a.Validate() == nil {
			t.Fatalf(`%s: a principal named "*" is accepted`, name)
		}
	}
	if err := (AuthConfig{AgentTokens: map[string]string{"t": "worker"}}).Validate(); err != nil {
		t.Fatal(err)
	}

	st, out := e.req(t, http.MethodPost, "/v1/quarantine", "acme-op", `{"target":" * "}`, nil)
	wantDeny(t, st, out, "global_operator_required")
	healthy("tenant operator")
	if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "root-op", `{"target":"*"}`, nil); st != http.StatusOK || e.s.airlock.CheckAllowed(ctx, "globex-worker", "", "") == nil {
		t.Fatalf("control: global operator: %d %v", st, out)
	}
}

// High 2: without authentication there is no global operator, so nobody can
// fence every agent, and an agent cannot call itself "*".
func TestWildcardRefusedWithoutAuthentication(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.Config.Targets["plain"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base}
		o.Auth, o.InsecureLocalDev = AuthConfig{}, true
	})
	st, out := e.req(t, http.MethodPost, "/v1/quarantine", "", `{"target":"*"}`, nil)
	wantDeny(t, st, out, "global_operator_required")
	if st, out := e.req(t, http.MethodPost, "/proxy/plain/notify", "", `{"m":1}`, map[string]string{"X-Seigo-Agent-Id": "*"}); st != http.StatusBadRequest || applied.Load() != 0 {
		t.Fatalf("agent *: %d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "", `{"target":"bad"}`, nil); st != http.StatusOK {
		t.Fatalf("control: named target: %d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/proxy/plain/notify", "", `{"m":1}`, map[string]string{"X-Seigo-Agent-Id": "ok"}); st != http.StatusOK || applied.Load() != 1 {
		t.Fatalf("control: healthy agent: %d %v", st, out)
	}
}

// High 3: a run that v0.7 admitted carries the hash of its whole inputs map.
// It is matched with a retry of the same request, and passes the stored
// request check; a different request or an altered row does neither.
func TestLegacyWholeInputHashRun(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`
	open := func(t *testing.T) (e *phaseCEnv, dir string, send func(id int, tool, args string) (int, map[string]any)) {
		applied := &atomic.Int64{}
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			applied.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
		}))
		t.Cleanup(up.Close)
		base := up.URL
		dir = t.TempDir()
		e, _ = openPhaseC(t, dir, base, applied, gatedMod(base))
		// Scaffolding: the row as v0.7.1 wrote it.
		in := map[string]string{
			"_seigo_target": "gated", "_seigo_submitter": "worker", "_seigo_git_intent": "", "_seigo_git_lease_id": "",
			"_seigo_is_mcp": "true", "_http_method": "POST", "_http_url": base,
			"_http_body": fmt.Sprintf(call, 1, "pay", `{"b":2,"a":1}`), "_content_type": "application/json",
			"tool": "pay", "_guard_agent_id": "worker",
		}
		hash, err := proof.HashInputs(in)
		if err != nil {
			t.Fatal(err)
		}
		key, err := protocol.CanonicalKey(protocol.KeyInput{Principal: "worker", Target: "mcp:gated", ExplicitKey: "k-1"})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.st.CreateRunIfNotExists(context.Background(), store.RunRecord{
			ID: "run_legacy", ActionName: "mcp-http:gated:pay", IdempotencyKey: key, Inputs: in, InputHash: hash,
			State: store.StateAwaitingApproval, CreatedAt: e.s.nowUTC(), UpdatedAt: e.s.nowUTC(),
		}); err != nil {
			t.Fatal(err)
		}
		return e, dir, func(id int, tool, args string) (int, map[string]any) {
			return e.req(t, http.MethodPost, "/mcp/gated", "agent-test-token", fmt.Sprintf(call, id, tool, args), map[string]string{"Idempotency-Key": "k-1"})
		}
	}

	t.Run("intact", func(t *testing.T) {
		e, _, send := open(t)
		if st, out := send(2, "pay", `{"a":1,"b":2}`); st != http.StatusAccepted || out["run_id"] != "run_legacy" {
			t.Fatalf("same request: %d %v", st, out)
		}
		for _, c := range [][2]string{{"pay", `{"a":1,"b":3}`}, {"refund", `{"a":1,"b":2}`}} {
			if st, out := send(3, c[0], c[1]); st != http.StatusUnprocessableEntity {
				t.Fatalf("different request %v: %d %v", c, st, out)
			}
		}
		if st, out := e.approve(t, "run_legacy"); st != http.StatusOK || e.applied.Load() != 1 {
			t.Fatalf("approve: %d %v", st, out)
		}
		if st, out := send(4, "pay", `{"a":1,"b":2}`); st != http.StatusOK || e.applied.Load() != 1 {
			t.Fatalf("replay: %d %v applied=%d", st, out, e.applied.Load())
		}
	})
	t.Run("altered", func(t *testing.T) {
		e, dir, send := open(t)
		rewriteInputs(t, dir, e.st, "run_legacy", func(in map[string]string) {
			in["_http_body"] = fmt.Sprintf(call, 1, "pay", `{"a":1,"b":999}`)
		})
		for _, args := range []string{`{"a":1,"b":2}`, `{"a":1,"b":999}`} {
			if st, out := send(2, "pay", args); st != http.StatusUnprocessableEntity {
				t.Fatalf("retry %s: %d %v", args, st, out)
			}
		}
		if st, out := e.approve(t, "run_legacy"); st != http.StatusConflict || e.applied.Load() != 0 {
			t.Fatalf("approve: %d %v", st, out)
		}
	})
	t.Run("v0.8 run without its context", func(t *testing.T) {
		e, dir, _ := open(t)
		submit := func() (int, map[string]any) {
			return e.req(t, http.MethodPost, "/mcp/gated", "agent-test-token", fmt.Sprintf(call, 1, "pay", `{"a":1}`), map[string]string{"Idempotency-Key": "k-2", "X-Seigo-IFC-Session": e.session(t, "agent-test-token")})
		}
		st, out := submit()
		if st != http.StatusAccepted {
			t.Fatalf("submit: %d %v", st, out)
		}
		id := out["run_id"].(string)
		if st, out := submit(); st != http.StatusAccepted || out["run_id"] != id {
			t.Fatalf("control: %d %v", st, out)
		}
		rewriteInputs(t, dir, e.st, id, func(in map[string]string) { delete(in, inputIFCContext) })
		if st, out := submit(); st != http.StatusUnprocessableEntity {
			t.Fatalf("retry: %d %v", st, out)
		}
		if st, out := e.approve(t, id); st != http.StatusConflict || e.applied.Load() != 0 {
			t.Fatalf("approve: %d %v", st, out)
		}
	})
}

// rewriteInputs changes a run's stored inputs in the database file.
func rewriteInputs(t *testing.T, dir string, st store.Backend, id string, fn func(map[string]string)) {
	t.Helper()
	run, err := st.GetRunByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	fn(run.Inputs)
	raw, _ := json.Marshal(run.Inputs)
	db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE runs SET input_json = ? WHERE id = ?`, string(raw), id); err != nil {
		t.Fatal(err)
	}
}

// Medium 1: when any part of a response is unreadable, none of its server
// requests becomes answerable, wherever the bad part stands.
func TestUnreadableResponseRecordsNoServerRequest(t *testing.T) {
	const ask = `{"jsonrpc":"2.0","id":9,"method":"roots/list"}`
	const result = `{"jsonrpc":"2.0","id":1,"result":{}}`
	var reply string
	e, m := openMCP(t, func(b string) (string, string) {
		if strings.Contains(b, `"ping"`) {
			return "text/event-stream", reply
		}
		return "application/json", `{}`
	})
	sse := func(parts ...string) string { return "data: " + strings.Join(parts, "\n\ndata: ") + "\n\n" }
	ping := func() string {
		r, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp/svc", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
		r.Header.Set("Authorization", "Bearer agent-test-token")
		r.Header.Set(protocol.HeaderMCPSessionID, "m-1")
		resp, err := testintent.Do(e.ts.Client(), r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || string(b) != reply {
			t.Fatalf("ping: %d %s", resp.StatusCode, b)
		}
		return resp.Header.Get("X-Seigo-MCP-Warning")
	}
	answer := func() int {
		st, _ := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":9,"result":{"roots":[]}}`, map[string]string{protocol.HeaderMCPSessionID: "m-1"})
		return st
	}
	for name, r := range map[string]string{
		"not JSON, last":    sse(ask, result, `{"jsonrpc":`),
		"not JSON, first":   sse(`oops`, ask, result),
		"not an object":     sse(ask, `7`),
		"broken batch item": sse(`[` + ask + `,7]`),
		"repeated key":      sse(ask, `{"jsonrpc":"2.0","id":2,"id":3,"method":"roots/list"}`),
		"request+result":    sse(ask, `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`),
		"request+error":     sse(`{"jsonrpc":"2.0","id":9,"method":"roots/list","error":{"code":1,"message":"x"}}`),
		"case variant":      sse(ask, `{"jsonrpc":"2.0","id":1,"Result":{}}`),
	} {
		reply = r
		if ping() == "" {
			t.Fatalf("%s: no warning", name)
		}
		if st := answer(); st != http.StatusForbidden || m.responses() != 0 {
			t.Fatalf("%s: the server request is answerable: %d", name, st)
		}
	}
	reply = sse(ask, result)
	if w := ping(); w != "" {
		t.Fatalf("control: warning %q", w)
	}
	if st := answer(); st != http.StatusOK || m.responses() != 1 {
		t.Fatalf("control: answer: %d", st)
	}
}

// Medium 2: a run refused for its epoch approval leaves the frontier as it
// was: same epoch, same owner.
func TestRefusedApprovalLeavesFrontierUnchanged(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"inventory": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	ctx := context.Background()
	e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"a"}`, nil)
	submit := func(resource, approval, body string) (int, map[string]any) {
		h := epochHeaders("a", 1, "main", resource)
		if approval != "" {
			h["X-Seigo-Approval-Id"] = approval
		}
		return e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", body, h)
	}
	frontier := func(resource string) (store.ResourceFrontier, bool) {
		t.Helper()
		f, ok, err := e.s.store.GetResourceFrontier(ctx, "default", frontierKey("a", resource))
		if err != nil {
			t.Fatal(err)
		}
		return f, ok
	}
	approval := func(id string) {
		t.Helper()
		if st, out := e.req(t, http.MethodPost, "/v1/epochs/approvals", "operator-test-token", `{"session_id":"a","approval_id":"`+id+`","epoch":1,"branch_id":"main"}`, nil); st != http.StatusCreated {
			t.Fatalf("approval: %d %v", st, out)
		}
	}
	approval("one")
	if st, out := submit("R1", "one", `{"n":1}`); st != http.StatusOK {
		t.Fatalf("control: first use: %d %v", st, out)
	}
	owner, _ := frontier("R1")
	// The approval is used now. R1 has an owner in the same epoch; R2 has none.
	// The tracker refuses a replayed approval at admission, so the ledger's
	// refusal is reached by consuming the approval after admission.
	approval("two")
	e.s.testHookBeforeExecGuards = func(store.RunRecord) {
		e.s.testHookBeforeExecGuards = nil
		if st, out := submit("R3", "two", `{"n":2}`); st != http.StatusOK {
			t.Errorf("competing use: %d %v", st, out)
		}
	}
	st, out := submit("R1", "two", `{"n":3}`)
	wantProblem(t, st, out, http.StatusConflict, problemTypeEpochApproval)
	if f, _ := frontier("R1"); f != owner {
		t.Fatalf("refused run changed the frontier: %+v, was %+v", f, owner)
	}
	approval("three")
	e.s.testHookBeforeExecGuards = func(store.RunRecord) {
		e.s.testHookBeforeExecGuards = nil
		if st, out := submit("R3", "three", `{"n":4}`); st != http.StatusOK {
			t.Errorf("competing use: %d %v", st, out)
		}
	}
	st, out = submit("R2", "three", `{"n":5}`)
	wantProblem(t, st, out, http.StatusConflict, problemTypeEpochApproval)
	if f, ok := frontier("R2"); ok {
		t.Fatalf("refused run claimed the frontier: %+v", f)
	}

	// Many runs race for one approval, each on its own resource: one is
	// sent, and only its resource has a frontier.
	approval("raced")
	before := e.applied.Load()
	var wg sync.WaitGroup
	won := make(chan int, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/proxy/inventory/items", strings.NewReader(fmt.Sprintf(`{"race":%d}`, i)))
			r.Header.Set("Authorization", "Bearer agent-test-token")
			for k, v := range epochHeaders("a", 1, "main", fmt.Sprintf("race-%d", i)) {
				r.Header.Set(k, v)
			}
			r.Header.Set("X-Seigo-Approval-Id", "raced")
			resp, err := testintent.Do(e.ts.Client(), r)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				won <- i
			}
		}()
	}
	wg.Wait()
	if len(won) != 1 || e.applied.Load() != before+1 {
		t.Fatalf("%d runs used one approval, applied %d", len(won), e.applied.Load()-before)
	}
	winner := <-won
	for i := range 8 {
		if _, ok := frontier(fmt.Sprintf("race-%d", i)); ok != (i == winner) {
			t.Fatalf("run %d (winner %d): frontier claimed = %v", i, winner, ok)
		}
	}
}

// Fourth review, High 1: a saga quarantine fences the saga of that ID, not a
// run that happens to have the same ID, and the other way round.
func TestRunAndSagaQuarantinesDoNotCollide(t *testing.T) {
	e := openTenants(t)
	e.s.auth.OperatorTokens["dflt-op"], e.s.auth.AgentTokens["dflt-agent"] = "dflt-boss", "dflt-worker"
	submit := func(token, txID, body string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/proxy/gated/pay", token, body, map[string]string{"X-Seigo-Tx-Id": txID})
	}
	if st, out := submit("acme-agent", "", `{"n":1}`); st != http.StatusAccepted {
		t.Fatalf("submit: %d %v", st, out)
	}
	run := e.only(t, "acme")
	if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "dflt-op", `{"scope":"tx","target":"`+run.ID+`"}`, nil); st != http.StatusOK {
		t.Fatalf("quarantine saga: %d %v", st, out)
	}
	if st, out := submit("dflt-agent", run.ID, `{"n":2}`); st != http.StatusForbidden || out["error"] != "quarantined" {
		t.Fatalf("control: the quarantined saga: %d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/runs/"+run.ID+"/approve", "acme-op", `{}`, nil); st != http.StatusOK || e.applied.Load() != 1 {
		t.Fatalf("another tenant's saga quarantine blocked the run: %d %v", st, out)
	}

	if st, out := submit("dflt-agent", "", `{"n":3}`); st != http.StatusAccepted {
		t.Fatalf("submit: %d %v", st, out)
	}
	own := e.only(t, "default")
	if st, out := e.req(t, http.MethodPost, "/v1/quarantine", "dflt-op", `{"target":"`+own.ID+`"}`, nil); st != http.StatusOK {
		t.Fatalf("quarantine run: %d %v", st, out)
	}
	if st, out := submit("dflt-agent", own.ID, `{"n":4}`); st != http.StatusAccepted {
		t.Fatalf("a run quarantine blocked the saga of the same ID: %d %v", st, out)
	}
	st, out := e.req(t, http.MethodPost, "/v1/runs/"+own.ID+"/approve", "dflt-op", `{}`, nil)
	wantDeny(t, st, out, "quarantined")
}

// Fourth review, High 2: removing fields the integrity check reads does not
// skip it.
func TestStoredRunWithoutPathFailsClosed(t *testing.T) {
	for name, remove := range map[string][]string{
		"path":               {"_http_path"},
		"path and context":   {"_http_path", inputIFCContext},
		"path, URL replaced": {"_http_path", "_http_url"},
		"control":            nil,
	} {
		t.Run(name, func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			dir := t.TempDir()
			e, _ := openPhaseC(t, dir, base, applied, gatedMod(base))
			st, out := e.req(t, http.MethodPost, "/proxy/gated/pay", "agent-test-token", `{"n":1}`, map[string]string{"X-Seigo-IFC-Session": e.session(t, "agent-test-token")})
			if st != http.StatusAccepted {
				t.Fatalf("submit: %d %v", st, out)
			}
			id := out["run_id"].(string)
			rewriteInputs(t, dir, e.st, id, func(in map[string]string) {
				if in[inputIFCContext] == "" {
					t.Fatal("the run stores no IFC context")
				}
				for _, k := range remove {
					delete(in, k)
				}
				if len(remove) == 2 && remove[1] == "_http_url" {
					in["_http_url"] = base + "/admin"
				}
			})
			run := (&phaseBEnv{s: e.s}).run(t, id)
			if remove != nil {
				if _, status, err := e.s.dispatchApprovedProxyRun(context.Background(), run, approvalOf(t, e.s, run, "supervisor"), "gated", "supervisor"); err == nil || status != http.StatusConflict {
					t.Fatalf("dispatch: %d %v", status, err)
				}
				if applied.Load() != 0 || (&phaseBEnv{s: e.s}).run(t, id).State != store.StateFailed {
					t.Fatalf("applied %d", applied.Load())
				}
				if err := verifyStoredRequest(e.s.cfg.Targets["gated"], run); err == nil {
					t.Fatal("verified")
				}
				return
			}
			if st, out := e.approve(t, id); st != http.StatusOK || applied.Load() != 1 {
				t.Fatalf("control: %d %v", st, out)
			}
		})
	}
	t.Run("approval route", func(t *testing.T) {
		base, applied := phaseCUpstream(t)
		dir := t.TempDir()
		e, _ := openPhaseC(t, dir, base, applied, gatedMod(base))
		_, out := e.req(t, http.MethodPost, "/proxy/gated/pay", "agent-test-token", `{"n":1}`, map[string]string{"X-Seigo-IFC-Session": e.session(t, "agent-test-token")})
		id := out["run_id"].(string)
		rewriteInputs(t, dir, e.st, id, func(in map[string]string) { delete(in, "_http_path") })
		st, out := e.approve(t, id)
		if msg, _ := out["error"].(string); st != http.StatusConflict || !strings.Contains(msg, "does not match its admitted descriptor") || applied.Load() != 0 {
			t.Fatalf("approve: %d %v", st, out)
		}
	})
}

// Fourth review, Medium: a client message that is both request and response
// is refused, so it cannot pass as a request while answering the target.
func TestRequestWithResultRefused(t *testing.T) {
	e, m := openMCP(t, func(string) (string, string) { return "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}` })
	if st, out := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, nil); st != http.StatusBadRequest || rpcCode(out) != -32700 || len(m.seen) != 0 {
		t.Fatalf("%d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); st != http.StatusOK {
		t.Fatalf("control: %d %v", st, out)
	}
}

// Fourth review, Low: X-Seigo-Agent-Id: * is refused on every route, with and
// without authentication.
func TestReservedAgentIDRefusedOnEveryRoute(t *testing.T) {
	for _, auth := range []bool{true, false} {
		e, m := openMCP(t, func(string) (string, string) { return "application/json", `{"jsonrpc":"2.0","id":1,"result":{}}` })
		if !auth {
			e.s.auth, e.s.insecure = AuthConfig{}, true
		}
		for _, c := range [][3]string{
			{http.MethodPost, "/mcp/svc", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
			{http.MethodPost, "/proxy/svc/x", `{"n":1}`},
			{http.MethodPost, "/v1/ifc/sessions", ""},
			{http.MethodGet, "/v1/runs", ""},
		} {
			for _, agent := range []string{" * ", "ok"} {
				bad := agent != "ok"
				st, out := e.req(t, c[0], c[1], "operator-test-token", c[2], map[string]string{"X-Seigo-Agent-Id": agent})
				if (st == http.StatusBadRequest) != bad {
					t.Fatalf("auth=%v %s agent %q: %d %v", auth, c[1], agent, st, out)
				}
				if bad && len(m.seen) != 0 {
					t.Fatalf("%s reached the target", c[1])
				}
			}
			m.seen = nil
		}
	}
}

// rawMCP sends one MCP message and returns the status, headers and body.
func (e *phaseCEnv) rawMCP(t *testing.T, path, body string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	r, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer agent-test-token")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := testintent.Do(e.ts.Client(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// Fifth review, Medium 1: an ambiguous response to an admitted call proves
// neither success nor failure. The run is UNCERTAIN and is not sent again.
func TestAmbiguousMCPOutcomeIsUncertain(t *testing.T) {
	const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":%d}}}`
	const clean = `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`
	var ct, reply string
	e, m := openMCP(t, func(string) (string, string) { return ct, reply })
	n := 0
	for _, c := range []struct{ name, ct, reply, state string }{
		{"method and result", "application/json", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`, store.StateUncertain},
		{"method and error", "application/json", `{"jsonrpc":"2.0","id":1,"method":"ping","error":{"code":1,"message":"x"}}`, store.StateUncertain},
		{"repeated isError", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"isError":false}}`, store.StateUncertain},
		{"repeated result", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"isError":true},"result":{}}`, store.StateUncertain},
		{"case variant", "application/json", `{"jsonrpc":"2.0","id":1,"Result":{}}`, store.StateUncertain},
		{"SSE, one ambiguous event", "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"result\":{}}\n\ndata: " + clean + "\n\n", store.StateUncertain},
		{"SSE, one broken event", "text/event-stream", "data: {oops\n\ndata: " + clean + "\n\n", store.StateUncertain},
		{"result and error", "application/json", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`, store.StateUncertain},
		{"SSE, broken event after the result", "text/event-stream", "data: " + clean + "\n\ndata: {oops\n\n", store.StateUncertain},
		{"SSE, broken event after an error", "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":1,\"message\":\"x\"}}\n\ndata: {oops\n\n", store.StateUncertain},
		{"SSE, event without an outcome", "text/event-stream", "data: " + clean + "\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1}\n\n", store.StateUncertain},
		{"control: SSE notification then result", "text/event-stream", "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: " + clean + "\n\n", store.StateReported},
		{"control: clean", "application/json", clean, store.StateReported},
		{"error", "application/json", `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}`, store.StateUncertain},
		{"control: tool data", "application/json", `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"ID":1,"id":1}}}`, store.StateReported},
	} {
		n++
		ct, reply = c.ct, c.reply
		body := fmt.Sprintf(call, n)
		sent := len(m.seen)
		st, h, out := e.rawMCP(t, "/mcp/svc", body, nil)
		run := (&phaseBEnv{s: e.s}).run(t, h.Get("X-Seigo-Run-Id"))
		if run.State != c.state {
			t.Fatalf("%s: state %s (%d %s)", c.name, run.State, st, out)
		}
		if c.state != store.StateUncertain {
			continue
		}
		if clear := c.name == "error"; clear {
			if st != http.StatusBadGateway || h.Get(headerMCPWarning) != "" {
				t.Fatalf("%s: %d warning %q", c.name, st, h.Get(headerMCPWarning))
			}
			continue
		}
		if st != http.StatusBadGateway || h.Get(headerMCPWarning) == "" || (&phaseBEnv{s: e.s}).hasEvent(t, run.ID, proof.EventTargetReported) {
			t.Fatalf("%s: %d warning %q", c.name, st, h.Get(headerMCPWarning))
		}
		if st, h, out := e.rawMCP(t, "/mcp/svc", body, nil); st != http.StatusConflict || h.Get(headerMCPWarning) == "" || len(m.seen) != sent+1 {
			t.Fatalf("%s: retry: %d %s, sent %d times", c.name, st, out, len(m.seen)-sent)
		}
	}
}

// Fifth review, Low: an ambiguous read-only response is not cached, so no
// cache hit replays it without its warning.
func TestAmbiguousReadIsNotCached(t *testing.T) {
	var reply string
	var reads atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(up.Close)
	e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
		o.Config.Targets = map[string]config.TargetConfig{"read": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, ToolEffects: map[string]string{"look": "read_only"}}}
	})
	if st, out := e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"c"}`, nil); st != http.StatusCreated {
		t.Fatalf("%d %v", st, out)
	}
	read := func(n int) http.Header {
		t.Helper()
		st, h, out := e.rawMCP(t, "/mcp/read", fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"look","arguments":{"n":%d}}}`, n), epochHeaders("c", 1, "main", ""))
		if st != http.StatusOK || out != reply {
			t.Fatalf("read: %d %s", st, out)
		}
		return h
	}
	reply = `{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}`
	for i := int64(1); i <= 2; i++ {
		if h := read(1); h.Get(headerMCPWarning) == "" || h.Get("X-Seigo-Speculation-Cache") != "" || reads.Load() != i {
			t.Fatalf("read %d: warning %q cache %q reads %d", i, h.Get(headerMCPWarning), h.Get("X-Seigo-Speculation-Cache"), reads.Load())
		}
	}
	reply = `{"jsonrpc":"2.0","id":1,"result":{}}`
	read(2)
	if h := read(2); h.Get("X-Seigo-Speculation-Cache") != "hit" || reads.Load() != 3 {
		t.Fatalf("control: a clean response is cached: reads %d", reads.Load())
	}
}

// Sixth review: every SSE event is validated, so a result in one event does
// not hide an unreadable one, and an error in any event is found.
func TestDetectMCPErrorReadsEveryEvent(t *testing.T) {
	const good, bad = `{"jsonrpc":"2.0","id":1,"result":{}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`
	sse := func(events ...string) string { return "data: " + strings.Join(events, "\n\ndata: ") + "\n\n" }
	for _, c := range []struct {
		name, ct, body     string
		failed, unparsable bool
	}{
		{"good", "text/event-stream", sse(good), false, false},
		{"good, broken", "text/event-stream", sse(good, "{oops"), false, true},
		{"broken, good", "text/event-stream", sse("{oops", good), false, true},
		{"error, broken", "text/event-stream", sse(bad, "{oops"), false, true},
		{"good, null result", "text/event-stream", sse(good, `{"jsonrpc":"2.0","id":1,"result":null}`), false, true},
		{"good, isError not a boolean", "text/event-stream", sse(good, `{"jsonrpc":"2.0","id":1,"result":{"isError":"no"}}`), false, true},
		{"good, error", "text/event-stream", sse(good, bad), true, false},
		{"notification, isError", "text/event-stream", sse(`{"jsonrpc":"2.0","method":"n"}`, `{"jsonrpc":"2.0","id":1,"result":{"isError":true}}`), true, false},
		{"notification only", "text/event-stream", sse(`{"jsonrpc":"2.0","method":"n"}`), false, true},
		{"JSON", "application/json", good, false, false},
		{"JSON error", "application/json", bad, true, false},
		{"JSON batch", "application/json", "[" + good + "]", false, true},
		{"empty", "application/json", "", false, true},
	} {
		if reason, unparsable := detectMCPError(c.ct, []byte(c.body)); (reason != "") != c.failed || unparsable != c.unparsable {
			t.Errorf("%s: reason %q unparsable %v", c.name, reason, unparsable)
		}
	}
}

type fixedProbe reconcile.Verdict

func (fixedProbe) Name() string { return "fixed" }
func (p fixedProbe) Probe(context.Context, reconcile.ProbeRequest) reconcile.ProbeResult {
	return reconcile.ProbeResult{Verdict: reconcile.Verdict(p), Driver: "fixed", Reason: "test"}
}

// Sixth review: a run left UNCERTAIN by an ambiguous reply is never sent again
// by itself: not to a deduplicating target, and not when a probe finds
// no write. A probe that finds the write still reconciles it. The control, an
// upstream 500, is retried in both cases.
func TestAmbiguousOutcomeIsNotRetried(t *testing.T) {
	for _, c := range []struct {
		name      string
		target    config.TargetConfig
		verdict   reconcile.Verdict
		ambiguous bool
		status    int
		sent      int64
	}{
		{"dedupe", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h"}, "", true, http.StatusConflict, 1},
		{"dedupe, control", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "idempotent", MCPIdempotency: &config.MCPIdempotency{Key: "_meta.idempotency-key", Supported: true}, DedupeRetention: "24h"}, "", false, http.StatusOK, 2},
		{"probe absent", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable", AllowTimedAbsentRetry: true}, reconcile.VerdictConfirmedAbsent, true, http.StatusConflict, 1},
		{"probe absent, control", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable", AllowTimedAbsentRetry: true}, reconcile.VerdictConfirmedAbsent, false, http.StatusOK, 2},
		{"probe absent, no opt-in", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable"}, reconcile.VerdictConfirmedAbsent, false, http.StatusConflict, 1},
		{"probe committed", config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Effect: "compensatable"}, reconcile.VerdictConfirmedCommitted, true, http.StatusOK, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			var sent atomic.Int64
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch {
				case sent.Add(1) > 1:
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
				case c.ambiguous:
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`)
				default:
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			t.Cleanup(up.Close)
			dir := t.TempDir()
			e, _ := openPhaseC(t, dir, up.URL, nil, func(o *Options) {
				c.target.BaseURL = up.URL
				o.Config.Targets = map[string]config.TargetConfig{"svc": c.target}
				if c.verdict != "" {
					o.Drivers = map[string]reconcile.Driver{"svc": fixedProbe(c.verdict)}
				}
			})
			const call = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
			st, h, out := e.rawMCP(t, "/mcp/svc", call, nil)
			id := h.Get("X-Seigo-Run-Id")
			if st != http.StatusBadGateway {
				t.Fatalf("first: %d %s", st, out)
			}
			// Scaffolding: age the run past the quiescence window.
			db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("UPDATE runs SET updated_at = ? WHERE id = ?", time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano), id); err != nil {
				t.Fatal(err)
			}
			st, h, out = e.rawMCP(t, "/mcp/svc", call, nil)
			if st != c.status || sent.Load() != c.sent || (h.Get(headerMCPWarning) != "") != (c.ambiguous && st == http.StatusConflict) {
				t.Fatalf("replay: %d %s, sent %d times, warning %q", st, out, sent.Load(), h.Get(headerMCPWarning))
			}
		})
	}
}

// Sixth review: a stored 4xx response keeps its warning when it is replayed.
func TestAmbiguousFailureReplayKeepsWarning(t *testing.T) {
	const bad, clean = `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"x"}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`
	for i, c := range []struct {
		ct, body string
		warn     bool
	}{
		{"application/json", bad, true},
		{"text/event-stream", "data: " + bad + "\n\n", true},
		{"application/json", clean, false},
		{"text/html", "<p>no</p>", false},
	} {
		var sent atomic.Int64
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			sent.Add(1)
			w.Header().Set("Content-Type", c.ct)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, c.body)
		}))
		t.Cleanup(up.Close)
		e, _ := openPhaseC(t, t.TempDir(), up.URL, nil, func(o *Options) {
			o.Config.Targets = map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL, AtomicErrors: true}}
		})
		for range 2 {
			st, h, out := e.rawMCP(t, "/mcp/svc", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{}}}`, nil)
			if st != http.StatusBadRequest || (h.Get(headerMCPWarning) != "") != c.warn || sent.Load() != 1 {
				t.Fatalf("case %d: %d %s warning %q, sent %d times", i, st, out, h.Get(headerMCPWarning), sent.Load())
			}
		}
	}
}
