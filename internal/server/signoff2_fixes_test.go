package server

// Regression tests for the second v0.8 sign-off review.
//
// Evidence class: implementation. Every test drives the real HTTP handlers
// over a real SQLite store. Scaffolding is named where it is used: some
// states (cross-tenant lineage, rows from before tenant-scoped IDs, a
// tampered database) can no longer be produced through the API and are
// written directly.

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// Blocker 1: a quarantine acts on the exact authorized target and stops at
// the tenant boundary, whatever the provenance graph says.
func TestQuarantineStaysInsideTenant(t *testing.T) {
	e := openTenants(t)
	ctx := context.Background()
	e.s.auth.OperatorTokens["dflt-op"] = "dflt-boss"
	post := func(token, body string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/v1/quarantine", token, body, nil)
	}
	for _, x := range []string{"acme", "globex"} {
		if st, out := e.req(t, http.MethodPost, "/proxy/gated/pay", x+"-agent", `{"n":1}`, map[string]string{"X-Seigo-Tx-Id": "tx-1"}); st != http.StatusAccepted {
			t.Fatalf("%s submit: %d %v", x, st, out)
		}
	}
	mine, victim := e.only(t, "acme"), e.only(t, "globex")
	// Provenance is recorded at dispatch, and these runs await approval.
	if err := e.s.airlock.RecordProvenance(ctx, mine.ID, "acme-worker", "", "tenant/acme/tx-1"); err != nil {
		t.Fatal(err)
	}
	// Scaffolding: globex's run recorded as a child of acme's run, inside
	// acme's saga, by an agent of globex.
	if err := e.s.airlock.RecordProvenance(ctx, victim.ID, "globex-worker", mine.ID, "tenant/acme/tx-1"); err != nil {
		t.Fatal(err)
	}
	untouched := func(after string) {
		t.Helper()
		for _, id := range [][3]string{{"globex-worker", "", ""}, {"", victim.ID, ""}, {"", "", victim.ID}, {"", "", "tenant/globex/tx-1"}} {
			if err := e.s.airlock.CheckAllowed(ctx, id[0], id[1], id[2]); err != nil {
				t.Fatalf("after %s: globex is quarantined: %v", after, err)
			}
		}
	}

	for _, c := range [][2]string{
		{"acme-op", `{"target":"` + victim.ID + `"}`},
		{"acme-op", `{"target":"tenant/globex/tx-1"}`},
		{"acme-op", `{"target":"tenant/globex/tx-1","scope":"tx"}`},
		{"acme-op", `{"target":"globex-worker"}`},
		{"acme-op", `{"target":"*"}`},
		// Without a scope these name another tenant's saga, not an agent.
		{"dflt-op", `{"target":"tenant/globex/tx-1"}`},
		{"dflt-op", `{"target":"tenant/acme/tx-1"}`},
		{"dflt-op", `{"target":"` + victim.ID + `"}`},
		{"dflt-op", `{"target":"*"}`},
	} {
		if st, out := post(c[0], c[1]); st != http.StatusForbidden {
			t.Fatalf("%s %s: %d %v", c[0], c[1], st, out)
		}
		untouched(c[0] + " " + c[1])
	}

	strs := func(v any) (out []string) {
		l, _ := v.([]any)
		for _, x := range l {
			out = append(out, x.(string))
		}
		return out
	}
	for _, body := range []string{`{"target":"tx-1","scope":"tx"}`, `{"target":"tx-1"}`, `{"target":"` + mine.ID + `"}`, `{"target":"acme-worker"}`} {
		st, out := post("acme-op", body)
		if st != http.StatusOK {
			t.Fatalf("%s: %d %v", body, st, out)
		}
		if runs, agents := strs(out["quarantined_runs"]), strs(out["quarantined_agents"]); !slices.Equal(runs, []string{mine.ID}) || !slices.Equal(agents, []string{"acme-worker"}) {
			t.Fatalf("%s: runs %v agents %v", body, runs, agents)
		}
		if raw, _ := json.Marshal(out); strings.Contains(string(raw), "tenant/") || strings.Contains(string(raw), victim.ID) {
			t.Fatalf("%s: report %s", body, raw)
		}
		untouched(body)
	}
	if e.s.airlock.CheckAllowed(ctx, "acme-worker", "", "") == nil || e.s.airlock.CheckAllowed(ctx, "", "", "tenant/acme/tx-1") == nil {
		t.Fatal("control: acme's own target is not quarantined")
	}
	// The automatic quarantine of a blocked flow has the same boundary.
	if _, err := (tenantQuarantiner{e.s, authPrincipal{Principal: "acme-worker", Role: RoleAgent, Enforced: true}}).Quarantine(ctx, "acme-worker", "ifc"); err != nil {
		t.Fatal(err)
	}
	untouched("automatic quarantine")
	// New lineage cannot cross tenants, so refusing a child of a quarantined
	// run never marks another tenant's saga.
	if st, out := e.req(t, http.MethodPost, "/proxy/gated/pay", "globex-agent", `{"n":2}`, map[string]string{"X-Seigo-Tx-Id": "tx-1", "X-Seigo-Parent-Run-Id": mine.ID}); st != http.StatusBadRequest || out["error"] != "invalid_guard_input" {
		t.Fatalf("foreign parent: %d %v", st, out)
	}
	untouched("foreign parent")

	// Control: a global operator's quarantine follows the whole graph.
	st, out := post("root-op", `{"target":"tenant/acme/tx-1"}`)
	if st != http.StatusOK || !slices.Contains(strs(out["quarantined_runs"]), victim.ID) || !slices.Contains(strs(out["quarantined_agents"]), "globex-worker") {
		t.Fatalf("control: global quarantine: %d %v", st, out)
	}
}

// Blocker 2 and Medium 3: rows that another tenant wrote under bare IDs are
// neither rolled back by the default tenant nor returned to a principal that
// moved to another tenant.
func TestMemoryTenantBoundary(t *testing.T) {
	e := openTenants(t)
	e.s.auth.OperatorTokens["dflt-op"] = "dflt-boss"
	ctx := context.Background()
	for _, m := range []memory.Entry{
		{ID: "globex-legacy", Principal: "globex-boss", Tenant: "globex"},
		{ID: "dflt-1", Principal: "dflt-boss"},
		{ID: "moved", Principal: "globex-boss", Tenant: "acme"}, // written while in acme
		{ID: "moved-default", Principal: "globex-boss"},
	} {
		m.Content, m.Provenance, m.SessionID, m.TxID, m.BranchID, m.Epoch, m.EntryKind = "c", memory.TrustedUser, "s", "tx-1", "main", 1, memory.Fact
		if _, err := e.s.memory.Write(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.memoryIDs(t, "globex-op"); got != "globex-legacy" {
		t.Fatalf("query returned %q", got)
	}
	for _, body := range []string{
		`{"session_id":"s","branch_id":"main","from_epoch":1}`,
		`{"tx_id":"tx-1"}`,
	} {
		if st, out := e.req(t, http.MethodPost, "/v1/memory/rollback", "dflt-op", body, nil); st != http.StatusNoContent {
			t.Fatalf("%s: %d %v", body, st, out)
		}
		if got := e.memoryIDs(t, "globex-op"); got != "globex-legacy" {
			t.Fatalf("after %s: globex sees %q", body, got)
		}
		if got := e.memoryIDs(t, "dflt-op"); got != "" {
			t.Fatalf("control: after %s: default tenant sees %q", body, got)
		}
	}
}

// High 1: the admitted IFC context is part of the input hash. A run whose
// stored context was removed or altered is refused, even though its
// submitter is clean and the principal-only check would pass.
func TestStoredIFCContextIsIntegrityChecked(t *testing.T) {
	tampers := map[string]func(in map[string]string){
		"stripped": func(in map[string]string) { delete(in, inputIFCContext) },
		"emptied":  func(in map[string]string) { in[inputIFCContext] = "" },
		"scope removed": func(in map[string]string) {
			var adm ifcAdmission
			_ = json.Unmarshal([]byte(in[inputIFCContext]), &adm)
			adm.ScopeID = ""
			raw, _ := json.Marshal(adm)
			in[inputIFCContext] = string(raw)
		},
		"control": nil,
	}
	for name, tamper := range tampers {
		for path, body := range map[string]string{
			"/proxy/gated/pay?q=1": `{"n":1}`,
			"/mcp/gated":           `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`,
		} {
			t.Run(name+" "+path[1:4], func(t *testing.T) {
				base, applied := phaseCUpstream(t)
				dir := t.TempDir()
				e, _ := openPhaseC(t, dir, base, applied, gatedMod(base))
				sid := e.session(t, "agent-test-token")
				hdr := map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCScope: e.fork(t, sid, "", 300), "Idempotency-Key": "k-1"}
				st, out := e.req(t, http.MethodPost, path, "agent-test-token", body, hdr)
				if st != http.StatusAccepted {
					t.Fatalf("submit: %d %v", st, out)
				}
				id := out["run_id"].(string)
				if tamper == nil {
					// A retry from another session is the same operation.
					hdr["X-Seigo-IFC-Session"] = e.session(t, "agent-test-token")
					delete(hdr, HeaderIFCScope)
					if st, out := e.req(t, http.MethodPost, path, "agent-test-token", body, hdr); st != http.StatusAccepted || out["run_id"] != id {
						t.Fatalf("control: retry from another session: %d %v", st, out)
					}
					if st, out := e.approve(t, id); st != http.StatusOK || applied.Load() != 1 {
						t.Fatalf("control: %d %v", st, out)
					}
					return
				}
				run, err := e.st.GetRunByID(context.Background(), id)
				if err != nil {
					t.Fatal(err)
				}
				tamper(run.Inputs)
				raw, _ := json.Marshal(run.Inputs)
				db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				if _, err := db.Exec(`UPDATE runs SET input_json = ? WHERE id = ?`, string(raw), id); err != nil {
					t.Fatal(err)
				}
				st, out = e.approve(t, id)
				if msg, _ := out["error"].(string); st != http.StatusConflict || !strings.Contains(msg, "does not match its admitted descriptor") {
					t.Fatalf("approve: %d %v", st, out)
				}
				pb := &phaseBEnv{s: e.s}
				if applied.Load() != 0 || pb.run(t, id).State != store.StateFailed || pb.hasEvent(t, id, "approval_token_consumed") {
					t.Fatalf("applied=%d state=%s", applied.Load(), pb.run(t, id).State)
				}
			})
		}
	}
}

// High 2: server-owned step fields in the request body are ignored.
func TestTxStepIgnoresServerOwnedFields(t *testing.T) {
	e := openTenants(t)
	if st, out := e.req(t, http.MethodPost, "/v1/tx", "acme-op", `{"tx_id":"t"}`, nil); st != http.StatusCreated {
		t.Fatalf("%d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/tx/t/step", "acme-op", `{"id":"a","action":"pay","compensate_action":"undo","repaired":true,"run_id":"forged","state":"COMMITTED",
		"commit_seq":7,"comp_attempt":7,"comp_attempt_id":"forged","error_summary":"forged","attempts":7}`, nil); st != http.StatusCreated {
		t.Fatalf("%d %v", st, out)
	}
	_, out := e.req(t, http.MethodGet, "/v1/tx/t", "acme-op", "", nil)
	step, _ := out["steps"].(map[string]any)["a"].(map[string]any)
	if len(step) != 4 || step["id"] != "a" || step["action"] != "pay" || step["compensate_action"] != "undo" || step["state"] != "PENDING" {
		t.Fatalf("stored step %v", step)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/tx/t/commit", "acme-op", "", nil); st == http.StatusOK {
		t.Fatalf("a saga whose step never ran committed: %v", out)
	}
}

// Medium 1 and 2: a withheld tools/list leaves no answerable server request
// behind, and a list two parsers could read differently is withheld.
func TestWithheldToolsListLeavesNothing(t *testing.T) {
	const serverReq = `{"jsonrpc":"2.0","id":9,"method":"roots/list"}`
	const good = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"pay","inputSchema":{"properties":{"n":{"maximum":9007199254740991}}}}]}}`
	var list string
	e, m := openMCP(t, func(b string) (string, string) {
		if strings.Contains(b, "tools/list") {
			return "text/event-stream", "data: " + serverReq + "\n\ndata: " + list + "\n\n"
		}
		return "application/json", `{}`
	})
	hdr := map[string]string{protocol.HeaderMCPSessionID: "m-1"}
	get := func() (int, map[string]any) {
		return e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, hdr)
	}
	answer := func() int {
		st, _ := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":9,"result":{"roots":[]}}`, hdr)
		return st
	}
	withheld := func(name string, want int) {
		t.Helper()
		if st, out := get(); st != want || rpcCode(out) != -32603 {
			t.Fatalf("%s: %d %v", name, st, out)
		}
		if st := answer(); st != http.StatusForbidden || m.responses() != 0 {
			t.Fatalf("%s: the withheld server request is answerable: %d", name, st)
		}
	}
	for name, body := range map[string]string{
		"repeated tools key":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[],"tools":[{"name":"x"}]}}`,
		"case-variant tools":   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a"}],"Tools":[{"name":"x"}]}}`,
		"only Tools":           `{"jsonrpc":"2.0","id":1,"result":{"Tools":[{"name":"x"}]}}`,
		"case-variant cursor":  `{"jsonrpc":"2.0","id":1,"result":{"tools":[],"NextCursor":"c"}}`,
		"case-variant Result":  `{"jsonrpc":"2.0","id":1,"Result":{"tools":[]}}`,
		"repeated name":        `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","name":"b"}]}}`,
		"only Name":            `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"Name":"a"}]}}`,
		"repeated description": `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"a","description":"x","description":"y"}]}}`,
	} {
		list = body
		withheld(name, http.StatusBadGateway)
	}
	list = good
	real := e.s.store
	e.s.store = failingKV{Backend: real, namespace: mcpToolSchemaNamespace}
	withheld("storage failure", http.StatusInternalServerError)
	e.s.store = real

	if st, out := get(); st != http.StatusOK {
		t.Fatalf("control: list: %d %v", st, out)
	}
	if st := answer(); st != http.StatusOK || m.responses() != 1 {
		t.Fatalf("control: answer: %d", st)
	}
}

// Medium 4: a run refused at its frontier, or whose frontier cannot be
// claimed, does not use up its epoch approval.
func TestStaleFrontierKeepsEpochApproval(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"inventory": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	ctx := context.Background()
	for path, body := range map[string]string{"/v1/epochs/start": `{"session_id":"a"}`} {
		e.req(t, http.MethodPost, path, "operator-test-token", body, nil)
	}
	if st, out := e.req(t, http.MethodPost, "/v1/epochs/approvals", "operator-test-token", `{"session_id":"a","approval_id":"ok","epoch":1,"branch_id":"main"}`, nil); st != http.StatusCreated {
		t.Fatalf("approval: %d %v", st, out)
	}
	submit := func(resource, body string) (int, map[string]any) {
		h := epochHeaders("a", 1, "main", resource)
		h["X-Seigo-Approval-Id"] = "ok"
		return e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", body, h)
	}
	unused := func(after string) {
		t.Helper()
		l, err := e.s.abandon.Ledger(ctx, "a")
		if err != nil || l.Approvals["ok"] == nil || l.Approvals["ok"].Consumed || e.applied.Load() != 0 {
			t.Fatalf("after %s: ledger %+v applied %d err %v", after, l, e.applied.Load(), err)
		}
	}
	// Scaffolding: a later epoch already wrote R1.
	if _, err := e.s.store.ClaimResourceFrontier(ctx, "default", frontierKey("a", "R1"), 5, "later", "t"); err != nil {
		t.Fatal(err)
	}
	st, out := submit("R1", `{"n":1}`)
	wantProblem(t, st, out, http.StatusConflict, problemTypeStaleResourceFrontier)
	unused("a stale frontier")
	real := e.s.store
	e.s.store = failingFrontier{real}
	if st, out := submit("R2", `{"n":2}`); st != http.StatusInternalServerError {
		t.Fatalf("frontier failure: %d %v", st, out)
	}
	e.s.store = real
	unused("a frontier failure")
	if st, out := submit("R2", `{"n":3}`); st != http.StatusOK || e.applied.Load() != 1 {
		t.Fatalf("control: the approval still works: %d %v", st, out)
	}
}

type failingFrontier struct{ store.Backend }

func (failingFrontier) ClaimResourceFrontier(context.Context, string, string, uint64, string, string) (store.ResourceFrontier, error) {
	return store.ResourceFrontier{}, context.DeadlineExceeded
}
