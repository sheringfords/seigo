package server

// Phase B items 1 and 2: semantic snapshot isolation, epoch abandonment
// (T12 wiring) and per-resource frontiers.
//
// Evidence class: implementation. Every test drives the real HTTP handlers
// over a real SQLite store with real Ed25519 event signing; the upstream
// counts the requests that reached it. Two tests use test-only scaffolding,
// named where it is used: a store-level state transition that stands in for
// an earlier resource conflict, and a hook that interleaves a competing
// request at a fixed point of a live request.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type phaseBEnv struct {
	s       *Server
	ts      *httptest.Server
	applied *atomic.Int64
	mu      sync.Mutex
	tools   string // JSON array served for tools/list
}

func newPhaseBEnv(t *testing.T, targets map[string]config.TargetConfig) *phaseBEnv {
	t.Helper()
	e := &phaseBEnv{applied: &atomic.Int64{}, tools: `[{"name":"refund","inputSchema":{"type":"object","properties":{"order":{"type":"string"}}}}]`}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if bytes.Contains(body, []byte(`"tools/list"`)) {
			e.mu.Lock()
			tools := e.tools
			e.mu.Unlock()
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":`+tools+`}}`)
			return
		}
		e.applied.Add(1)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	t.Cleanup(upstream.Close)
	for name, tc := range targets {
		tc.BaseURL = upstream.URL
		targets[name] = tc
	}
	e.s = v07Server(t, Options{Config: &config.Config{Version: 1, Targets: targets}})
	e.ts = httptest.NewServer(e.s)
	t.Cleanup(e.ts.Close)
	return e
}

func (e *phaseBEnv) req(t *testing.T, method, path, token string, body string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	r, _ := http.NewRequest(method, e.ts.URL+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := testintent.Do(e.ts.Client(), r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	st, raw := feedback.Unframe(resp.Header, resp.StatusCode, raw)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]any{"_raw": string(raw)}
	}
	return st, m
}

func (e *phaseBEnv) setTarget(name string, fn func(*config.TargetConfig)) {
	tc := e.s.cfg.Targets[name]
	fn(&tc)
	e.s.cfg.Targets[name] = tc
}

func (e *phaseBEnv) latestRun(t *testing.T) store.RunRecord {
	t.Helper()
	runs, err := e.s.store.ListRuns(context.Background(), 1)
	if err != nil || len(runs) == 0 {
		t.Fatal("no run")
	}
	return runs[0]
}

func (e *phaseBEnv) run(t *testing.T, id string) store.RunRecord {
	t.Helper()
	r, err := e.s.store.GetRunByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return *r
}

func (e *phaseBEnv) hasEvent(t *testing.T, runID, eventType string) bool {
	t.Helper()
	evs, err := e.s.store.ListEvents(context.Background(), runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.EventType == eventType {
			return true
		}
	}
	return false
}

func (e *phaseBEnv) approve(t *testing.T, runID string) (int, map[string]any) {
	t.Helper()
	st, body := e.req(t, http.MethodPost, "/v1/runs/"+runID+"/approval-token", "operator-test-token", "", nil)
	if st != http.StatusOK {
		t.Fatalf("mint: %d %v", st, body)
	}
	tok, _ := json.Marshal(map[string]any{"approval_token": body["approval_token"]})
	return e.req(t, http.MethodPost, "/v1/runs/"+runID+"/approve", "operator-test-token", string(tok), nil)
}

func wantProblem(t *testing.T, st int, body map[string]any, status int, problem string) {
	t.Helper()
	if st != status || body["type"] != problem {
		t.Fatalf("got %d %v, want %d %s", st, body, status, problem)
	}
}

func phaseBSweep(t *testing.T, s *Server) {
	t.Helper()
	ctx := context.Background()
	leader, err := store.NewLeader(s.store, "serve-maintenance", time.Hour) // the sweep of a slow host keeps its lease
	if err != nil {
		t.Fatal(err)
	}
	tok, ok, err := leader.TryAcquire(ctx)
	if err != nil || !ok {
		t.Fatal("leadership")
	}
	defer func() { _ = leader.Release(ctx) }()
	if err := s.Sweep(ctx, tok); err != nil {
		t.Fatal(err)
	}
}

const refundBody = `{"order":"o-1","amount":5}`

// B1: a policy change between admission and approval refuses the approval
// (409 semantic-snapshot-drift, signed event, 0 upstream calls) without
// consuming the one-shot token; restoring the policy makes the same token
// usable (positive control).
func TestPhaseBPolicyDriftRefusesApproval(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {RequireApproval: true}})
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, nil); st != http.StatusAccepted {
		t.Fatalf("submit: %d", st)
	}
	run := e.latestRun(t)
	if run.State != store.StateAwaitingApproval || run.SemanticSnapshot == "" {
		t.Fatalf("run %s snapshot %q", run.State, run.SemanticSnapshot)
	}
	st, body := e.req(t, http.MethodPost, "/v1/runs/"+run.ID+"/approval-token", "operator-test-token", "", nil)
	if st != http.StatusOK {
		t.Fatalf("mint %d", st)
	}
	tokBody, _ := json.Marshal(map[string]any{"approval_token": body["approval_token"]})

	e.setTarget("payments", func(tc *config.TargetConfig) {
		tc.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000000"}}
	})
	st, body = e.req(t, http.MethodPost, "/v1/runs/"+run.ID+"/approve", "operator-test-token", string(tokBody), nil)
	wantProblem(t, st, body, http.StatusConflict, problemTypeSemanticSnapshotDrift)
	if e.applied.Load() != 0 {
		t.Fatal("drifted approval reached the upstream")
	}
	if got := e.run(t, run.ID).State; got != store.StateAwaitingApproval {
		t.Fatalf("state %s", got)
	}
	if !e.hasEvent(t, run.ID, EventSemanticSnapshotDrift) {
		t.Fatal("no signed drift event")
	}

	e.setTarget("payments", func(tc *config.TargetConfig) { tc.Policy = nil })
	if st, body = e.req(t, http.MethodPost, "/v1/runs/"+run.ID+"/approve", "operator-test-token", string(tokBody), nil); st != http.StatusOK {
		t.Fatalf("positive control: %d %v", st, body)
	}
	if e.applied.Load() != 1 {
		t.Fatal("approved run did not dispatch exactly once")
	}
}

// B1 resume path: the pre-dispatch gate refuses a resumed run whose policy
// drifted. The run is parked in RETRYABLE_CONFLICT by a real resource-lock
// conflict (the test holds the persisted fence on the resource).
func TestPhaseBPolicyDriftRefusesResumeAtDispatchGate(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	tok, err := e.s.concurrency.Acquire(t.Context(), "R", "test-holder", "test", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Idempotency-Key": "resume-1", "X-Seigo-Resource-Key": "R"}
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, hdr); st != http.StatusConflict {
		t.Fatalf("submit under held lock: %d", st)
	}
	run := e.latestRun(t)
	if run.State != store.StateRetryableConflict {
		t.Fatalf("state %s", run.State)
	}
	if err := e.s.concurrency.Abort(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	e.setTarget("payments", func(tc *config.TargetConfig) {
		tc.Policy = &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000000"}}
	})
	st, body := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, hdr)
	wantProblem(t, st, body, http.StatusConflict, problemTypeSemanticSnapshotDrift)
	if e.applied.Load() != 0 {
		t.Fatal("drifted resume reached the upstream")
	}
	if got := e.run(t, run.ID); got.State != store.StateFailed || !strings.HasPrefix(got.ErrorSummary, "semantic_snapshot_drift") {
		t.Fatalf("state %s %q", got.State, got.ErrorSummary)
	}
	if !e.hasEvent(t, run.ID, EventSemanticSnapshotDrift) {
		t.Fatal("no signed drift event")
	}
}

// B1 / B3 phantom tool: an MCP tool redefined or removed downstream after
// admission refuses the approval; a run admitted under the current
// definition approves (positive control).
func TestPhaseBToolSchemaDriftAndPhantomTool(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {RequireApproval: true}})
	list := func() {
		if st, _ := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil); st != http.StatusOK {
			t.Fatalf("tools/list %d", st)
		}
	}
	call := func(order string) store.RunRecord {
		st, _ := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token",
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"refund","arguments":{"order":"`+order+`"}}}`, nil)
		if st != http.StatusAccepted {
			t.Fatalf("tools/call %d", st)
		}
		return e.latestRun(t)
	}
	list()
	redefined := call("o-redef")
	removed := call("o-removed")

	e.mu.Lock()
	e.tools = `[{"name":"refund","inputSchema":{"type":"object","properties":{"order":{"type":"string"},"to_account":{"type":"string"}}}}]`
	e.mu.Unlock()
	list()
	st, body := e.approve(t, redefined.ID)
	wantProblem(t, st, body, http.StatusConflict, problemTypeSemanticSnapshotDrift)

	current := call("o-current")
	if st, body = e.approve(t, current.ID); st != http.StatusOK {
		t.Fatalf("positive control: %d %v", st, body)
	}
	if e.applied.Load() != 1 {
		t.Fatalf("upstream calls %d, want 1", e.applied.Load())
	}

	e.mu.Lock()
	e.tools = `[]`
	e.mu.Unlock()
	list()
	st, body = e.approve(t, removed.ID)
	wantProblem(t, st, body, http.StatusConflict, problemTypeSemanticSnapshotDrift)
	if e.applied.Load() != 1 || !e.hasEvent(t, removed.ID, EventSemanticSnapshotDrift) {
		t.Fatal("phantom tool dispatched or unrecorded")
	}
}

// A run stored before migration v8 carries no snapshot and is not refused.
func TestPhaseBLegacyRunWithoutSnapshotPasses(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {RequireApproval: true}})
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, nil); st != http.StatusAccepted {
		t.Fatal("submit")
	}
	run := e.latestRun(t)
	run.SemanticSnapshot = ""
	if err := e.s.checkSnapshot(context.Background(), run); err != nil {
		t.Fatalf("legacy run refused: %v", err)
	}
}

func epochHeaders(session string, ep int, branch, resource string) map[string]string {
	h := map[string]string{"X-Seigo-Session-Id": session, "X-Seigo-Epoch": strconv.Itoa(ep), "X-Seigo-Branch-Id": branch}
	if resource != "" {
		h["X-Seigo-Resource-Key"] = resource
	}
	return h
}

// B2 / T12: rolling a session back abandons its active epoch. A run
// awaiting approval in that epoch is failed with a signed epoch_abandoned
// event and its approval is refused; nothing reaches the upstream.
func TestPhaseBRollbackAbandonsAwaitingRun(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {RequireApproval: true}})
	if st, _ := e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"s1"}`, nil); st != http.StatusCreated {
		t.Fatal("start")
	}
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, epochHeaders("s1", 1, "main", "")); st != http.StatusAccepted {
		t.Fatalf("submit %d", st)
	}
	run := e.latestRun(t)
	if run.Inputs["_seigo_epoch"] != "1" || run.Inputs["_seigo_epoch_branch"] != "main" {
		t.Fatalf("epoch not bound: %v", run.Inputs)
	}
	if st, body := e.req(t, http.MethodPost, "/v1/epochs/rollback", "operator-test-token", `{"session_id":"s1","to_epoch":1,"new_branch":"b2"}`, nil); st != http.StatusOK {
		t.Fatalf("rollback %d %v", st, body)
	}
	if got := e.run(t, run.ID).State; got != store.StateFailed {
		t.Fatalf("state %s", got)
	}
	if !e.hasEvent(t, run.ID, EventEpochAbandoned) {
		t.Fatal("no signed epoch_abandoned event")
	}
	st, _ := e.req(t, http.MethodPost, "/v1/runs/"+run.ID+"/approval-token", "operator-test-token", "", nil)
	if st == http.StatusOK {
		t.Fatal("approval token minted for an abandoned run")
	}
	if e.applied.Load() != 0 {
		t.Fatal("abandoned run reached the upstream")
	}
	// Positive control: the successor epoch admits and approves.
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", `{"order":"o-2","amount":5}`, epochHeaders("s1", 2, "b2", "")); st != http.StatusAccepted {
		t.Fatalf("successor submit %d", st)
	}
	if st, body := e.approve(t, e.latestRun(t).ID); st != http.StatusOK || e.applied.Load() != 1 {
		t.Fatalf("successor approve %d %v", st, body)
	}
}

// B2 crash window: the abandonment ledger is updated before the checkpoint
// tracker forks. A crash in between leaves the tracker still at the old
// epoch, so the tracker's own check passes; the ledger's AdmitEgress gate
// refuses the dispatch, and the next sweep fails the cancelled run.
func TestPhaseBAbandonedIntentRefusedAtEgressGate(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {RequireApproval: true}})
	if st, _ := e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"s2"}`, nil); st != http.StatusCreated {
		t.Fatal("start")
	}
	if st, _ := e.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, epochHeaders("s2", 1, "main", "")); st != http.StatusAccepted {
		t.Fatal("submit")
	}
	run := e.latestRun(t)
	// Simulated crash: ledger abandoned, tracker not yet forked, runs not failed.
	if err := e.s.abandonEpoch(context.Background(), "supervisor", "s2", 1, 2, "s2@1", "crash test"); err != nil {
		t.Fatal(err)
	}
	st, body := e.approve(t, run.ID)
	wantProblem(t, st, body, http.StatusConflict, problemTypeEpochAbandoned)
	if e.applied.Load() != 0 {
		t.Fatal("abandoned intent reached the upstream")
	}
	if !e.hasEvent(t, run.ID, EventEpochAbandoned) {
		t.Fatal("no signed epoch_abandoned event")
	}

	// A second run admitted before the crash, still awaiting approval, is
	// failed by the sweep.
	e2 := newPhaseBEnv(t, map[string]config.TargetConfig{"payments": {RequireApproval: true}})
	e2.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"s3"}`, nil)
	e2.req(t, http.MethodPost, "/proxy/payments/refunds", "agent-test-token", refundBody, epochHeaders("s3", 1, "main", ""))
	pending := e2.latestRun(t)
	if err := e2.s.abandonEpoch(context.Background(), "supervisor", "s3", 1, 2, "s3@1", "crash test"); err != nil {
		t.Fatal(err)
	}
	if got := e2.run(t, pending.ID).State; got != store.StateAwaitingApproval {
		t.Fatalf("precondition: %s", got)
	}
	phaseBSweep(t, e2.s)
	if got := e2.run(t, pending.ID).State; got != store.StateFailed {
		t.Fatalf("sweep left %s", got)
	}
}

// B2 / B3 tool-effect reordering: run A is admitted in epoch 1 on resource
// R; before it reaches dispatch, the session advances and run B (epoch 2)
// writes R. A must not apply after B: 409 stale-resource-frontier, with
// only B's call upstream. Scaffolding: a test hook runs B at a fixed point
// inside A's live request (after admission, before execution guards).
func TestPhaseBStaleResourceFrontierRefused(t *testing.T) {
	for _, advance := range []bool{true, false} {
		t.Run("advance="+strconv.FormatBool(advance), func(t *testing.T) {
			e := newPhaseBEnv(t, map[string]config.TargetConfig{"inventory": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
			e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"s4"}`, nil)
			var fired atomic.Bool
			var bStatus int
			bEpoch := 1
			e.s.testHookBeforeExecGuards = func(run store.RunRecord) {
				if fired.Swap(true) {
					return // B itself
				}
				func() {
					if advance {
						e.req(t, http.MethodPost, "/v1/epochs/advance", "operator-test-token", `{"session_id":"s4"}`, nil)
						bEpoch = 2
					}
					bStatus, _ = e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", `{"sku":"b"}`, epochHeaders("s4", bEpoch, "main", "R"))
				}()
			}
			st, body := e.req(t, http.MethodPost, "/proxy/inventory/items", "agent-test-token", `{"sku":"a"}`, epochHeaders("s4", 1, "main", "R"))
			if bStatus != http.StatusOK {
				t.Fatalf("B: %d", bStatus)
			}
			if !advance {
				// Negative control: same epoch, both apply.
				if st != http.StatusOK || e.applied.Load() != 2 {
					t.Fatalf("same-epoch A: %d %v applied=%d", st, body, e.applied.Load())
				}
				return
			}
			wantProblem(t, st, body, http.StatusConflict, problemTypeStaleResourceFrontier)
			if e.applied.Load() != 1 {
				t.Fatalf("applied %d, want 1 (B only)", e.applied.Load())
			}
			f, ok, err := e.s.store.GetResourceFrontier(context.Background(), "default", frontierKey("s4", "R"))
			if err != nil || !ok || f.Epoch != 2 {
				t.Fatalf("frontier %+v %v %v", f, ok, err)
			}
			if a := e.latestRun(t); a.State != store.StateFailed || !e.hasEvent(t, a.ID, EventStaleResourceFrontier) {
				// latestRun is A: created first but ListRuns orders by creation; find A explicitly.
				runs, _ := e.s.store.ListRuns(context.Background(), 10)
				found := false
				for _, r := range runs {
					if r.Inputs["_http_body"] == `{"sku":"a"}` {
						found = r.State == store.StateFailed && e.hasEvent(t, r.ID, EventStaleResourceFrontier)
					}
				}
				if !found {
					t.Fatal("A not failed with a signed stale_resource_frontier event")
				}
			}
		})
	}
}

// B2 / T12 memory: entries written in an epoch that a rollback superseded
// are excluded from /v1/memory/query and /v1/memory/retrieve. The tracker
// is rolled back directly (no memory fence) so the epoch filter alone is
// under test; a second session goes through the full rollback handler.
func TestPhaseBAbandonedEpochMemoryExcluded(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"unused": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	write := func(id, session string, ep int, branch string) {
		b, _ := json.Marshal(memory.Entry{ID: id, Content: id, Provenance: memory.TrustedUser, SessionID: session, Epoch: uint64(ep), BranchID: branch, EntryKind: memory.Fact})
		if st, body := e.req(t, http.MethodPost, "/v1/memory", "operator-test-token", string(b), nil); st != http.StatusCreated {
			t.Fatalf("write %s: %d %v", id, st, body)
		}
	}
	ids := func(entries []memory.Entry) string {
		var out []string
		for _, x := range entries {
			out = append(out, x.ID)
		}
		return strings.Join(out, ",")
	}
	query := func() string {
		r, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/v1/memory/query", nil)
		r.Header.Set("Authorization", "Bearer operator-test-token")
		resp, err := testintent.Do(e.ts.Client(), r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var entries []memory.Entry
		_ = json.NewDecoder(resp.Body).Decode(&entries)
		return ids(entries)
	}
	retrieve := func(session string, ep int, branch string) (int, string) {
		r, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/v1/memory/retrieve?session_id="+session+"&epoch="+strconv.Itoa(ep)+"&branch_id="+branch, nil)
		r.Header.Set("Authorization", "Bearer operator-test-token")
		resp, err := testintent.Do(e.ts.Client(), r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Entries []memory.Entry `json:"entries"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, ids(out.Entries)
	}

	e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"m1"}`, nil)
	write("m1-e1", "m1", 1, "main")
	e.req(t, http.MethodPost, "/v1/epochs/advance", "operator-test-token", `{"session_id":"m1"}`, nil)
	write("m1-e2", "m1", 2, "main")
	if st, got := retrieve("m1", 2, "main"); st != http.StatusOK || got != "m1-e2,m1-e1" {
		t.Fatalf("before rollback: %d %q", st, got)
	}
	// Tracker-only rollback: no memory fence is written.
	if _, err := e.s.epochs.RollbackAndFork(t.Context(), "m1", 1, "clean"); err != nil {
		t.Fatal(err)
	}
	if got := query(); strings.Contains(got, "m1-e2") || !strings.Contains(got, "m1-e1") {
		t.Fatalf("query after rollback: %q", got)
	}
	if st, got := retrieve("m1", 3, "clean"); st != http.StatusOK || got != "m1-e1" {
		t.Fatalf("retrieve after rollback: %d %q", st, got)
	}
	if st, _ := retrieve("m1", 2, "main"); st != http.StatusConflict {
		t.Fatalf("stale retrieval handle: %d", st)
	}

	// Full handler path.
	e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"m2"}`, nil)
	e.req(t, http.MethodPost, "/v1/epochs/advance", "operator-test-token", `{"session_id":"m2"}`, nil)
	write("m2-e2", "m2", 2, "main")
	if st, body := e.req(t, http.MethodPost, "/v1/epochs/rollback", "operator-test-token", `{"session_id":"m2","to_epoch":1,"new_branch":"b"}`, nil); st != http.StatusOK {
		t.Fatalf("rollback %d %v", st, body)
	}
	if got := query(); strings.Contains(got, "m2-e2") {
		t.Fatalf("abandoned m2 memory visible: %q", got)
	}
	if st, got := retrieve("m2", 3, "b"); st != http.StatusOK || got != "" {
		t.Fatalf("retrieve m2: %d %q", st, got)
	}
}

// Writes are stamped with the caller's bound tenant; asserting another
// tenant is refused.
func TestPhaseBMemoryTenantBinding(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"unused": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	e.s.auth.PrincipalTenants = map[string]string{"supervisor": "acme"}
	e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"t"}`, nil)
	b, _ := json.Marshal(memory.Entry{ID: "t1", Content: "x", Provenance: memory.TrustedUser, EntryKind: memory.Fact, Tenant: "globex", SessionID: "t", Epoch: 1, BranchID: "main"})
	if st, _ := e.req(t, http.MethodPost, "/v1/memory", "operator-test-token", string(b), nil); st != http.StatusForbidden {
		t.Fatalf("cross-tenant write: %d", st)
	}
	b, _ = json.Marshal(memory.Entry{ID: "t2", Content: "x", Provenance: memory.TrustedUser, EntryKind: memory.Fact, SessionID: "t", Epoch: 1, BranchID: "main"})
	st, body := e.req(t, http.MethodPost, "/v1/memory", "operator-test-token", string(b), nil)
	if st != http.StatusCreated || body["tenant"] != "acme" {
		t.Fatalf("write: %d %v", st, body)
	}
}
