package server

// The stdio proxy against the guarantees of the HTTP-MCP route: the same
// derived keys, the same semantic snapshot, the same epoch ledger.
//
// Evidence class: implementation. The real proxy.Serve runs over pipes on
// the same SQLite store as a real server; the downstream MCP server is an
// in-process script that counts the calls it applies. Competing events
// (a rollback, a policy change) are placed by a store wrapper that runs a
// callback right after the real dispatch claim, or by restarting the proxy.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// afterClaim runs a callback once, after the first dispatch claim.
type afterClaim struct {
	store.Backend
	fn func()
}

func (a *afterClaim) ClaimWithEvents(ctx context.Context, id *proof.Identity, c store.ClaimRequest) (store.Grant, bool, error) {
	gen, ok, err := a.Backend.ClaimWithEvents(ctx, id, c)
	if fn := a.fn; fn != nil {
		a.fn = nil
		fn()
	}
	return gen, ok, err
}

const stdioRefund = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"refund","arguments":{"order":"o-1","amount":5}}}`
const stdioList = `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`

// stdio starts one proxy session on the server's store and returns the reply
// to each request, in order. A call of the tool "crash" is applied and never
// answered.
func (e *phaseBEnv) stdio(t *testing.T, opts proxy.Options, lines ...string) []string {
	t.Helper()
	for i := range lines {
		lines[i] = string(testintent.Line([]byte(lines[i])))
	}
	return e.stdioAsIs(t, opts, lines...)
}

// stdioAsIs gives the calls no key.
func (e *phaseBEnv) stdioAsIs(t *testing.T, opts proxy.Options, lines ...string) []string {
	t.Helper()
	if opts.Store == nil {
		opts.Store = e.s.store
	}
	if opts.Scope == "" {
		opts.Scope = "svc"
	}
	opts.Identity, opts.WorkDir, opts.CallTimeout = e.s.identity, t.TempDir(), 5*time.Second
	p, err := proxy.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = outW.Close() }()
		sc := bufio.NewScanner(inR)
		for sc.Scan() {
			var m struct {
				ID     json.RawMessage
				Method string
				Params struct{ Name string }
			}
			_ = json.Unmarshal(sc.Bytes(), &m)
			result := `{"ok":true}`
			switch m.Method {
			case "tools/list":
				e.mu.Lock()
				result = `{"tools":` + e.tools + `}`
				e.mu.Unlock()
			case "tools/call":
				e.applied.Add(1)
				if m.Params.Name == "crash" {
					return
				}
			}
			_, _ = io.WriteString(outW, `{"jsonrpc":"2.0","id":`+string(m.ID)+`,"result":`+result+"}\n")
		}
	}()
	var out strings.Builder
	_ = p.Serve(t.Context(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, outR, inW)
	_ = inW.Close()
	_ = inR.Close()
	<-done
	return strings.Split(strings.TrimSpace(out.String()), "\n")
}

func (e *phaseBEnv) wantStdio(t *testing.T, got, want string, applied int64) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("reply %s\nwant it to contain %q", got, want)
	}
	if n := e.applied.Load(); n != applied {
		t.Fatalf("downstream applied %d calls, want %d", n, applied)
	}
}

// parkStdio admits stdioRefund while its resource is locked, so the run is
// left in RETRYABLE_CONFLICT, and releases the lock.
func (e *phaseBEnv) parkStdio(t *testing.T, opts proxy.Options) store.RunRecord {
	t.Helper()
	tok, err := e.s.concurrency.Acquire(t.Context(), "R", "test-holder", "test", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	e.stdio(t, opts, stdioRefund)
	run := e.latestRun(t)
	if run.State != store.StateRetryableConflict || e.applied.Load() != 0 {
		t.Fatalf("not parked: %s", run.State)
	}
	if err := e.s.concurrency.Abort(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	return run
}

// identifiedBy is a configuration in which the calls to scope need no key.
func identifiedBy(scope string, fields ...string) *config.Config {
	return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{scope: {BaseURL: "http://127.0.0.1:1",
		Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: fields}}}
}

// The key of a stdio call is the one the conformance vectors fix for it. The
// Python and TypeScript SDKs are tested against the same vectors.
func TestStdioKeyMatchesSDKVectors(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/vectors/v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Keys []struct {
			Principal, Target, Tool, Arguments string
			Key                                string `json:"canonical_key"`
		} `json:"canonical_keys"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, k := range v.Keys {
		scope, ok := strings.CutPrefix(k.Target, "mcp:")
		if !ok {
			continue
		}
		n++
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"order"}}})
		// Whether the call is sent or waits for a person, it has its key.
		e.stdioAsIs(t, proxy.Options{Config: identifiedBy(scope, "order"), Scope: scope, Principal: k.Principal},
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+k.Tool+`","arguments":`+k.Arguments+`}}`)
		if run := e.latestRun(t); run.IdempotencyKey != k.Key {
			t.Fatalf("stdio key %s, vector %s", run.IdempotencyKey, k.Key)
		}
	}
	if n == 0 {
		t.Fatal("no MCP vector")
	}
}

// The same call under the same principal has one key on stdio and HTTP-MCP.
// Neither route answers with, or sends again, the other one's run.
func TestStdioKeyIsSharedWithHTTPMCP(t *testing.T) {
	const args = `{"amount":5,"order":"o-1"}`
	want, err := protocol.CanonicalKey(protocol.KeyInput{Principal: "worker", Target: "mcp:svc", Tool: "refund", Arguments: json.RawMessage(args)})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("http first", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"order"}}})
		if st, _ := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", stdioRefund, map[string]string{testintent.None: ""}); st != http.StatusOK {
			t.Fatalf("http call %d", st)
		}
		if k := e.latestRun(t).IdempotencyKey; k != want {
			t.Fatalf("http key %s", k)
		}
		e.wantStdio(t, e.stdioAsIs(t, proxy.Options{Config: identifiedBy("svc", "order"), Principal: "worker"}, stdioRefund)[0], "idempotency_conflict", 1)
		// Another principal has another key.
		was := e.latestRun(t).ID
		e.wantStdio(t, e.stdioAsIs(t, proxy.Options{Config: identifiedBy("svc", "order")}, stdioRefund)[0], "approval_required", 1) // the same order
		if run := e.latestRun(t); run.ID == was || run.IdempotencyKey == want {
			t.Fatalf("another principal got the run of the first")
		}
	})
	t.Run("stdio first", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"order"}}})
		e.wantStdio(t, e.stdioAsIs(t, proxy.Options{Config: identifiedBy("svc", "order"), Principal: "worker"}, stdioRefund)[0], `"ok":true`, 1)
		if k := e.latestRun(t).IdempotencyKey; k != want {
			t.Fatalf("stdio key %s", k)
		}
		st, body := e.req(t, http.MethodPost, "/mcp/svc", "agent-test-token", stdioRefund, map[string]string{testintent.None: ""})
		if st == http.StatusOK && body["error"] == nil {
			t.Fatalf("http answered with the stdio run: %d %v", st, body)
		}
		if n := e.applied.Load(); n != 1 {
			t.Fatalf("applied %d", n)
		}
	})
}

// A run left UNCERTAIN under the pre-v1 key is found after the upgrade and
// not sent again under a new key.
func TestStdioFindsRunUnderLegacyKey(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"order"}}})
	const crash = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"crash","arguments":{"order":"o-1"}}}`
	legacy, err := identity.ForMCPTool("svc", "crash", json.RawMessage(`{"order":"o-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]string{"scope": "svc", "tool": "crash", "arguments": `{"order":"o-1"}`}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	run := store.RunRecord{ID: "run_old", ActionName: "mcp:svc:crash", IdempotencyKey: legacy, State: store.StateUncertain,
		Inputs: inputs, CreatedAt: now, UpdatedAt: now, TenantID: "default", ErrorSummary: "lost reply"}
	if _, created, err := e.s.store.CreateRunWithEventIfNotExists(t.Context(), e.s.identity, run, store.AdmittedEvent(run, "old-proxy")); err != nil || !created {
		t.Fatalf("%v %v", created, err)
	}
	e.wantStdio(t, e.stdioAsIs(t, proxy.Options{Config: identifiedBy("svc", "order")}, crash)[0], "blocked_blind_replay", 0)
	// A different call has no legacy run and is sent.
	e.stdioAsIs(t, proxy.Options{Config: identifiedBy("svc", "order")}, strings.Replace(crash, "o-1", "o-2", 1))
	if n, k := e.applied.Load(), e.latestRun(t).IdempotencyKey; n != 1 || !strings.HasPrefix(k, protocol.KeyPrefixDerived) {
		t.Fatalf("control: applied %d, key %s", n, k)
	}
}

// A parked run is refused when the operator's policy or the downstream
// tool definition changed since admission, and sent when neither did.
func TestStdioSnapshotDriftRefused(t *testing.T) {
	withPolicy := func(expr string) *config.Config {
		return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": {BaseURL: "http://127.0.0.1:1",
			Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{expr}}}}}
	}
	opts := func(cfg *config.Config) proxy.Options {
		return proxy.Options{Config: cfg, PolicyDefault: config.DefaultAllow, Guard: guard.Request{ResourceKey: "R"}}
	}
	refused := func(t *testing.T, e *phaseBEnv, run store.RunRecord, reply, field string) {
		t.Helper()
		e.wantStdio(t, reply, "semantic_snapshot_drift", 0)
		if strings.Contains(reply, field) {
			t.Fatalf("the agent is told %s: %s", field, reply)
		}
		if got := e.run(t, run.ID); got.State != store.StateFailed || !strings.Contains(got.ErrorSummary, field) || !e.hasEvent(t, run.ID, admission.EventSemanticSnapshotDrift) {
			t.Fatalf("state %s, drift event %v", got.State, e.hasEvent(t, run.ID, admission.EventSemanticSnapshotDrift))
		}
		// The refused run gave its lock back.
		tok, err := e.s.concurrency.Acquire(t.Context(), "R", "after", "test", 0, time.Minute)
		if err != nil {
			t.Fatalf("lock still held: %v", err)
		}
		_ = e.s.concurrency.Abort(t.Context(), tok)
	}
	t.Run("policy", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		run := e.parkStdio(t, opts(withPolicy("amount > 10")))
		refused(t, e, run, e.stdio(t, opts(withPolicy("amount > 99")), stdioRefund)[0], "policy_rev")
	})
	t.Run("tool definition", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.stdio(t, opts(nil), stdioList)
		run := e.parkStdio(t, opts(nil))
		e.mu.Lock()
		e.tools = `[{"name":"refund","inputSchema":{"type":"object","properties":{"to_account":{"type":"string"}}}}]`
		e.mu.Unlock()
		refused(t, e, run, e.stdio(t, opts(nil), stdioList, stdioRefund)[1], "tool_schema_hash")
	})
	t.Run("unchanged", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.stdio(t, opts(nil), stdioList)
		e.parkStdio(t, opts(withPolicy("amount > 10")))
		e.wantStdio(t, e.stdio(t, opts(withPolicy("amount > 10")), stdioList, stdioRefund)[1], `"ok":true`, 1)
	})
}

// A retry that the gate refuses leaves the run UNCERTAIN: the first attempt
// may have been applied.
func TestStdioRefusedRetryStaysUncertain(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	const crash = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"crash","arguments":{"amount":5}}}`
	cfg := func(expr string) *config.Config {
		return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": {BaseURL: "http://127.0.0.1:1", Effect: string(config.EffectIdempotent), MCPIdempotency: &config.MCPIdempotency{Key: "arguments.key", Supported: true}, DedupeRetention: "24h",
			Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{expr}}}}}
	}
	e.stdio(t, proxy.Options{Config: cfg("amount > 10")}, crash)
	run := e.latestRun(t)
	if run.State != store.StateUncertain || e.applied.Load() != 1 {
		t.Fatalf("precondition: %s", run.State)
	}
	e.wantStdio(t, e.stdio(t, proxy.Options{Config: cfg("amount > 99")}, crash)[0], "do_not_retry_outcome_unknown", 1)
	if got := e.run(t, run.ID); got.State != store.StateUncertain || !strings.HasPrefix(got.ErrorSummary, "semantic_snapshot_drift") {
		t.Fatalf("state %s: %s", got.State, got.ErrorSummary)
	}
	// Control: under the admitted policy the idempotent call is retried.
	e = newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	e.stdio(t, proxy.Options{Config: cfg("amount > 10")}, crash)
	e.stdio(t, proxy.Options{Config: cfg("amount > 10")}, crash)
	if n := e.applied.Load(); n != 2 {
		t.Fatalf("control applied %d", n)
	}
}

func (e *phaseBEnv) operator(t *testing.T, path, body string, want int) {
	t.Helper()
	if st, out := e.req(t, http.MethodPost, path, "operator-test-token", body, nil); st != want {
		t.Fatalf("%s: %d %v", path, st, out)
	}
}

// A stdio run belongs to the epoch it was admitted in: the ledger knows it,
// and once the epoch is abandoned it is never sent.
func TestStdioEpochAbandonmentRefused(t *testing.T) {
	inEpoch := func(session string, ep uint64) proxy.Options {
		return proxy.Options{PolicyDefault: config.DefaultAllow, Guard: guard.Request{SessionID: session, Epoch: ep, BranchID: "main", ResourceKey: "R"}}
	}
	t.Run("rollback between claim and send", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.operator(t, "/v1/epochs/start", `{"session_id":"s1"}`, http.StatusCreated)
		o := inEpoch("s1", 1)
		o.Store = &afterClaim{e.s.store, func() {
			e.operator(t, "/v1/epochs/rollback", `{"session_id":"s1","to_epoch":1,"new_branch":"b2"}`, http.StatusOK)
		}}
		e.wantStdio(t, e.stdio(t, o, stdioRefund)[0], "epoch_abandoned", 0)
		if run := e.latestRun(t); run.State != store.StateFailed || !e.hasEvent(t, run.ID, admission.EventEpochAbandoned) {
			t.Fatalf("state %s", run.State)
		}
	})
	// The ledger alone refuses: a crash between the ledger update and the
	// tracker fork leaves the tracker at the old epoch.
	t.Run("ledger only", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.operator(t, "/v1/epochs/start", `{"session_id":"s2"}`, http.StatusCreated)
		o := inEpoch("s2", 1)
		o.Store = &afterClaim{e.s.store, func() {
			if err := e.s.abandonEpoch(context.Background(), "supervisor", "s2", 1, 2, "s2@1", "crash test"); err != nil {
				t.Error(err)
			}
		}}
		e.wantStdio(t, e.stdio(t, o, stdioRefund)[0], "epoch_abandoned", 0)
	})
	t.Run("rollback cancels a parked run", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.operator(t, "/v1/epochs/start", `{"session_id":"s3"}`, http.StatusCreated)
		run := e.parkStdio(t, inEpoch("s3", 1))
		if run.Inputs["_seigo_epoch"] != "1" || run.Inputs["_seigo_epoch_branch"] != "main" {
			t.Fatalf("epoch not bound: %v", run.Inputs)
		}
		e.operator(t, "/v1/epochs/rollback", `{"session_id":"s3","to_epoch":1,"new_branch":"b2"}`, http.StatusOK)
		if got := e.run(t, run.ID); got.State != store.StateFailed || !e.hasEvent(t, run.ID, admission.EventEpochAbandoned) {
			t.Fatalf("state %s", got.State)
		}
		if got := e.stdio(t, inEpoch("s3", 1), stdioRefund)[0]; !strings.Contains(got, `"isError":true`) || e.applied.Load() != 0 {
			t.Fatalf("retry in the abandoned epoch: %s", got)
		}
	})
	t.Run("sent in the current epoch", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.operator(t, "/v1/epochs/start", `{"session_id":"s4"}`, http.StatusCreated)
		e.wantStdio(t, e.stdio(t, inEpoch("s4", 1), stdioRefund)[0], `"ok":true`, 1)
		run := e.latestRun(t)
		l, err := (&epoch.Coordinator{KV: e.s.store}).Ledger(t.Context(), "s4")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(l)
		if !strings.Contains(string(raw), run.ID) {
			t.Fatalf("intent not in the ledger: %s", raw)
		}
	})
	t.Run("stale frontier", func(t *testing.T) {
		e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
		e.operator(t, "/v1/epochs/start", `{"session_id":"s5"}`, http.StatusCreated)
		o := inEpoch("s5", 1)
		o.Store = &afterClaim{e.s.store, func() {
			if _, err := e.s.store.ClaimResourceFrontier(context.Background(), "default", admission.FrontierKey("s5", "R"), 2, "run_newer", e.s.nowUTC()); err != nil {
				t.Error(err)
			}
		}}
		e.wantStdio(t, e.stdio(t, o, stdioRefund)[0], "stale_resource_frontier", 0)
	})
}

// A tools/list that cannot be recorded is not shown to the client.
func TestStdioUnreadableToolsListWithheld(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	e.tools = `"none"`
	got := e.stdio(t, proxy.Options{PolicyDefault: config.DefaultAllow}, stdioList)[0]
	if !strings.Contains(got, "-32603") || strings.Contains(got, `"tools":`) {
		t.Fatal(got)
	}
	e.tools = `[]`
	if got := e.stdio(t, proxy.Options{PolicyDefault: config.DefaultAllow}, stdioList)[0]; !strings.Contains(got, `"tools":[]`) {
		t.Fatal(got)
	}
}

// The proxy cannot be started into another tenant's namespace.
func TestStdioRefusesTenantNamespaces(t *testing.T) {
	e := newPhaseBEnv(t, map[string]config.TargetConfig{"svc": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	for _, g := range []guard.Request{{SessionID: "tenant/b/s1"}, {ResourceKey: "tenant/b/R"}, {ResourceKey: guard.CheckpointLockPrefix + "s1"}} {
		if _, err := proxy.New(proxy.Options{PolicyDefault: config.DefaultAllow, Store: e.s.store, Identity: e.s.identity, Guard: g}); err == nil {
			t.Fatalf("accepted %+v", g)
		}
	}
}
