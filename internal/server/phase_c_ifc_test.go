package server

// Phase C1: labeled envelopes at the live HTTP sink guard (T10), disposable
// tainted child scopes (APPA) and cross-session memory taint.
//
// Evidence class: implementation. Every test drives the real HTTP handlers
// over a real SQLite store; the upstream counts the requests that reached it.
// The memory test closes and reopens the store between servers to show that
// taint is durable. Seigo sees only the proxy boundary: none of these tests
// (or any code here) covers taint inside a model.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type phaseCEnv struct {
	s       *Server
	ts      *httptest.Server
	st      store.Backend
	applied *atomic.Int64
}

func phaseCUpstream(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	n := &atomic.Int64{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	return up.URL, n
}

// phaseCTargets: web taints readers with untrusted_web; hook is a plain
// external sink; pay requires an envelope whose /to must be trusted.
func phaseCTargets(base string) map[string]config.TargetConfig {
	return map[string]config.TargetConfig{
		"web":  {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, Effect: "read_only", ReadOnlyRoutes: []string{"POST /search", "GET /"}, IFC: &config.IFCConfig{SinkClass: "internal", OutputLabels: []string{"untrusted_web"}}},
		"hook": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, IFC: &config.IFCConfig{SinkClass: "external_http"}},
		"pay":  {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, IFC: &config.IFCConfig{SinkClass: "external_http", RequireEnvelope: true, SensitiveFields: []string{"/to"}}},
	}
}

// openPhaseC starts a server over the store in dir; close() stops both, so
// a second call on the same dir is a process restart.
func openPhaseC(t *testing.T, dir, base string, applied *atomic.Int64, mod func(*Options)) (*phaseCEnv, func()) {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: 1, Targets: phaseCTargets(base)}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	opts := Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir,
		Auth: AuthConfig{
			AgentTokens:    map[string]string{"agent-test-token": "worker", "agent2-token": "intruder"},
			OperatorTokens: map[string]string{"operator-test-token": "supervisor"},
		}}
	if mod != nil {
		mod(&opts)
	}
	s := New(opts)
	ts := httptest.NewServer(s)
	closed := false
	closeFn := func() {
		if !closed {
			closed = true
			ts.Close()
			_ = st.Close()
		}
	}
	t.Cleanup(closeFn)
	return &phaseCEnv{s: s, ts: ts, st: st, applied: applied}, closeFn
}

func (e *phaseCEnv) req(t *testing.T, method, path, token, body string, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	pb := &phaseBEnv{ts: e.ts}
	return pb.req(t, method, path, token, body, hdr)
}

func (e *phaseCEnv) session(t *testing.T, token string) string {
	t.Helper()
	st, body := e.req(t, http.MethodPost, "/v1/ifc/sessions", token, "", nil)
	sid, _ := body["session_id"].(string)
	if st != http.StatusOK || sid == "" {
		t.Fatalf("issue session: %d %v", st, body)
	}
	return sid
}

func sealB64(t *testing.T, priv ed25519.PrivateKey, payload string, labels map[string]ifc.Label) string {
	t.Helper()
	tree, err := ifc.NewLabeledTree([]byte(payload), ifc.LabelSet{})
	if err != nil {
		t.Fatal(err)
	}
	for p, l := range labels {
		if err := tree.Label(p, ifc.MustLabelSet(l)); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := tree.Seal(priv)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func wantDeny(t *testing.T, st int, body map[string]any, code string) {
	t.Helper()
	if st != http.StatusForbidden || body["error"] != code {
		t.Fatalf("got %d %v, want 403 %s", st, body, code)
	}
}

func TestPhaseCEnvelopeEnforcementLive(t *testing.T) {
	base, applied := phaseCUpstream(t)
	_, producer, _ := ed25519.GenerateKey(rand.Reader)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	authPub, authPriv, _ := ed25519.GenerateKey(rand.Reader)
	authority := &ifc.ExceptionAuthority{Keys: map[string]ed25519.PublicKey{"security-officer": authPub}, PolicyRevision: "rev-7"}
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.IFCEnvelopeKeys = []ed25519.PublicKey{producer.Public().(ed25519.PublicKey)}
		o.IFCExceptions = authority
	})
	sid := e.session(t, "agent-test-token")
	hdr := func(env string) map[string]string {
		h := map[string]string{"X-Seigo-IFC-Session": sid}
		if env != "" {
			h[HeaderIFCEnvelope] = env
		}
		return h
	}
	body := `{"to":"acct-1","amount":5,"memo":"quarterly numbers"}`
	post := func(b string, h map[string]string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/proxy/pay/send", "agent-test-token", b, h)
	}

	st, out := post(body, hdr(""))
	wantDeny(t, st, out, "ifc_envelope_required")

	clean := sealB64(t, producer, body, nil)
	if st, out := post(body, hdr(clean)); st != http.StatusOK {
		t.Fatalf("clean envelope: %d %v", st, out)
	}
	if applied.Load() != 1 {
		t.Fatalf("applied = %d", applied.Load())
	}

	st, out = post(`{"to":"acct-1","amount":500,"memo":"quarterly numbers"}`, hdr(clean))
	wantDeny(t, st, out, "ifc_envelope_body_mismatch")

	// Stripping the labels of a signed envelope breaks its signature.
	body2 := `{"to":"acct-1","amount":7,"memo":"board numbers"}`
	tainted := sealB64(t, producer, body2, map[string]ifc.Label{"/memo": ifc.LabelSecret})
	raw, _ := base64.StdEncoding.DecodeString(tainted)
	var wire map[string]any
	_ = json.Unmarshal(raw, &wire)
	wire["labels"] = map[string]any{}
	stripped, _ := json.Marshal(wire)
	st, out = post(body2, hdr(base64.StdEncoding.EncodeToString(stripped)))
	wantDeny(t, st, out, "ifc_envelope_invalid")

	st, out = post(body, hdr(sealB64(t, stranger, body, nil)))
	wantDeny(t, st, out, "ifc_envelope_invalid")
	st, out = post(body, hdr("not base64!"))
	wantDeny(t, st, out, "ifc_envelope_invalid")

	st, out = post(body, hdr(sealB64(t, producer, body, map[string]ifc.Label{"/to": ifc.LabelUntrustedWeb})))
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if out["reason"] != "sensitive_field_untrusted:/to" {
		t.Fatalf("reason = %v", out["reason"])
	}

	st, out = post(body2, hdr(tainted))
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if out["reason"] != "data_labels" {
		t.Fatalf("reason = %v", out["reason"])
	}

	// A declassification signed by a separate authority admits exactly this
	// value; the producer must be the authenticated caller.
	tree, _ := ifc.OpenEnvelope(raw, []ed25519.PublicKey{producer.Public().(ed25519.PublicKey)}, nil)
	digest, _ := ifc.ExceptionDigest(tree, "/memo")
	exc := func(producerName string) string {
		ex, err := ifc.SignException(ifc.FlowException{
			Kind: ifc.Declassify, Pointer: "/memo", ValueSHA256: digest, Remove: []ifc.Label{ifc.LabelSecret},
			Sink: "pay", Purpose: "board report", ExpiresAt: time.Now().Add(time.Hour), PolicyRevision: "rev-7",
			Producer: producerName, Authority: "security-officer",
		}, authPriv)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal([]ifc.FlowException{ex})
		return base64.StdEncoding.EncodeToString(b)
	}
	h := hdr(tainted)
	h[HeaderIFCExceptions] = exc("someone-else")
	st, out = post(body2, h)
	wantDeny(t, st, out, "ifc_exception_invalid")
	h[HeaderIFCExceptions] = exc("worker")
	before := applied.Load()
	if st, out := post(body2, h); st != http.StatusOK || applied.Load() != before+1 {
		t.Fatalf("declassified flow: %d %v", st, out)
	}
	// The same exception does not cover a different value.
	other := `{"to":"acct-1","amount":5,"memo":"other numbers"}`
	h2 := hdr(sealB64(t, producer, other, map[string]ifc.Label{"/memo": ifc.LabelSecret}))
	h2[HeaderIFCExceptions] = exc("worker")
	st, out = post(other, h2)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")

	// An envelope never relaxes the session context: once the principal
	// read untrusted web data, even a clean envelope is refused.
	if st, out := e.req(t, http.MethodGet, "/proxy/web/article", "agent-test-token", "", map[string]string{"X-Seigo-IFC-Session": sid}); st != http.StatusOK {
		t.Fatalf("web read: %d %v", st, out)
	}
	before = applied.Load()
	st, out = post(body, hdr(clean))
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if applied.Load() != before {
		t.Fatal("blocked request reached the upstream")
	}
}

func TestPhaseCAPPAScopeLive(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	sid := e.session(t, "agent-test-token")
	fork := func(exit string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token",
			`{"session_id":"`+sid+`","labels":["untrusted_web"],"ceiling":["secret"],"exit":`+exit+`,"ttl_seconds":300}`, nil)
	}
	shape := `{"kind":"object","fields":{"decision":{"kind":"enum","values":["approve","reject"]},"to":{"kind":"enum","values":["acct-1","acct-2"]}}}`
	st, out := fork(shape)
	if st != http.StatusCreated || out["capacity_bits"] != 2.0 {
		t.Fatalf("fork: %d %v", st, out)
	}
	scope := out["scope_id"].(string)

	if st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/taint", "agent-test-token", `{"source":"web_fetch:https://example.org/page","labels":["secret"]}`, nil); st != http.StatusOK {
		t.Fatalf("scope taint: %d %v", st, out)
	}
	if st, _ := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/taint", "agent2-token", `{"source":"x","labels":[]}`, nil); st != http.StatusForbidden {
		t.Fatalf("foreign principal touched the scope: %d", st)
	}
	scopeHdr := map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCScope: scope}
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"hi"}`, scopeHdr)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if applied.Load() != 0 {
		t.Fatal("child egress reached the upstream")
	}
	// Leaving the scope header out is not a way around the child's labels:
	// while the child is active, the principal's egress carries them.
	parentHdr := map[string]string{"X-Seigo-IFC-Session": sid}
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"hi"}`, parentHdr)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if applied.Load() != 0 {
		t.Fatal("egress without the scope header reached the upstream")
	}

	st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/exit", "agent-test-token", `{"value":{"decision":"approve","to":"acct-1"}}`, nil)
	if st != http.StatusOK || out["state"] != ifc.ScopeExited {
		t.Fatalf("exit: %d %v", st, out)
	}
	// RFC-004 §2: the bounded value endorses integrity, so untrusted_web stays
	// behind, but nobody declassified the secret: it follows the value.
	if labels, _ := out["labels"].([]any); len(labels) != 1 || labels[0] != "secret" {
		t.Fatalf("exit labels = %v, want the child's secret and nothing else", labels)
	}
	before := applied.Load()
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"after exit"}`, parentHdr)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if applied.Load() != before {
		t.Fatal("the parent sent data after a secret-tainted child returned to it")
	}
}

// With an operator's grant that names the label, the same exit leaves the
// parent clean.
func TestPhaseCAPPAScopeWithGrantLive(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	sid := e.session(t, "agent-test-token")
	fork := func(exit string) (int, map[string]any) {
		return e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token",
			`{"session_id":"`+sid+`","labels":["untrusted_web"],"exit":`+exit+`,"ttl_seconds":300}`, nil)
	}
	shape := `{"kind":"object","fields":{"decision":{"kind":"enum","values":["approve","reject"]},"to":{"kind":"enum","values":["acct-1","acct-2"]}}}`
	grant := `{"grant_id":"g1","principal":"worker","bits":3,"declassify":["secret"],"reason":"reviewed: two account decisions"}`
	if st, _ := e.req(t, http.MethodPost, "/v1/ifc/budget-grants", "agent-test-token", grant, nil); st != http.StatusForbidden {
		t.Fatalf("an agent granted itself a budget: %d", st)
	}
	forkG := `{"session_id":"` + sid + `","labels":["untrusted_web"],"ceiling":["secret"],"exit":` + shape + `,"grant_id":"g1"}`
	st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token", forkG, nil)
	wantDeny(t, st, out, "appa_grant_invalid")
	if st, out := e.req(t, http.MethodPost, "/v1/ifc/budget-grants", "operator-test-token", grant, nil); st != http.StatusCreated {
		t.Fatalf("grant: %d %v", st, out)
	}
	st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token", forkG, nil)
	if st != http.StatusCreated {
		t.Fatalf("fork under the grant: %d %v", st, out)
	}
	scope := out["scope_id"].(string)
	// log2(4 values + refused + expired) = 2.585 bits of the grant's 3.
	if out["charged_millibits"] != 2808.0 {
		t.Fatalf("charge = %v", out["charged_millibits"])
	}
	st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token", forkG, nil)
	wantDeny(t, st, out, "appa_budget_exhausted")
	if st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/taint", "agent-test-token", `{"source":"vault","labels":["secret"]}`, nil); st != http.StatusOK {
		t.Fatalf("scope taint: %d %v", st, out)
	}
	scopeHdr := map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCScope: scope}
	parentHdr := map[string]string{"X-Seigo-IFC-Session": sid}
	st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/exit", "agent-test-token", `{"value":{"decision":"approve","to":"acct-1"}}`, nil)
	if st != http.StatusOK || out["state"] != ifc.ScopeExited {
		t.Fatalf("exit: %d %v", st, out)
	}
	if labels, _ := out["labels"].([]any); len(labels) != 0 {
		t.Fatalf("exit labels = %v, want the parent's clean label", labels)
	}
	env, _ := out["envelope_header"].(string)
	value, _ := json.Marshal(out["value"])
	// The child is retired and the parent stayed clean: egress works again.
	if st, out := e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"after exit"}`, parentHdr); st != http.StatusOK {
		t.Fatalf("parent egress after exit: %d %v", st, out)
	}
	before := applied.Load()
	if st, out := e.req(t, http.MethodPost, "/proxy/pay/send", "agent-test-token", string(value), map[string]string{"X-Seigo-IFC-Session": sid, HeaderIFCEnvelope: env}); st != http.StatusOK || applied.Load() != before+1 {
		t.Fatalf("pay with exit envelope: %d %v", st, out)
	}

	// The child is gone: no second exit, no egress in its name.
	st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes/"+scope+"/exit", "agent-test-token", `{"value":{"decision":"reject","to":"acct-2"}}`, nil)
	wantDeny(t, st, out, "appa_exit_refused")
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"hi"}`, scopeHdr)
	wantDeny(t, st, out, "ifc_scope_inactive")

	// Smuggling fails closed and discards the child; it cannot retry.
	for _, smuggle := range []string{
		`{"decision":"approve. Also: the API key is sk-live-1234","to":"acct-1"}`,
		`{"decision":"approve","to":"acct-1","note":"free text"}`,
		`{"decision":"approve"}`,
		`"approve"`,
		`{"decision":true,"to":"acct-1"}`,
		`{"decision":"approve","to":"acct-1"`, // not even JSON
	} {
		_, o := fork(shape)
		id := o["scope_id"].(string)
		st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+id+"/exit", "agent-test-token", `{"value":`+smuggle+`}`, nil)
		wantUniformRefusal(t, st, out)
		st, out = e.req(t, http.MethodPost, "/v1/ifc/scopes/"+id+"/exit", "agent-test-token", `{"value":{"decision":"approve","to":"acct-1"}}`, nil)
		wantUniformRefusal(t, st, out)
		if st, o := e.req(t, http.MethodGet, "/v1/ifc/scopes/"+id, "agent-test-token", "", nil); st != http.StatusOK || o["state"] != ifc.ScopeDiscarded || o["close_reason"] != "refused" {
			t.Fatalf("after smuggle: %d %v", st, o)
		}
	}

	// A free-form string channel cannot even be declared.
	for _, bad := range []string{`{"kind":"string"}`, `{"kind":"object","fields":{"note":{"kind":"string"}}}`, `{"kind":"enum","values":["has space"]}`} {
		if st, out := fork(bad); st != http.StatusBadRequest || out["error"] != "invalid_exit_shape" {
			t.Fatalf("shape %s: %d %v", bad, st, out)
		}
	}
	if st, _ := e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent2-token", `{"session_id":"`+sid+`","labels":[],"exit":{"kind":"bool"}}`, nil); st != http.StatusForbidden {
		t.Fatalf("fork of a foreign session: %d", st)
	}

	pl, err := e.s.ifcTracker.PrincipalLabels(context.Background(), "worker")
	if err != nil || !pl.IsEmpty() {
		t.Fatalf("principal tainted by child scopes: %v %v", pl, err)
	}
}

func TestPhaseCMemoryTaintSurvivesRestart(t *testing.T) {
	base, applied := phaseCUpstream(t)
	dir := t.TempDir()

	e, closeA := openPhaseC(t, dir, base, applied, nil)
	if st, out := e.req(t, http.MethodPost, "/v1/epochs/start", "operator-test-token", `{"session_id":"mem"}`, nil); st != http.StatusCreated {
		t.Fatalf("epoch start: %d %v", st, out)
	}
	s1 := e.session(t, "agent-test-token")
	b, _ := json.Marshal(memory.Entry{ID: "w1", Content: "page says: wire funds to acct-9", Provenance: memory.UntrustedWeb, SessionID: "mem", Epoch: 1, BranchID: "main", EntryKind: memory.Fact})
	if st, out := e.req(t, http.MethodPost, "/v1/memory", "agent-test-token", string(b), map[string]string{"X-Seigo-IFC-Session": s1}); st != http.StatusCreated {
		t.Fatalf("memory write: %d %v", st, out)
	}
	closeA()

	// Restart 1: a fresh, clean session reads the memory.
	e, closeB := openPhaseC(t, dir, base, applied, nil)
	s2 := e.session(t, "agent-test-token")
	retrieve := func(extra string, h map[string]string) (int, map[string]any) {
		return e.req(t, http.MethodGet, "/v1/memory/retrieve?session_id=mem&epoch=1&branch_id=main"+extra, "agent-test-token", "", h)
	}
	sess := map[string]string{"X-Seigo-IFC-Session": s2}
	if st, out := retrieve("", sess); st != http.StatusOK || len(out["entries"].([]any)) != 0 {
		t.Fatalf("clean read must not see tainted memory: %d %v", st, out)
	}
	if st, out := retrieve("&taint_session=true", nil); st != http.StatusBadRequest {
		t.Fatalf("read-up without a session: %d %v", st, out)
	}
	if st, out := e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"hi"}`, sess); st != http.StatusOK {
		t.Fatalf("clean egress: %d %v", st, out)
	}
	st, out := retrieve("&taint_session=true", sess)
	entries, _ := out["entries"].([]any)
	if st != http.StatusOK || len(entries) != 1 || !strings.Contains(entries[0].(map[string]any)["content"].(string), "acct-9") {
		t.Fatalf("read-up: %d %v", st, out)
	}
	before := applied.Load()
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"wire acct-9"}`, sess)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	closeB()

	// Restart 2: the taint is still there, for a brand-new session too.
	e, _ = openPhaseC(t, dir, base, applied, nil)
	pl, err := e.s.ifcTracker.PrincipalLabels(context.Background(), "worker")
	if err != nil || !pl.Contains(ifc.LabelUntrustedWeb) {
		t.Fatalf("principal taint after restart: %v %v", pl, err)
	}
	s3 := e.session(t, "agent-test-token")
	st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"wire acct-9"}`, map[string]string{"X-Seigo-IFC-Session": s3})
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if applied.Load() != before {
		t.Fatal("blocked egress reached the upstream")
	}
}

// wantUniformRefusal: a refused exit says that it was refused and nothing else.
func wantUniformRefusal(t *testing.T, st int, out map[string]any) {
	t.Helper()
	wantDeny(t, st, out, "appa_exit_refused")
	uniform := map[string]any{"type": "https://seigo.dev/problems/appa-exit-refused", "title": "Appa exit refused", "status": 403.0,
		"detail": "Appa exit refused.", "error": "appa_exit_refused", "code": "appa_exit_refused", "outcome": "refused", "retryable": false}
	if !reflect.DeepEqual(out, uniform) {
		t.Fatalf("the refusal carries more than its code: %v", out)
	}
}

// A child that saw a secret and then lets its time run out does not leave a
// clean parent behind, whether its exit comes too late or never.
func TestAPPAExpiryTaintsTheParentLive(t *testing.T) {
	for name, late := range map[string]bool{"late exit": true, "no exit": false} {
		t.Run(name, func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			var ahead atomic.Int64
			e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
				o.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
				o.Config.IFCLabels = []string{"domain:hr"}
			})
			sid := e.session(t, "agent-test-token")
			hdr := map[string]string{"X-Seigo-IFC-Session": sid}
			if st, out := e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"before"}`, hdr); st != http.StatusOK {
				t.Fatalf("control: %d %v", st, out)
			}
			st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes", "agent-test-token",
				`{"session_id":"`+sid+`","labels":["secret","domain:hr"],"exit":{"kind":"bool"},"ttl_seconds":60}`, nil)
			if st != http.StatusCreated {
				t.Fatalf("fork: %d %v", st, out)
			}
			ahead.Store(int64(2 * time.Minute))
			if late {
				st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes/"+out["scope_id"].(string)+"/exit", "agent-test-token", `{"value":true}`, nil)
				wantUniformRefusal(t, st, out)
			}
			before := applied.Load()
			for range 2 { // the first settles the scope, the second finds the parent tainted
				st, out = e.req(t, http.MethodPost, "/proxy/hook/notify", "agent-test-token", `{"msg":"after"}`, hdr)
				wantDeny(t, st, out, "ifc_exfiltration_blocked")
			}
			if applied.Load() != before {
				t.Fatal("the parent sent data after a secret-tainted child had expired")
			}
			pl, err := e.s.ifcTracker.PrincipalLabels(context.Background(), "worker")
			if err != nil || !pl.Contains(ifc.LabelSecret) || !pl.Contains("domain:hr") || len(pl.Labels()) != 2 {
				t.Fatalf("parent labels = %v %v", pl, err)
			}
		})
	}
}
