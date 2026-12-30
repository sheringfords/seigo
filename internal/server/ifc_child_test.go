package server

// Child scopes with their own credential, the label ceiling and vocabulary, and
// the labels of durable answers.
//
// Evidence class: implementation. Every test drives the real HTTP handlers over
// a real SQLite store.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

const childParent = "agent-test-token"

func (e *phaseCEnv) forkChild(t *testing.T, token, sid, ceiling string) (scope, child string) {
	t.Helper()
	st, out := e.req(t, http.MethodPost, "/v1/ifc/scopes", token,
		`{"session_id":"`+sid+`","ceiling":[`+ceiling+`],"exit":{"kind":"bool"},"ttl_seconds":300}`, nil)
	child, _ = out["child_token"].(string)
	if st != http.StatusCreated || !strings.HasPrefix(child, ifc.ChildTokenPrefix) {
		t.Fatalf("fork: %d %v", st, out)
	}
	return out["scope_id"].(string), child
}

func (e *phaseCEnv) taintOf(t *testing.T, principal string) ifc.LabelSet {
	t.Helper()
	ls, err := e.s.ifcTracker.PrincipalLabels(context.Background(), principal)
	if err != nil {
		t.Fatal(err)
	}
	return ls
}

// labelledMod adds targets that write and answer with labelled data.
func labelledMod(base string) func(*Options) {
	return func(o *Options) {
		o.Config.IFCLabels = []string{"domain:hr"}
		o.Config.Targets["crm"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, IFC: &config.IFCConfig{SinkClass: "internal", OutputLabels: []string{"untrusted_web"}}}
		o.Config.Targets["vault"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, IFC: &config.IFCConfig{SinkClass: "internal", OutputLabels: []string{"secret"}}}
		o.Config.Targets["trap"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: base, IFC: &config.IFCConfig{SinkClass: "external_http", AutoQuarantine: true}}
	}
}

// The credential of a child does what a child does. Everything of its parent is
// refused, with authentication on and off.
func TestChildCredentialIsConfined(t *testing.T) {
	for _, auth := range []bool{true, false} {
		t.Run(fmt.Sprintf("auth=%v", auth), func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
				labelledMod(base)(o)
				if !auth {
					o.Auth, o.InsecureLocalDev = AuthConfig{}, true
				}
			})
			parent := childParent
			if !auth {
				parent = ""
			}
			sid := e.session(t, parent)
			scope, child := e.forkChild(t, parent, sid, `"untrusted_web"`)
			other, _ := e.forkChild(t, parent, sid, "")
			for _, c := range []struct{ method, path, body string }{
				{"GET", "/v1/ifc/scopes/" + scope, ""},
				{"POST", "/v1/ifc/scopes", `{"session_id":"` + sid + `","exit":{"kind":"bool"}}`},
				{"POST", "/v1/ifc/taint", `{"session_id":"` + sid + `","source":"x","labels":["secret"]}`},
				{"POST", "/v1/ifc/sessions", ""},
				{"GET", "/v1/ifc/budget", ""},
				{"POST", "/v1/ifc/budget-grants", `{}`},
				{"POST", "/v1/ifc/scopes/" + other + "/taint", `{"source":"x","labels":[]}`},
				{"POST", "/v1/ifc/scopes/" + other + "/exit", `{"value":true}`},
				{"GET", "/v1/memory", ""},
				{"GET", "/v1/runs", ""},
				{"GET", "/v1/tx", ""},
				{"POST", "/v1/quarantine", `{"target":"worker"}`},
				{"POST", "/v1/epochs/start", `{"session_id":"s"}`},
				{"POST", "/v1/gitfence/acquire", `{"scopes":["a"]}`},
				{"GET", "/v1/health", ""},
			} {
				st, out := e.req(t, c.method, c.path, child, c.body, nil)
				if st != http.StatusForbidden || out["error"] != "child_scope_forbidden" {
					t.Errorf("%s %s with the child's credential: %d %v", c.method, c.path, st, out)
				}
			}
			st, out := e.req(t, "GET", "/proxy/web/page", child, "", map[string]string{HeaderIFCScope: other})
			wantDeny(t, st, out, "child_scope_forbidden")

			// What the child reads through Seigo is on the child, not on the parent.
			if st, out := e.req(t, "GET", "/proxy/web/page", child, "", map[string]string{"X-Seigo-IFC-Session": sid}); st != http.StatusOK {
				t.Fatalf("child read: %d %v", st, out)
			}
			who := "worker"
			if !auth {
				who = "local-unauthenticated"
			}
			if ls := e.taintOf(t, who); !ls.IsEmpty() {
				t.Fatalf("the child's read tainted the parent: %v", ls)
			}
			c, err := e.s.ifcScopes.Get(context.Background(), who, scope)
			if err != nil || !c.Labels.Contains(ifc.LabelUntrustedWeb) {
				t.Fatalf("the child's read is not on the child: %+v %v", c, err)
			}
			if raw, _ := json.Marshal(c); strings.Contains(string(raw), child) {
				t.Fatal("the store holds the credential itself")
			}
			// The parent's view shows what was fixed at fork, and no credential.
			_, out = e.req(t, "GET", "/v1/ifc/scopes/"+scope, parent, "", nil)
			if _, shown := out["child_token"]; shown {
				t.Fatal("the credential is shown twice")
			}

			if st, out := e.req(t, "POST", "/v1/ifc/scopes/"+scope+"/exit", child, `{"value":true}`, nil); st != http.StatusOK {
				t.Fatalf("child exit: %d %v", st, out)
			}
			if st, out := e.req(t, "GET", "/proxy/web/page", child, "", nil); st != http.StatusUnauthorized {
				t.Fatalf("the credential outlived its scope: %d %v", st, out)
			}
		})
	}
}

// A child leaves nothing in a place that its parent reads. Without the refusal,
// the number of the child's calls under one resource key came back in the error
// of a call of the parent, with no label and no charge.
func TestChildHasNoSharedNames(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
	sid := e.session(t, childParent)
	_, child := e.forkChild(t, childParent, sid, `"untrusted_web"`)
	if st, out := e.req(t, "GET", "/proxy/web/page", child, "", nil); st != http.StatusOK {
		t.Fatalf("child read: %d %v", st, out)
	}
	before := applied.Load()
	for _, h := range append([]string{"X-Seigo-Callback-URL"}, childForbiddenHeaders...) {
		for path, body := range map[string]string{"/proxy/crm/x": `{"n":1}`, "/mcp/crm": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`} {
			st, out := e.req(t, "POST", path, child, body, map[string]string{h: "7"})
			wantDeny(t, st, out, "child_scope_forbidden")
		}
	}
	if applied.Load() != before {
		t.Fatal("a refused call was sent")
	}
	if st, out := e.req(t, "POST", "/proxy/crm/x", child, `{"n":1}`, nil); st != http.StatusOK {
		t.Fatalf("control: the call itself: %d %v", st, out)
	}

	// Whoever writes a resource, a caller is told that its version is wrong and
	// not which one is right.
	write := func(n int) {
		if st, out := e.req(t, "POST", "/proxy/crm/y", childParent, fmt.Sprintf(`{"n":%d}`, n), map[string]string{"X-Seigo-Resource-Key": "chan", "X-Seigo-IFC-Session": sid}); st != http.StatusOK {
			t.Fatalf("write %d: %d %v", n, st, out)
		}
	}
	probe := func() string {
		st, out := e.req(t, "POST", "/proxy/crm/y", childParent, `{"probe":true}`, map[string]string{"X-Seigo-Resource-Key": "chan", "X-Seigo-Expected-Version": "999999", "X-Seigo-IFC-Session": sid})
		if st != http.StatusConflict || out["error"] != "resource_conflict" {
			t.Fatalf("probe: %d %v", st, out)
		}
		return fmt.Sprint(out["detail"])
	}
	write(1)
	one := probe()
	write(2)
	write(3)
	if three := probe(); three != one {
		t.Fatalf("the refusal tells how often the resource was written: %q, then %q", one, three)
	}
}

// Looking at a run is a read of the session that the caller names, as the first
// answer was. The principal has the labels in either case: a new session must not
// be a way to lose them.
func TestRunReadTaintsItsSession(t *testing.T) {
	for _, view := range []string{"", "/proof"} {
		t.Run("run"+view, func(t *testing.T) {
			base, applied := phaseCUpstream(t)
			e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
			// Both are issued before anything is tainted, so neither inherits.
			first, second := e.session(t, childParent), e.session(t, childParent)
			labels := func(sid string) ifc.LabelSet {
				t.Helper()
				ls, err := e.s.ifcTracker.SessionLabels(context.Background(), ifc.SessionRef{Principal: "worker", SessionID: sid})
				if err != nil {
					t.Fatal(err)
				}
				return ls
			}
			if st, out := e.req(t, "POST", "/proxy/crm/note", childParent, `{"n":1}`, map[string]string{"X-Seigo-IFC-Session": first}); st != http.StatusOK {
				t.Fatalf("call: %d %v", st, out)
			}
			if !labels(first).Contains(ifc.LabelUntrustedWeb) || !labels(second).IsEmpty() {
				t.Fatalf("control: sessions have %v and %v", labels(first), labels(second))
			}
			runs, err := e.st.ListRuns(context.Background(), 10)
			if err != nil || len(runs) != 1 {
				t.Fatalf("runs %v %v", runs, err)
			}
			if st, out := e.req(t, "GET", "/v1/runs/"+runs[0].ID+view, childParent, "", map[string]string{"X-Seigo-IFC-Session": second}); st != http.StatusOK {
				t.Fatalf("read: %d %v", st, out)
			}
			if !labels(second).Contains(ifc.LabelUntrustedWeb) {
				t.Fatalf("the session that read the run has %v", labels(second))
			}
			if !e.taintOf(t, "worker").Contains(ifc.LabelUntrustedWeb) {
				t.Fatal("the principal lost the labels")
			}
		})
	}
}

// A wrong secret, an expired scope and a principal that lost its access are not
// authenticated.
func TestChildCredentialEnds(t *testing.T) {
	base, applied := phaseCUpstream(t)
	now := time.Now()
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) { o.Now = func() time.Time { return now } })
	_, child := e.forkChild(t, childParent, e.session(t, childParent), "")
	get := func(token string) int {
		st, _ := e.req(t, "GET", "/proxy/hook/x", token, "", nil)
		return st
	}
	if st := get(child); st != http.StatusOK {
		t.Fatalf("control: %d", st)
	}
	last := byte('0')
	if child[len(child)-1] == last {
		last = '1'
	}
	for _, bad := range []string{child[:len(child)-1] + string(last), child[:len(ifc.ChildTokenPrefix)+32], ifc.ChildTokenPrefix, child + "0"} {
		if st := get(bad); st != http.StatusUnauthorized {
			t.Errorf("credential %q: %d", bad, st)
		}
	}
	delete(e.s.auth.AgentTokens, childParent)
	if st := get(child); st != http.StatusUnauthorized {
		t.Errorf("the child outlived its principal: %d", st)
	}
	e.s.auth.AgentTokens[childParent] = "worker"
	now = now.Add(time.Hour)
	if st := get(child); st != http.StatusUnauthorized {
		t.Errorf("expired: %d", st)
	}
}

// One key or one body used by a child and by its parent is two operations, and
// the parent cannot read the run of the child.
func TestChildRunsAreNotTheParents(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
	sid := e.session(t, childParent)
	_, child := e.forkChild(t, childParent, sid, `"untrusted_web"`)
	mcp := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
	for _, c := range []struct {
		path, body string
		hdr        map[string]string
	}{
		{"/proxy/crm/a", `{"n":1}`, nil},
		{"/proxy/crm/b", `{"n":1}`, map[string]string{"Idempotency-Key": "k1"}},
		{"/mcp/crm", mcp, nil},
		{"/mcp/crm", strings.Replace(mcp, `"n":1`, `"n":2`, 1), map[string]string{"X-Seigo-Key": "k2"}},
	} {
		before := applied.Load()
		var ids [2]string
		for i, token := range []string{child, childParent} {
			r, _ := http.NewRequest("POST", e.ts.URL+c.path, strings.NewReader(c.body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Authorization", "Bearer "+token)
			for k, v := range c.hdr {
				r.Header.Set(k, v)
			}
			resp, err := testintent.Do(e.ts.Client(), r)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if ids[i] = resp.Header.Get("X-Seigo-Run-Id"); ids[i] == "" {
				t.Fatalf("%s: %d without a run", c.path, resp.StatusCode)
			}
		}
		if ids[0] == ids[1] || applied.Load() != before+2 {
			t.Errorf("%s: child and parent share run %s, sent %d", c.path, ids[0], applied.Load()-before)
		}
		for _, view := range []string{"", "/proof"} {
			if st, out := e.req(t, "GET", "/v1/runs/"+ids[0]+view, childParent, "", nil); st != http.StatusNotFound {
				t.Errorf("the parent reads the child's run%s: %d %v", view, st, out)
			}
		}
		if st, _ := e.req(t, "GET", "/v1/runs/"+ids[0], "operator-test-token", "", nil); st != http.StatusOK {
			t.Errorf("the operator cannot read the child's run: %d", st)
		}
	}
}

// The parent sees the ceiling and nothing that the child did below it. Labels
// above it, in a report or in what a target answers, are refused.
func TestLabelCeiling(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
	sid := e.session(t, childParent)
	view := func(scope string) string {
		_, out := e.req(t, "GET", "/v1/ifc/scopes/"+scope, childParent, "", nil)
		for _, k := range []string{"scope_id", "expires_at"} {
			delete(out, k)
		}
		raw, _ := json.Marshal(out)
		return string(raw)
	}
	hook := func() string {
		_, out := e.req(t, "POST", "/proxy/hook/notify", childParent, `{"m":1}`, map[string]string{"X-Seigo-IFC-Session": sid})
		raw, _ := json.Marshal(out)
		return string(raw)
	}
	exit := func(scope string) string {
		_, out := e.req(t, "POST", "/v1/ifc/scopes/"+scope+"/exit", childParent, `{"value":true}`, nil)
		for _, k := range []string{"scope_id", "envelope", "envelope_header"} {
			delete(out, k)
		}
		raw, _ := json.Marshal(out)
		return string(raw)
	}
	// Two children with one ceiling: one sees everything, the other nothing.
	var seen [2][3]string
	for i, labels := range []string{`[]`, `["domain:hr","untrusted_web"]`} {
		scope, child := e.forkChild(t, childParent, sid, `"domain:hr","untrusted_web"`)
		if st, out := e.req(t, "POST", "/v1/ifc/scopes/"+scope+"/taint", child, `{"source":"x","labels":`+labels+`}`, nil); st != http.StatusOK {
			t.Fatalf("taint below the ceiling: %d %v", st, out)
		}
		seen[i] = [3]string{view(scope), hook(), exit(scope)}
		// The parent carries domain:hr after the first exit; start the second one
		// from the same state.
		if i == 0 {
			if ls := e.taintOf(t, "worker"); !ls.Equal(ifc.MustLabelSet("domain:hr")) {
				t.Fatalf("the exit left %v on the parent, want the ceiling without integrity labels", ls)
			}
		}
	}
	if seen[0] != seen[1] {
		t.Fatalf("the parent can tell what the child saw:\n%v\n%v", seen[0], seen[1])
	}

	scope, child := e.forkChild(t, childParent, sid, "")
	before := applied.Load()
	st, out := e.req(t, "GET", "/proxy/vault/x", child, "", nil)
	wantDeny(t, st, out, "ifc_label_ceiling")
	st, out = e.req(t, "POST", "/proxy/vault/x", child, `{}`, nil)
	wantDeny(t, st, out, "ifc_label_ceiling")
	if applied.Load() != before {
		t.Fatal("a call whose answer the child must not have was sent")
	}
	st, out = e.req(t, "POST", "/v1/ifc/scopes/"+scope+"/taint", child, `{"source":"x","labels":["secret"]}`, nil)
	wantDeny(t, st, out, "ifc_label_ceiling")
	_, out = e.req(t, "GET", "/v1/ifc/scopes/"+scope, childParent, "", nil)
	if out["state"] != ifc.ScopeDiscarded || out["close_reason"] != "refused" || strings.Contains(fmt.Sprint(out), "secret") {
		t.Fatalf("after a label above the ceiling the parent sees %v", out)
	}
}

// Nobody can write a message into a label name.
func TestLabelsMustBeRegistered(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
	sid := e.session(t, childParent)
	scope, child := e.forkChild(t, childParent, sid, "")
	const free = `"domain:the-key-is-1234"`
	for _, c := range []struct{ token, path, body string }{
		{childParent, "/v1/ifc/taint", `{"session_id":"` + sid + `","source":"x","labels":[` + free + `]}`},
		{childParent, "/v1/ifc/scopes", `{"session_id":"` + sid + `","labels":[` + free + `],"exit":{"kind":"bool"}}`},
		{childParent, "/v1/ifc/scopes", `{"session_id":"` + sid + `","ceiling":[` + free + `],"exit":{"kind":"bool"}}`},
		{child, "/v1/ifc/scopes/" + scope + "/taint", `{"source":"x","labels":[` + free + `]}`},
		{"operator-test-token", "/v1/ifc/budget-grants", `{"grant_id":"g","principal":"worker","bits":1,"reason":"r","declassify":[` + free + `]}`},
	} {
		if st, out := e.req(t, "POST", c.path, c.token, c.body, nil); st != http.StatusBadRequest {
			t.Errorf("%s: %d %v", c.path, st, out)
		}
	}
	h := map[string]string{"X-Seigo-Taint-Labels": strings.Trim(free, `"`)}
	if st, out := e.req(t, "POST", "/proxy/hook/x", child, `{}`, h); st != http.StatusBadRequest || out["error"] != "invalid_taint_labels" {
		t.Errorf("header: %d %v", st, out)
	}
	if ls := e.taintOf(t, "worker"); !ls.IsEmpty() {
		t.Errorf("labels were recorded: %v", ls)
	}
}

// A blocked flow of a child retires the child. It does not quarantine the
// parent, which the child could otherwise do at will.
func TestChildCannotQuarantineItsParent(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, labelledMod(base))
	sid := e.session(t, childParent)
	scope, child := e.forkChild(t, childParent, sid, `"untrusted_web"`)
	st, out := e.req(t, "POST", "/proxy/trap/x", child, `{"n":1}`, nil)
	wantDeny(t, st, out, "ifc_exfiltration_blocked")
	if c, err := e.s.ifcScopes.Get(context.Background(), "worker", scope); err != nil || c.State != ifc.ScopeDiscarded {
		t.Fatalf("scope after a blocked flow: %+v %v", c, err)
	}
	if st, out := e.req(t, "POST", "/proxy/hook/x", childParent, `{"n":1}`, map[string]string{"X-Seigo-IFC-Session": sid}); st != http.StatusOK {
		t.Fatalf("the parent after its child was blocked: %d %v", st, out)
	}
}

// failKV fails writes to one namespace while broken.
type failKV struct {
	store.Backend
	namespace string
	broken    bool
}

func (f *failKV) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if f.broken && ns == f.namespace {
		return errors.New("disk full")
	}
	return f.Backend.UpdateKV(ctx, ns, key, fn)
}

// The answer of a write carries the target's labels like that of a read: when
// it is given, and when it is given again.
func TestDurableAnswersCarryOutputLabels(t *testing.T) {
	mcp := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`
	for path, body := range map[string]string{"/proxy/crm/note": `{"n":1}`, "/mcp/crm": mcp} {
		t.Run(path[1:4], func(t *testing.T) {
			var applied atomic.Int64
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				applied.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"UPSTREAM"}]}}`)
			}))
			t.Cleanup(up.Close)
			base := up.URL
			fail := &failKV{namespace: ifc.KVNamespace}
			e, _ := openPhaseC(t, t.TempDir(), base, &applied, func(o *Options) {
				labelledMod(base)(o)
				fail.Backend = o.Store
				o.Store = fail
			})
			sid := e.session(t, childParent)
			hdr := map[string]string{"X-Seigo-IFC-Session": sid}
			// The labels cannot be stored: the call is settled, the answer withheld.
			fail.broken = true
			st, out := e.req(t, "POST", path, childParent, body, hdr)
			if st != http.StatusInternalServerError || out["error"] != "ifc_taint_persist_failed" || strings.Contains(fmt.Sprint(out), "UPSTREAM") {
				t.Fatalf("answer without labels: %d %v", st, out)
			}
			id, _ := out["run_id"].(string)
			run, err := e.st.GetRunByID(context.Background(), id)
			if err != nil || run.State != store.StateReported {
				t.Fatalf("run %+v %v", run, err)
			}
			for _, again := range []struct{ method, path, body string }{{"POST", path, body}, {"GET", "/v1/runs/" + id, ""}, {"GET", "/v1/runs/" + id + "/proof", ""}} {
				if st, out := e.req(t, again.method, again.path, childParent, again.body, hdr); st != http.StatusInternalServerError {
					t.Fatalf("%s %s gives the answer without its labels: %d %v", again.method, again.path, st, out)
				}
			}
			fail.broken = false
			if ls := e.taintOf(t, "worker"); !ls.IsEmpty() {
				t.Fatalf("control: %v", ls)
			}
			if st, _ := e.req(t, "POST", path, childParent, body, hdr); st != http.StatusOK || applied.Load() != 1 {
				t.Fatalf("replay: %d, sent %d", st, applied.Load())
			}
			ref := ifc.SessionRef{Principal: "worker", SessionID: sid}
			if ls, err := e.s.ifcTracker.SessionLabels(context.Background(), ref); err != nil || !ls.Contains(ifc.LabelUntrustedWeb) {
				t.Fatalf("session after the replay: %v %v", ls, err)
			}

			// A first answer, for another principal.
			if st, out := e.req(t, "POST", path, "agent2-token", body, nil); st != http.StatusOK {
				t.Fatalf("first answer: %d %v", st, out)
			}
			if ls := e.taintOf(t, "intruder"); !ls.Contains(ifc.LabelUntrustedWeb) {
				t.Fatalf("principal after a durable call: %v", ls)
			}
		})
	}
}

// An approved run answers later, but its submitter has the labels by then.
func TestApprovedRunCarriesOutputLabels(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		labelledMod(base)(o)
		crm := o.Config.Targets["crm"]
		crm.RequireApproval = true
		o.Config.Targets["crm"] = crm
	})
	st, out := e.req(t, "POST", "/proxy/crm/note", childParent, `{"n":1}`, nil)
	if st != http.StatusAccepted || !e.taintOf(t, "worker").IsEmpty() {
		t.Fatalf("submit: %d %v", st, out)
	}
	if st, out := e.approve(t, out["run_id"].(string)); st != http.StatusOK {
		t.Fatalf("approve: %d %v", st, out)
	}
	if ls := e.taintOf(t, "worker"); !ls.Contains(ifc.LabelUntrustedWeb) {
		t.Fatalf("submitter after the approved call: %v", ls)
	}
}

// A label that is misspelled in the configuration must not be ignored: a
// blocked one would then block nothing.
func TestCheckLabels(t *testing.T) {
	with := func(i config.IFCConfig, labels ...string) *config.Config {
		return &config.Config{IFCLabels: labels, Targets: map[string]config.TargetConfig{"t": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, IFC: &i}}}
	}
	for name, c := range map[string]struct {
		cfg *config.Config
		ok  bool
	}{
		"none":    {nil, true},
		"good":    {with(config.IFCConfig{BlockedLabels: []string{"domain:pii"}, OutputLabels: []string{"untrusted_web"}}, "domain:hr"), true},
		"ifc":     {with(config.IFCConfig{}, "domain:hr,secret"), false},
		"allowed": {with(config.IFCConfig{AllowedLabels: []string{"untrusted web"}}), false},
		"blocked": {with(config.IFCConfig{BlockedLabels: []string{"domain:a,domain:b"}}), false},
		"output":  {with(config.IFCConfig{OutputLabels: []string{""}}), false},
	} {
		if err := CheckLabels(c.cfg); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
