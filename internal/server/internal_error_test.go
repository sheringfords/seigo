package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

const hiddenText = "write /srv/seigo/private/seigo.db: no space left on device"

// noOutcomes is a store that cannot record how a dispatch ended.
type noOutcomes struct{ store.Backend }

func (noOutcomes) CompleteWithEvents(context.Context, *proof.Identity, string, int64, store.RunRecord, ...proof.Event) error {
	return errors.New(hiddenText)
}

// TestInternalErrorsStayOnTheServer: the caller learns which operation failed
// and a reference; the reason is only in the server's log.
func TestInternalErrorsStayOnTheServer(t *testing.T) {
	var status atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer up.Close()
	var log bytes.Buffer
	s := v07Server(t, Options{Warnings: &log, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: up.URL, AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}})
	s.store, s.simulated = noOutcomes{s.store}, true // one try is enough
	ts := httptest.NewServer(s)
	defer ts.Close()

	for name, code := range map[string]int64{"persist failed run": 400} {
		t.Run(name, func(t *testing.T) {
			log.Reset()
			status.Store(code)
			got, h, raw := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/pay/v1/pay", "agent-test-token", map[string]any{"n": code}, nil)
			v07Status(t, got, 500)
			var body struct{ Error, Detail, Type string }
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "no space") {
				t.Fatalf("the answer has the internal error: %s", raw)
			}
			if h.Get("Content-Type") != "application/problem+json" || body.Error != "seigo_internal_error" || !strings.Contains(body.Detail, "record the outcome") || !strings.Contains(string(raw), `"run_id":"run_`) {
				t.Fatalf("%s %s", h.Get("Content-Type"), raw)
			}
			ref := regexp.MustCompile(`reference ([0-9a-f]{12})`).FindStringSubmatch(body.Detail)
			if ref == nil || !strings.Contains(log.String(), ref[1]) || !strings.Contains(log.String(), hiddenText) {
				t.Fatalf("detail %q, log %q", body.Detail, log.String())
			}
		})
	}
}

// TestNoRawErrorInA500 finds an answer with the literal status 500 that is
// built from an error. Such an answer goes through internalError or hideError.
func TestNoRawErrorInA500(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset, answers := token.NewFileSet(), 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var parts []ast.Expr
			switch n := n.(type) {
			case *ast.CallExpr:
				parts = n.Args
			case *ast.CompositeLit:
				parts = n.Elts
			case *ast.ReturnStmt:
				parts = n.Results
			}
			is500 := false
			for _, p := range parts {
				if kv, ok := p.(*ast.KeyValueExpr); ok {
					p = kv.Value
				}
				sel, ok := p.(*ast.SelectorExpr)
				lit, isLit := p.(*ast.BasicLit)
				is500 = is500 || ok && sel.Sel.Name == "StatusInternalServerError" || isLit && lit.Value == "500"
			}
			if !is500 {
				return true
			}
			answers++
			for _, p := range parts {
				if id, ok := p.(*ast.Ident); ok && strings.HasSuffix(strings.ToLower(id.Name), "err") {
					t.Errorf("%s: a 500 returns a raw error", fset.Position(n.Pos()))
				}
				ast.Inspect(p, func(m ast.Node) bool {
					call, ok := m.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name == "hideError" {
						return false
					}
					if sel.Sel.Name == "Error" && len(call.Args) == 0 || sel.Sel.Name == "Errorf" || sel.Sel.Name == "Sprintf" {
						t.Errorf("%s: a 500 has the text of an error", fset.Position(call.Pos()))
					}
					return true
				})
			}
			return true
		})
	}
	if answers < 20 {
		t.Fatalf("found only %d answers with status 500: the scan is broken", answers)
	}
}

// TestProtocolHeaderIsChecked: a request in another protocol version is refused
// on every route before anything else, and none reaches the target.
func TestProtocolHeaderIsChecked(t *testing.T) {
	var calls atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) }))
	defer up.Close()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}})
	do := func(method, path, token string, versions ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}`))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		for _, v := range versions {
			r.Header.Add("X-Seigo-Protocol", v)
		}
		w := httptest.NewRecorder()
		testintent.Add(r)
		s.ServeHTTP(w, r)
		return w
	}
	for _, versions := range [][]string{{"seigo.wire.v2"}, {"seigo-effect/1"}, {"seigo.wire.v1", "seigo.wire.v2"}, {"seigo.wire.v1", "seigo.wire.v1"}} {
		for _, route := range [][3]string{{"POST", "/proxy/pay/v1/pay", "agent-test-token"}, {"GET", "/v1/runs", "operator-test-token"}, {"GET", "/v1/runs", ""}} {
			w := do(route[0], route[1], route[2], versions...)
			if w.Code != 400 || !strings.Contains(w.Body.String(), `"error":"unsupported_protocol"`) || w.Header().Get("X-Seigo-Protocol") != "seigo.wire.v1" {
				t.Errorf("%v on %s: %d %s", versions, route[1], w.Code, w.Body)
			}
		}
	}
	// An MCP client gets a JSON-RPC answer to its request.
	if w := do("POST", "/mcp/pay", "agent-test-token", "seigo.wire.v2"); !strings.Contains(w.Body.String(), `"id":7`) || !strings.Contains(w.Body.String(), "unsupported_protocol") {
		t.Errorf("mcp: %d %s", w.Code, w.Body)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("%d refused requests reached the target", n)
	}
	for _, versions := range [][]string{nil, {"seigo.wire.v1"}, {" seigo.wire.v1 "}} {
		if w := do("POST", "/proxy/pay/v1/pay", "agent-test-token", versions...); w.Code != 200 {
			t.Errorf("%q: %d %s", versions, w.Code, w.Body)
		}
	}
}

// noReconcile is a store that cannot settle a run.
type noReconcile struct{ store.Backend }

func (noReconcile) AutoReconcile(context.Context, *proof.Identity, store.RunRecord, proof.Event, proof.Event) (bool, error) {
	return false, errors.New(hiddenText)
}

// TestAutoReconcileHidesInternalErrors: a probe that cannot be recorded is a 500
// without the reason. What the run or its configuration does not allow stays a
// 409 that says why.
func TestAutoReconcileHidesInternalErrors(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost { // applied, but the answer is lost
			panic(http.ErrAbortHandler)
		}
		_, _ = io.WriteString(w, `{"status":"committed"}`)
	}))
	defer up.Close()
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	var log bytes.Buffer
	s := v07Server(t, Options{Warnings: &log, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay":  {BaseURL: up.URL, Policy: allow, Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: up.URL + "/{{.run_id}}"}},
		"bare": {BaseURL: up.URL, Policy: allow},
	}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	send := func(target string) (id string) { // the run stays UNCERTAIN
		t.Helper()
		_, h, raw := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/"+target+"/v1/pay", "agent-test-token", map[string]any{"to": target}, nil)
		if id = h.Get("X-Seigo-Run-Id"); id == "" {
			var body struct {
				RunID string `json:"run_id"`
			}
			_ = json.Unmarshal(raw, &body)
			id = body.RunID
		}
		return id
	}
	probe := func(id string) (int, string) {
		t.Helper()
		st, _, out := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+id+"/probe", "operator-test-token", map[string]any{}, nil)
		return st, string(out)
	}
	if st, body := probe(send("bare")); st != 409 || !strings.Contains(body, "no authoritative reconciliation driver") {
		t.Fatalf("no driver: %d %s", st, body)
	}
	id, real := send("pay"), s.engine.Store
	s.engine.Store = noReconcile{real}
	st, body := probe(id)
	if st != 500 || !strings.Contains(body, "seigo_internal_error") || strings.Contains(body, "private") || !strings.Contains(log.String(), hiddenText) {
		t.Fatalf("a store that fails: %d %s\n%s", st, body, log.String())
	}
	s.engine.Store = real
	if st, body = probe(id); st != 200 {
		t.Fatalf("%d %s", st, body)
	}
	if st, body = probe(id); st != 409 || !strings.Contains(body, "not in UNCERTAIN state") {
		t.Fatalf("settled already: %d %s", st, body)
	}
}
