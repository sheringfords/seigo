package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// intentWorld is a server before a target that writes down what reaches it.
type intentWorld struct {
	t    *testing.T
	s    *Server
	now  time.Time
	mu   sync.Mutex
	sent []sentCall
	// answer is what the target says, by default a success.
	answer func(w http.ResponseWriter, body string)
}

type sentCall struct {
	header http.Header
	body   string
}

const succeeds = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`

func newIntentWorld(t *testing.T, target config.TargetConfig) *intentWorld {
	return newIntentWorldOn(t, nil, target)
}

func newIntentWorldOn(t *testing.T, be store.Backend, target config.TargetConfig) *intentWorld {
	w := &intentWorld{t: t, now: time.Now(), answer: func(rw http.ResponseWriter, _ string) { fmt.Fprint(rw, succeeds) }}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.mu.Lock()
		w.sent = append(w.sent, sentCall{r.Header, string(raw)})
		w.mu.Unlock()
		rw.Header().Set("Content-Type", "application/json")
		w.answer(rw, string(raw))
	}))
	t.Cleanup(up.Close)
	target.BaseURL = up.URL
	if target.Policy == nil {
		target.Policy = &config.PolicyConfig{Default: config.DefaultAllow}
	}
	w.s = v07Server(t, Options{Store: be, Now: func() time.Time { return w.now }, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"svc": target}}})
	return w
}

type intentAnswer struct {
	status int // that the answer stands for
	header http.Header
	body   map[string]any
	raw    string
}

// post sends a call without giving it a key.
func (w *intentWorld) post(path, body string, headers ...string) intentAnswer {
	w.t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer agent-test-token")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	rec := httptest.NewRecorder()
	w.s.ServeHTTP(rec, r)
	got := intentAnswer{header: rec.Header(), raw: rec.Body.String()}
	status, raw := feedback.Unframe(rec.Header(), rec.Code, rec.Body.Bytes())
	got.status = status
	_ = json.Unmarshal(raw, &got.body)
	return got
}

func (w *intentWorld) wants(what string, got intentAnswer, status int, code string, sent int) intentAnswer {
	w.t.Helper()
	said, _ := got.body["error"].(string)
	if code == "" {
		said = ""
	}
	if got.status != status || said != code || len(w.sent) != sent {
		w.t.Errorf("%s: %d %q with %d calls sent, want %d %q with %d:\n%s", what, got.status, said, len(w.sent), status, code, sent, got.raw)
	}
	return got
}

func (w *intentWorld) runs() []store.RunRecord {
	w.t.Helper()
	runs, err := w.s.store.ListRuns(context.Background(), 100)
	if err != nil {
		w.t.Fatal(err)
	}
	return runs
}

func payCall(args, meta string) string {
	if meta != "" {
		meta = `,"_meta":` + meta
	}
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":` + args + meta + `}}`
}

// ways are the two routes on which an agent writes.
var ways = map[string]func(args string) (path, body string){
	"REST": func(args string) (string, string) { return "/proxy/svc/pay", args },
	"MCP":  func(args string) (string, string) { return "/mcp/svc", payCall(args, "") },
}

func TestWriteWithoutAnIntentIsRefused(t *testing.T) {
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			path, body := way(`{"order":"o1"}`)
			w := newIntentWorld(t, config.TargetConfig{})
			got := w.wants("no key", w.post(path, body), http.StatusPreconditionRequired, feedback.CodeIntentKeyRequired, 0)
			for _, help := range []string{"X-Seigo-Key", "effect_identity"} {
				if !strings.Contains(got.raw, help) {
					t.Errorf("the refusal does not name %s:\n%s", help, got.raw)
				}
			}
			if n := len(w.runs()); n != 0 {
				t.Errorf("the refused call left %d runs", n)
			}
			w.wants("a blank key", w.post(path, body, "X-Seigo-Key", "  "), http.StatusPreconditionRequired, feedback.CodeIntentKeyRequired, 0)
			w.wants("X-Seigo-Key", w.post(path, body, "X-Seigo-Key", "k1"), http.StatusOK, "", 1)
			w.wants("Idempotency-Key", w.post(path, body, "Idempotency-Key", "k2"), http.StatusOK, "", 2)
			if got := w.post(path, body, "X-Seigo-Key", "k3", "Idempotency-Key", "k4"); got.status != http.StatusBadRequest || len(w.sent) != 2 {
				t.Errorf("two keys that differ: %d\n%s", got.status, got.raw)
			}

			// An empty list for one tool or route takes the declaration of the target away.
			w = newIntentWorld(t, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"},
				ToolEffectIdentity: map[string]config.IdentityFields{"pay": {}}, RouteEffectIdentity: map[string]config.IdentityFields{"POST /pay": {}}})
			w.wants("a tool or route that has none", w.post(path, body), http.StatusPreconditionRequired, feedback.CodeIntentKeyRequired, 0)
		})
	}
}

// TestIntentKeyInTheCall is for MCP clients that cannot set headers.
func TestIntentKeyInTheCall(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{})
	const args = `{"order":"o1"}`
	w.wants("a key in _meta", w.post("/mcp/svc", payCall(args, `{"io.seigo/intent-key":"k1","progressToken":7}`)), http.StatusOK, "", 1)
	if body := w.sent[0].body; strings.Contains(body, "io.seigo") || !strings.Contains(body, `"progressToken":7`) {
		t.Errorf("the server got %s", body)
	}
	again := w.wants("the same in the header", w.post("/mcp/svc", payCall(args, ""), "X-Seigo-Key", "k1"), http.StatusOK, "", 1)
	if again.header.Get(protocol.HeaderDeduplicated) != "true" {
		t.Errorf("not the same run: %v", again.header)
	}
	for what, c := range map[string][2]string{
		"another one in the header": {`{"io.seigo/intent-key":"k1"}`, "k2"},
		"a number":                  {`{"io.seigo/intent-key":7}`, ""},
	} {
		if got := w.post("/mcp/svc", payCall(args, c[0]), "X-Seigo-Key", c[1]); got.status != http.StatusBadRequest || len(w.sent) != 1 {
			t.Errorf("%s: %d\n%s", what, got.status, got.raw)
		}
	}
	// A read is sent on without the name, too.
	w = newIntentWorld(t, config.TargetConfig{ToolEffects: map[string]string{"pay": "read_only"}})
	w.wants("a read", w.post("/mcp/svc", payCall(args, `{"io.seigo/intent-key":"k1"}`)), http.StatusOK, "", 1)
	if strings.Contains(w.sent[0].body, "io.seigo") {
		t.Errorf("the server got %s", w.sent[0].body)
	}
}

// An equal call without a key can be a repeat or a second intent. The caller is told
// that nothing was sent, and does not get the first answer as if it were its own.
func TestRepeatWithoutAKeyIsToldApart(t *testing.T) {
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			path, body := way(`{"order":"o1"}`)
			w := newIntentWorld(t, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"}, EffectIdentityWindow: "1h"})
			first := w.wants("the first call", w.post(path, body), http.StatusOK, "", 1)
			id := first.header.Get(protocol.HeaderRunID)
			again := w.wants("the second call", w.post(path, body), http.StatusConflict, feedback.CodeDuplicateCall, 1)
			if id == "" || again.body["duplicate_of"] != id || again.header.Get(protocol.HeaderDuplicateOf) != id || again.header.Get(protocol.HeaderDeduplicated) != "true" {
				t.Errorf("it does not name the run %q: %v\n%s", id, again.header, again.raw)
			}
			if !strings.Contains(again.raw, "done") {
				t.Errorf("it does not have the first answer:\n%s", again.raw)
			}

			// After the window the same words mean a new intent.
			w.now = w.now.Add(61 * time.Minute)
			w.wants("after the window", w.post(path, body), http.StatusOK, "", 2)
			w.wants("and again", w.post(path, body), http.StatusConflict, feedback.CodeDuplicateCall, 2)
			if n := len(w.runs()); n != 2 {
				t.Errorf("%d runs", n)
			}
		})
	}
}

// With a key the caller says itself that it asks again, so it gets the answer.
func TestRepeatWithTheSameKeyGetsTheAnswer(t *testing.T) {
	for name, way := range ways {
		t.Run(name, func(t *testing.T) {
			path, body := way(`{"order":"o1"}`)
			w := newIntentWorld(t, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"}, EffectIdentityWindow: "1h"})
			first := w.wants("the first call", w.post(path, body, "X-Seigo-Key", "k1"), http.StatusOK, "", 1)
			w.now = w.now.Add(1000 * time.Hour)
			again := w.wants("the second call", w.post(path, body, "X-Seigo-Key", "k1"), http.StatusOK, "", 1)
			id := first.header.Get(protocol.HeaderRunID)
			if again.header.Get(protocol.HeaderDuplicateOf) != id || !strings.Contains(again.raw, "done") {
				t.Errorf("%v\n%s", again.header, again.raw)
			}
			if marked := strings.Contains(again.raw, `"io.seigo/duplicate_of":"`+id+`"`); marked != (name == "MCP") {
				t.Errorf("the result names the run: %v\n%s", marked, again.raw)
			}
			if first.header.Get(protocol.HeaderDuplicateOf) != "" || strings.Contains(first.raw, "duplicate") {
				t.Errorf("the first answer says that it is a duplicate:\n%s", first.raw)
			}
			if got := w.post(strings.Replace(path, "/pay", "/refund", 1), strings.Replace(body, "o1", "o2", 1), "X-Seigo-Key", "k1"); got.status != http.StatusUnprocessableEntity || len(w.sent) != 1 {
				t.Errorf("the key for another call: %d\n%s", got.status, got.raw)
			}
		})
	}
}

// Whoever had to wait is told to send the call again. That one is no duplicate.
func TestCallThatWasToldToComeBackIsNoDuplicate(t *testing.T) {
	path, body := ways["REST"](`{"order":"o1"}`)
	w := newIntentWorld(t, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"}})
	w.answer = func(rw http.ResponseWriter, _ string) { rw.WriteHeader(http.StatusBadGateway) }
	lost := w.wants("the answer is lost", w.post(path, body), http.StatusBadGateway, feedback.CodeOutcomeUnknown, 1)
	run, err := w.s.store.GetRunByID(context.Background(), lost.header.Get(protocol.HeaderRunID))
	if err != nil {
		t.Fatal(err)
	}
	seen := run.UpdatedAt
	run.State, run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciliationReason = store.StateReconciled, store.DispositionSucceeded, "op", "looked"
	run.UpdatedAt = w.s.nowUTC()
	if err := w.s.store.Reconcile(context.Background(), w.s.identity, *run, seen, store.AdmittedEvent(*run, "op")); err != nil {
		t.Fatal(err)
	}
	w.wants("after the operator looked", w.post(path, body), http.StatusOK, "", 1)
}

// An operator settles the attempt that they looked at, and no later one.
func TestReconcileNamesWhatWasSeen(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{})
	w.answer = func(rw http.ResponseWriter, _ string) { rw.WriteHeader(http.StatusBadGateway) }
	w.post("/proxy/svc/pay", `{}`, "X-Seigo-Key", "k1")
	w.now = w.now.Add(time.Hour)
	run := w.runs()[0]
	settle := func(more string) intentAnswer {
		return w.post("/v1/runs/"+run.ID+"/reconcile", `{"disposition":"failed","reason":"looked"`+more+`}`, "Authorization", "Bearer operator-test-token")
	}
	for what, more := range map[string]string{
		"another attempt": fmt.Sprintf(`,"dispatch_generation":%d`, run.DispatchGeneration+1),
		"another time":    fmt.Sprintf(`,"dispatch_generation":%d,"updated_at":"2026-01-01T00:00:00Z"`, run.DispatchGeneration),
	} {
		if got := settle(more); got.status != http.StatusConflict || got.body["error"] != "run_changed" || w.runs()[0].State != store.StateUncertain {
			t.Errorf("%s: %d %s", what, got.status, got.raw)
		}
	}
	if got := settle(fmt.Sprintf(`,"dispatch_generation":%d,"updated_at":%q`, run.DispatchGeneration, run.UpdatedAt)); got.status != http.StatusOK || w.runs()[0].State != store.StateReconciled {
		t.Errorf("as it was seen: %d %s", got.status, got.raw)
	}
}

// TestTargetErrors: an error says that a call failed. Only the operator can say that a
// failed call has changed nothing.
func TestTargetErrors(t *testing.T) {
	type said struct {
		status int
		body   string
	}
	errorsOf := map[string]map[string]said{
		"REST": {
			"404": {http.StatusNotFound, `{"error":"no such order"}`},
			"422": {http.StatusUnprocessableEntity, `{"error":"declined"}`},
		},
		"MCP": {
			"isError":        {http.StatusOK, `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"declined"}]}}`},
			"JSON-RPC error": {http.StatusOK, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"declined"}}`},
			"422":            {http.StatusUnprocessableEntity, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"declined"}}`},
		},
	}
	for name, answers := range errorsOf {
		for what, a := range answers {
			for decl, c := range map[string]struct {
				target config.TargetConfig
				state  string
			}{
				"nothing declared": {config.TargetConfig{}, store.StateUncertain},
				"atomic target":    {config.TargetConfig{AtomicErrors: true}, store.StateFailed},
				"atomic tool":      {config.TargetConfig{ToolAtomicErrors: map[string]bool{"pay": true}}, map[string]string{"MCP": store.StateFailed, "REST": store.StateUncertain}[name]},
				"another tool":     {config.TargetConfig{ToolAtomicErrors: map[string]bool{"other": true}}, store.StateUncertain},
				"all but this tool": {config.TargetConfig{AtomicErrors: true, ToolAtomicErrors: map[string]bool{"pay": false}},
					map[string]string{"MCP": store.StateUncertain, "REST": store.StateFailed}[name]},
			} {
				t.Run(name+"/"+what+"/"+decl, func(t *testing.T) {
					w := newIntentWorld(t, c.target)
					w.answer = func(rw http.ResponseWriter, _ string) { rw.WriteHeader(a.status); fmt.Fprint(rw, a.body) }
					path, body := ways[name](`{"order":"o1"}`)
					first := w.post(path, body, "X-Seigo-Key", "k1")
					runs := w.runs()
					if len(runs) != 1 || runs[0].State != c.state {
						t.Fatalf("runs %+v, want one in %s\n%s", runs, c.state, first.raw)
					}
					if uncertain := c.state == store.StateUncertain; uncertain != strings.Contains(runs[0].ErrorSummary, "atomic_errors") {
						t.Errorf("the run says %q", runs[0].ErrorSummary)
					} else if uncertain && strings.Contains(first.raw, `"outcome":"failed"`) {
						t.Errorf("the agent is told that it failed:\n%s", first.raw)
					}
					w.post(path, body, "X-Seigo-Key", "k1")
					if len(w.sent) != 1 {
						t.Errorf("it was sent %d times", len(w.sent))
					}
				})
			}
		}
	}
}

// An error to the second attempt says nothing about the first one, also of a target
// whose errors are atomic.
func TestErrorAfterALostAnswerStaysUnknown(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{Effect: "idempotent", DedupeRetention: "24h", AtomicErrors: true, AllowTools: []string{}})
	status := http.StatusBadGateway
	w.answer = func(rw http.ResponseWriter, _ string) { rw.WriteHeader(status); fmt.Fprint(rw, `{}`) }
	w.post("/proxy/svc/pay", `{}`, "X-Seigo-Key", "k1")
	status = http.StatusUnprocessableEntity
	for range 3 {
		w.post("/proxy/svc/pay", `{}`, "X-Seigo-Key", "k1")
	}
	if run := w.runs()[0]; len(w.sent) < 2 || run.State != store.StateUncertain || run.DispatchGeneration < 2 {
		t.Errorf("sent %d times, the run is %s at generation %d", len(w.sent), run.State, run.DispatchGeneration)
	}
}

// The key of an MCP call goes where the server looks for it, and it is the one of the
// run: the same for every attempt, and none that a caller could share with another one.
func TestMCPCallCarriesItsKey(t *testing.T) {
	keyed := func(place string) config.TargetConfig {
		return config.TargetConfig{Effect: "idempotent", DedupeRetention: "24h", MCPIdempotency: &config.MCPIdempotency{Key: place, Supported: true}}
	}
	for place, find := range map[string]func(params map[string]any) any{
		"arguments.request_id": func(p map[string]any) any { return p["arguments"].(map[string]any)["request_id"] },
		"_meta.vendor/key":     func(p map[string]any) any { return p["_meta"].(map[string]any)["vendor/key"] },
	} {
		t.Run(place, func(t *testing.T) {
			w := newIntentWorld(t, keyed(place))
			lost := true
			w.answer = func(rw http.ResponseWriter, _ string) {
				if lost {
					rw.WriteHeader(http.StatusBadGateway)
					return
				}
				fmt.Fprint(rw, succeeds)
			}
			w.post("/mcp/svc", payCall(`{"order":"o1"}`, ""), "X-Seigo-Key", "k1")
			lost = false
			w.wants("the second attempt", w.post("/mcp/svc", payCall(`{"order":"o1"}`, ""), "X-Seigo-Key", "k1"), http.StatusOK, "", 2)
			key := w.runs()[0].IdempotencyKey
			for i, sent := range w.sent {
				var m struct{ Params map[string]any }
				if err := json.Unmarshal([]byte(sent.body), &m); err != nil {
					t.Fatal(err)
				}
				if got := find(m.Params); got != key || key == "" {
					t.Errorf("attempt %d carried %v, want %q:\n%s", i+1, got, key, sent.body)
				}
			}
		})
	}
	// What the caller writes there is its key.
	w := newIntentWorld(t, keyed("arguments.request_id"))
	w.wants("a key as an argument", w.post("/mcp/svc", payCall(`{"order":"o1","request_id":"mine"}`, "")), http.StatusOK, "", 1)
	if strings.Contains(w.sent[0].body, `"mine"`) {
		t.Errorf("the server got the key of the caller, which another one can have too: %s", w.sent[0].body)
	}
	if got := w.post("/mcp/svc", payCall(`{"order":"o1","request_id":"mine"}`, ""), "X-Seigo-Key", "other"); got.status != http.StatusBadRequest {
		t.Errorf("another key in the header: %d\n%s", got.status, got.raw)
	}
}

// Of equal calls without a key that come at once, one is sent.
func TestEqualCallsAtOnceAreOneIntent(t *testing.T) {
	w := newIntentWorld(t, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"}})
	statuses := make([]int, 8)
	var wg sync.WaitGroup
	for i := range statuses {
		wg.Go(func() { statuses[i] = w.post("/proxy/svc/pay", `{"order":"o1"}`).status })
	}
	wg.Wait()
	count := map[int]int{}
	for _, s := range statuses {
		count[s]++
	}
	if count[http.StatusOK] != 1 || len(w.sent) != 1 || len(w.runs()) != 1 {
		t.Errorf("answers %v, %d calls sent", count, len(w.sent))
	}
}

// The header that keeps the requests of a test without a key must not leave the tests.
func TestNoneIsNotSent(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/proxy/svc/pay", strings.NewReader(`{}`))
	r.Header.Set(testintent.None, "")
	testintent.Add(r)
	if len(r.Header.Values(testintent.None)) != 0 || r.Header.Get(protocol.HeaderKey) != "" {
		t.Errorf("%v", r.Header)
	}
}

// pausing stops before a run is stored.
type pausing struct {
	store.Backend
	before func()
}

func (p *pausing) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (store.RunRecord, bool, error) {
	if f := p.before; f != nil {
		p.before = nil
		f()
	}
	return p.Backend.CreateRunWithEventIfNotExists(ctx, id, r, ev)
}

// A second occurrence is looked up, and before its run is stored another caller begins a
// new scope. The call is refused, and no run stays where nobody finds it.
func TestDelayedOccurrenceIsNotStranded(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := &pausing{Backend: open()}
		w := newIntentWorldOn(t, be, config.TargetConfig{EffectIdentity: config.IdentityFields{"order"}, EffectIdentityWindow: "1h"})
		first, second := payCall(`{"order":"o1"}`, ""), payCall(`{"order":"o1"}`, `{"io.seigo/occurrence":2}`)
		w.wants("the first call", w.post("/mcp/svc", first), http.StatusOK, "", 1)
		w.now = w.now.Add(2 * time.Hour)
		be.before = func() { w.wants("the first call of a new scope", w.post("/mcp/svc", first), http.StatusOK, "", 2) }
		got := w.wants("the delayed one", w.post("/mcp/svc", second), http.StatusConflict, "operation_conflict", 2)
		if got.header.Get(protocol.HeaderRunID) != "" || !strings.Contains(got.raw, "retry_same") {
			t.Errorf("%v\n%s", got.header, got.raw)
		}
		if n := len(w.runs()); n != 2 {
			t.Errorf("%d runs, want the two first ones", n)
		}
		// Asked again, it is the second one of the new scope. It has the identity of the
		// first, so a person decides, and it is found from then on.
		held := w.post("/mcp/svc", second)
		again := w.post("/mcp/svc", second)
		if id := held.header.Get(protocol.HeaderRunID); held.status != http.StatusAccepted || id == "" || again.header.Get(protocol.HeaderRunID) != id || len(w.runs()) != 3 {
			t.Errorf("asked again: %d, %d runs\n%s\n%s", held.status, len(w.runs()), held.raw, again.raw)
		}
	})
}
