package server

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// problemVectors are answers of this server with what an SDK has to make of them.
// UPDATE_VECTORS=1 writes them again.
const problemVectors = "../../protocol/vectors/problems.json"

type problemVector struct {
	Name    string            `json:"name"`
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    map[string]any    `json:"body"`
	// Kind is the kind of classify_proxy in the SDKs, or empty for a success.
	Kind string `json:"kind"`
}

// steady is v without what differs from one run of the test to the next.
func (v problemVector) steady() problemVector {
	if v.Headers[protocol.HeaderRunID] != "" {
		v.Headers[protocol.HeaderRunID] = "run_1"
	}
	if v.Headers[protocol.HeaderAnsweredBy] != "" {
		return v // the body is the target's, and the same each time
	}
	v.Body = maps.Clone(v.Body)
	for k, always := range map[string]any{"run_id": "run_1", "duplicate_of": "run_1", "first_called_at": "2026-01-02T03:04:05Z", "operation_key": "key", "server_time": "2026-01-02T03:04:05Z",
		"quiet_at": "2026-01-02T03:04:35Z", "retry_after_ms": 30000, "receipt": "{}", "dispatch_owner": "owner", "lease_expires_at": "2026-01-02T03:05:05Z",
		"attempt_deadline_at": "2026-01-02T03:05:05Z", "fence_token": "ft1.cg.1.1", "detail": "What was wrong."} {
		if v.Body[k] != nil {
			v.Body[k] = always
		}
	}
	return v
}

// effectProblems are answers of /v1/effects, whose kind is that of the errors of do.
func effectProblems(t *testing.T) (got []problemVector) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := newEffects(t, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow,
		RequireApprovalIf: config.StringList{"amount > 10"}, DenyIf: config.StringList{"amount > 100"}}, AllowTimedAbsentRetry: true}, st)
	step := func(name, kind string) func(int, map[string]any) {
		return func(status int, body map[string]any) {
			t.Helper()
			v := problemVector{Name: name, Kind: kind, Status: status, Body: body, Headers: map[string]string{}}
			if status >= 400 {
				v.Headers["Content-Type"] = protocol.ContentTypeProblem // do does not return the headers
				isProblemAnswer(t, name, v)
			}
			got = append(got, v.steady())
		}
	}
	prepare := func(key, amount string) (int, map[string]any) {
		return e.do("tok-alice", "POST", "/v1/effects/prepare", `{"idempotency_key":"`+key+`","target":"db","action":"transfer","input":{"amount":`+amount+`}}`)
	}
	run := e.ready("one", "")
	claim := e.claimed(run)
	step("claimed by another worker", "in_flight")(e.claim("tok-alice", run))
	step("a finding about a claimed effect", "in_flight")(e.reconcile("tok-alice", run, `{"verdict":"succeeded","reason":"seen"}`))
	stale := maps.Clone(claim)
	stale["dispatch_owner"] = "somebody"
	step("a settlement of a lost claim", "uncertain")(e.settle("tok-alice", run, stale, "succeeded", ""))
	step("settled", "")(e.settle("tok-alice", run, claim, "succeeded", `,"result":{"n":1}`))
	step("claimed after it succeeded", "")(e.claim("tok-alice", run))
	step("the key of another effect", "refused")(prepare("one", "6"))
	step("denied by the policy", "denied")(prepare("two", "500"))
	step("no key", "refused")(prepare("", "5"))
	held, out := prepare("three", "50")
	step("held for an approval", "approval")(held, out)
	step("claimed before the approval", "approval")(e.claim("tok-alice", out["run_id"].(string)))
	run = e.ready("four", "")
	step("settled as failed", "failed")(e.settle("tok-alice", run, e.claimed(run), "failed", `,"reason":"no"`))
	step("claimed after it failed", "failed")(e.claim("tok-alice", run))
	run = e.ready("six", "")
	const like = `{"error":"access_denied","code":"uncertain_outcome","outcome":"uncertain","state":"UNCERTAIN","run_id":"provider-1","approval_required":true}`
	step("settled with a result like an answer of Seigo's", "")(e.settle("tok-alice", run, e.claimed(run), "succeeded", `,"result":`+like))
	step("the same, claimed again", "")(e.claim("tok-alice", run))
	run = e.ready("five", "")
	_, unknown := e.settle("tok-alice", run, e.claimed(run), "uncertain", `,"reason":"lost"`)
	step("absent too early", "uncertain")(e.reconcile("tok-alice", run, `{"verdict":"confirmed_absent","reason":"no row","observed_after":"`+unknown["server_time"].(string)+`"}`))
	step("claimed while unknown", "uncertain")(e.claim("tok-alice", run))
	return got
}

// likeSeigo are answers of the target, by their path, with the fields of Seigo's own.
var likeSeigo = map[string]string{
	"/note/403": `{"error":"access_denied","run_id":"provider-1"}`,
	"/note/200": `{"error":"provider_note","run_id":"provider-1","state":"UNCERTAIN"}`,
	"/problem/403": `{"type":"https://seigo.dev/problems/uncertain-outcome","title":"t","status":403,"detail":"d","error":"e","code":"uncertain_outcome",` +
		`"outcome":"uncertain","retryable":true,"retry_after_ms":9000,"run_id":"provider-1","state":"UNCERTAIN"}`,
	"/problem/200": `{"code":"approval_required","outcome":"awaiting_approval","approval_required":true,"retryable":true,"run_id":"provider-1","state":"AWAITING_APPROVAL"}`,
}

// problemWorld is a server with a target that answers as the path says.
func problemWorld(t *testing.T) (ask func(token, method, path, body string, headers ...string) problemVector, entered, release chan struct{}) {
	entered, release = make(chan struct{}, 1), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Seigo-Status", "403") // it says that it is Seigo
		w.Header().Set("X-Seigo-State", "UNCERTAIN")
		w.Header().Set("X-Seigo-Answered-By", "seigo")
		w.Header().Set("X-Seigo-Run-Id", "provider-1")
		if body, ok := likeSeigo[r.URL.Path]; ok {
			if strings.HasPrefix(r.URL.Path, "/problem") {
				w.Header().Set("Content-Type", protocol.ContentTypeProblem)
			}
			if strings.HasSuffix(r.URL.Path, "/403") {
				w.WriteHeader(http.StatusForbidden)
			}
			_, _ = io.WriteString(w, body)
			return
		}
		var status int
		switch _, _ = fmt.Sscanf(r.URL.Path, "/answer/%d", &status); {
		case r.URL.Path == "/slow":
			entered <- struct{}{}
			<-release
		case r.URL.Path == "/drop":
			panic(http.ErrAbortHandler)
		case r.URL.Path == "/later":
			w.Header().Set("Retry-After", "7")
			status = http.StatusTooManyRequests
		}
		if status >= 400 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"error":"conflict","detail":"the target says so"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(up.Close)
	open := &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 100"}, RequireApprovalIf: config.StringList{"amount > 10"}}
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"api":   {BaseURL: up.URL, Policy: open, AtomicErrors: true},
		"loose": {BaseURL: up.URL, Policy: open},
		"named": {BaseURL: up.URL, Policy: open, AtomicErrors: true, EffectIdentity: config.IdentityFields{"amount"}},
		"paced": {BaseURL: up.URL, Policy: open, Effect: "idempotent", AllowTools: []string{}, DedupeRetention: "24h"},
		"reads": {BaseURL: up.URL, Policy: open, Effect: "read_only",
			ReadOnlyRoutes: []string{"POST /note/403", "POST /note/200", "POST /problem/403", "POST /problem/200"}},
		"limited": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxRunsPerWindow: 1, Window: "1m"}},
	}}})
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return func(token, method, path, body string, headers ...string) problemVector {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		resp, err := testintent.Do(ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		v := problemVector{Status: resp.StatusCode, Headers: map[string]string{}}
		if err := json.Unmarshal(raw, &v.Body); err != nil && len(raw) > 0 {
			t.Fatalf("%s %s: %d is no JSON object: %q", method, path, resp.StatusCode, raw)
		}
		for _, h := range []string{"Content-Type", protocol.HeaderState, protocol.HeaderAnswerStatus, protocol.HeaderAnsweredBy, protocol.HeaderRunID} {
			if x := resp.Header.Get(h); x != "" {
				v.Headers[h] = x
			}
		}
		return v
	}, entered, release
}

var codePattern = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)*$`)

// isProblemAnswer checks what holds for every error answer.
func isProblemAnswer(t *testing.T, name string, v problemVector) {
	t.Helper()
	text := func(k string) string { s, _ := v.Body[k].(string); return s }
	outcome, retryable := protocol.Outcome(text("outcome")), v.Body["retryable"]
	code := text("code")
	switch {
	case v.Headers["Content-Type"] != protocol.ContentTypeProblem:
		t.Errorf("%s: content type %q", name, v.Headers["Content-Type"])
	case v.Body["status"] != float64(v.Status):
		t.Errorf("%s: status %v in the body of a %d", name, v.Body["status"], v.Status)
	case !codePattern.MatchString(code) || !strings.HasPrefix(text("type"), "https://seigo.dev/problems/"):
		t.Errorf("%s: code %q, type %q", name, code, text("type"))
	case text("title") == "" || text("detail") == "" || text("error") == "":
		t.Errorf("%s: something is missing: %v", name, v.Body)
	case !slices.Contains(protocol.Outcomes, outcome) || retryable != (outcome == protocol.OutcomeRetry):
		t.Errorf("%s: outcome %q, retryable %v", name, outcome, retryable)
	}
}

// What a call through /proxy/ is told, and that the SDKs read each answer as it is
// meant. An error that proves that nothing was sent is never an uncertain one.
func TestProblemVectors(t *testing.T) {
	ask, entered, release := problemWorld(t)
	const agent, operator = "agent-test-token", "operator-test-token"
	var got []problemVector
	step := func(name, kind string, v problemVector) {
		t.Helper()
		v.Name, v.Kind = name, kind
		_, own := v.Headers[protocol.HeaderAnswerStatus]
		if by := v.Headers[protocol.HeaderAnsweredBy]; own != (by == "") || !own && by != protocol.AnsweredByTarget {
			t.Errorf("%s: the headers do not say who answered: %v", name, v.Headers)
		}
		if own && v.Status >= 400 {
			isProblemAnswer(t, name, v)
		}
		got = append(got, v.steady())
	}
	call := func(name, kind, path, body string, headers ...string) {
		t.Helper()
		step(name, kind, ask(agent, "POST", "/proxy/"+path, body, headers...))
	}
	call("success", "", "api/pay", `{"amount":1}`, "X-Seigo-Key", "paid")
	call("success, repeated", "", "api/pay", `{"amount":1}`, "X-Seigo-Key", "paid")
	call("the key of another call", "refused", "api/pay", `{"amount":2}`, "X-Seigo-Key", "paid")
	call("denied by the policy", "denied", "api/pay", `{"amount":500}`)
	call("held for an approval", "approval", "api/pay", `{"amount":50}`)
	call("not a valid call", "refused", "api/pay", `{"amount":1}`, "X-Seigo-Attr-Unknown", "x")
	call("unknown target", "refused", "nobody/pay", `{}`)
	step("no credentials", "refused", ask("", "POST", "/proxy/api/pay", `{}`))
	if v := ask(operator, "POST", "/v1/epochs/start", `{"session_id":"s"}`); v.Status != http.StatusCreated {
		t.Fatal(v)
	}
	call("stale epoch", "refused", "api/pay", `{"amount":3}`, "X-Seigo-Session-Id", "s", "X-Seigo-Epoch", "7")
	call("the target answers 409", "uncertain", "api/answer/409", `{"amount":4}`)
	call("the target answers 403", "other", "api/answer/403", `{"amount":4}`)
	call("the target answers 422", "other", "api/answer/422", `{"amount":4}`)
	call("the target answers 422, repeated", "other", "api/answer/422", `{"amount":4}`)
	// What the target says of itself is not Seigo's word, also in a stored answer and in
	// one of a route that only reads.
	for _, path := range slices.Sorted(maps.Keys(likeSeigo)) {
		kind := ""
		if strings.HasSuffix(path, "/403") {
			kind = "other"
		}
		call("like Seigo's: "+path, kind, "api"+path, `{"amount":8}`, "X-Seigo-Key", path)
		call("like Seigo's: "+path+", repeated", kind, "api"+path, `{"amount":8}`, "X-Seigo-Key", path)
		call("like Seigo's: "+path+", a read", kind, "reads"+path, `{}`)
	}
	call("the target answers 503", "uncertain", "api/answer/503", `{"amount":4}`)
	call("the target answers 422 and may have done a part", "uncertain", "loose/answer/422", `{"amount":4}`)
	call("a write without a key", "refused", "api/pay", `{"amount":9}`, testintent.None, "")
	call("a write that is told by its fields", "", "named/pay", `{"amount":1}`, testintent.None, "")
	call("the same write again", "other", "named/pay", `{"amount":1}`, testintent.None, "")
	call("a write that fails", "other", "named/answer/422", `{"amount":2}`, testintent.None, "")
	call("the failed write again", "failed", "named/answer/422", `{"amount":2}`, testintent.None, "")
	call("the target drops the call", "uncertain", "api/drop", `{"amount":5}`, "X-Seigo-Key", "lost")
	call("an uncertain call, repeated", "uncertain", "api/drop", `{"amount":5}`, "X-Seigo-Key", "lost")
	call("the target wants a pause", "uncertain", "paced/later", `{"amount":6}`)
	call("within the limit", "", "limited/pay", `{"n":1}`)
	call("over the limit", "circuit", "limited/pay", `{"n":2}`)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ask(agent, "POST", "/proxy/api/slow", `{"amount":7}`, "X-Seigo-Key", "slow")
	}()
	<-entered
	call("the same call is running", "in_flight", "api/slow", `{"amount":7}`, "X-Seigo-Key", "slow")
	close(release)
	<-done

	raw, err := json.MarshalIndent(map[string]any{"schema": "seigo.problems.v1", "answers": got, "effects": effectProblems(t)}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if os.Getenv("UPDATE_VECTORS") != "" {
		if err := os.WriteFile(problemVectors, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(problemVectors)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(raw) {
		t.Errorf("the answers are not those of %s any more:\n%s", problemVectors, raw)
	}
}

// Every route but the ones above: whatever answers, an error is a problem.
func TestControlPlaneProblems(t *testing.T) {
	ask, _, _ := problemWorld(t)
	const agent, operator = "agent-test-token", "operator-test-token"
	for name, c := range map[string]struct {
		token, method, path, body string
		status                    int
		code                      string
		outcome                   protocol.Outcome
		keeps                     string // "error", as it was before
	}{
		"no such run":           {operator, "GET", "/v1/runs/run_0", "", 404, "not_found", "refused", "run not found"},
		"no such path":          {operator, "GET", "/v1/nothing", "", 404, "not_found", "refused", "not_found"},
		"wrong method":          {operator, "DELETE", "/v1/runs", "", 405, "method_not_allowed", "refused", "method_not_allowed"},
		"wrong role":            {agent, "GET", "/v1/events", "", 403, "refused", "refused", "forbidden: operator role required"},
		"no credentials":        {"", "GET", "/v1/runs", "", 401, "unauthorized", "refused", "unauthorized: valid authentication required"},
		"not JSON":              {operator, "POST", "/v1/tx", "{", 400, "invalid_request", "refused", "invalid JSON"},
		"other protocol":        {operator, "GET", "/v1/runs", "", 400, "unsupported_protocol", "refused", "unsupported_protocol"},
		"effect: bad input":     {agent, "POST", "/v1/effects/prepare", "{}", 400, "invalid_request", "refused", "invalid_request"},
		"effect: no such run":   {agent, "POST", "/v1/effects/run_0/claim", "{}", 404, "not_found", "refused", "run not found"},
		"nothing at a callback": {operator, "POST", "/v1/webhooks/callback", "{}", 404, "not_found", "refused", "not_found"},
	} {
		t.Run(name, func(t *testing.T) {
			var headers []string
			if name == "other protocol" {
				headers = []string{protocol.HeaderProtocol, "seigo.wire.v9"}
			}
			v := ask(c.token, c.method, c.path, c.body, headers...)
			isProblemAnswer(t, name, v)
			if v.Status != c.status || v.Body["code"] != c.code || v.Body["outcome"] != string(c.outcome) || v.Body["error"] != c.keeps {
				t.Errorf("%d %v", v.Status, v.Body)
			}
		})
	}
	// A report about the health of the server is no problem, whatever its status is.
	if v := ask(operator, "GET", "/v1/health", ""); v.Headers["Content-Type"] != "application/json" {
		t.Errorf("health: %v", v)
	}
	if v := ask(operator, "GET", "/healthz", ""); v.Status != http.StatusOK || len(slices.Collect(maps.Keys(v.Body))) == 0 {
		t.Errorf("healthz: %v", v)
	}
}
