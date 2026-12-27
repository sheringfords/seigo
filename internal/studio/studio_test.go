package studio

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

const (
	host    = "127.0.0.1:7702"
	token   = "operator-token-of-the-test"
	runID   = "run_0011223344556677"
	session = "00112233445566aa"
)

// world is a Studio in front of a server that records what arrives.
type world struct {
	t      *testing.T
	s      *Studio
	got    []string
	status int
	answer string
}

func newWorld(t *testing.T, readOnly bool) *world {
	w := &world{t: t, status: 200, answer: `{"ok":true}`}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("the operator's token is missing")
		}
		for _, h := range []string{"Cookie", "Origin", "X-Injected", sessionHeader} {
			if r.Header.Get(h) != "" {
				t.Errorf("%s of the browser went along", h)
			}
		}
		w.got = append(w.got, strings.TrimSpace(r.Method+" "+r.URL.String()+" "+string(body)+" "+r.Header.Get("X-Seigo-Seen-Witness")))
		rw.WriteHeader(w.status)
		_, _ = io.WriteString(rw, w.answer)
	}))
	t.Cleanup(up.Close)
	s, err := New(Options{Upstream: up.URL, Token: token, Host: host, ReadOnly: readOnly})
	if err != nil {
		t.Fatal(err)
	}
	w.s = s
	return w
}

// do sends what the page would send, changed by headers ("" removes one).
func (w *world) do(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	r.Header.Set(sessionHeader, w.s.session)
	r.Header.Set("Cookie", "a=b")
	r.Header.Set("X-Injected", "yes")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if method != http.MethodGet {
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		if r.Header.Del(headers[i]); headers[i+1] != "" {
			r.Header.Set(headers[i], headers[i+1])
		}
		if headers[i] == "Host" {
			r.Host = headers[i+1]
		}
	}
	rec := httptest.NewRecorder()
	w.s.ServeHTTP(rec, r)
	if strings.Contains(rec.Body.String(), token) {
		w.t.Error("an answer holds the operator's token")
	}
	return rec
}

func TestDecisionsReachOnlyTheirRoute(t *testing.T) {
	w := newWorld(t, false)
	for _, c := range []struct{ path, body, want string }{
		{"/api/changes/" + runID + "/approve", `{}`, "POST /v1/runs/" + runID + "/approve {}"},
		{"/api/changes/" + runID + "/deny", `{"reason":"no"}`, "POST /v1/runs/" + runID + `/deny {"reason":"no"}`},
		{"/api/changes/" + runID + "/probe", `{}`, "POST /v1/runs/" + runID + "/probe {}"},
		{"/api/changes/" + runID + "/reconcile", `{"disposition":"failed","reason":"looked"}`, "POST /v1/runs/" + runID + `/reconcile {"disposition":"failed","reason":"looked"}`},
		{"/api/changes/" + session + "/verify", `{}`, "POST /v1/shadow/sessions/" + session + "/verify"},
		{"/api/changes/" + session + "/promote", `{"seen":"c2ln"}`, "POST /v1/shadow/sessions/" + session + "/promote  c2ln"},
		{"/api/changes/" + session + "/discard", `{}`, "DELETE /v1/shadow/sessions/" + session},
	} {
		w.got = nil
		if r := w.do("POST", c.path, c.body); r.Code != 200 || len(w.got) != 1 || w.got[0] != c.want {
			t.Errorf("%s: %d %q, want %q", c.path, r.Code, w.got, c.want)
		}
	}
	for path, want := range map[string]string{
		"/api/changes": "GET /v1/changes", "/api/changes/" + session: "GET /v1/changes/" + session, "/api/changes/" + runID + "/proof": "GET /v1/runs/" + runID + "/proof", "/api/changes/" + runID + "/receipt": "GET /v1/runs/" + runID + "/receipt",
	} {
		w.got = nil
		if r := w.do("GET", path, ""); r.Code != 200 || len(w.got) != 1 || w.got[0] != want {
			t.Errorf("%s: %d %q", path, r.Code, w.got)
		}
	}
	w.got = nil
	for _, c := range [][3]string{
		{"POST", "/api/changes/" + session + "/promote", `{}`}, // of which verification?
		{"POST", "/api/changes/" + session + "/promote", `{"seen":"a\r\nX-A: b"}`},
		{"POST", "/api/changes/" + session + "/settle", `{}`},
		{"POST", "/api/changes/" + session + "/approve", `{}`},
		{"POST", "/api/changes/" + runID + "/promote", `{"seen":"x"}`},
		{"POST", "/api/changes/" + runID + "/approval-token", `{}`},
		{"POST", "/api/changes/" + runID + "/reconcile", `{"disposition":"failed"}`},
		{"POST", "/api/changes/" + runID + "/approve", `{"actor":"somebody"}`},
		{"POST", "/api/changes/" + runID + "/approve", `{}{}`},
		{"POST", "/api/changes/" + runID + "/approve", ""},
		{"POST", "/api/changes/" + runID + "/approve", `{"reason":"` + strings.Repeat("x", maxBody) + `"}`},
		{"POST", "/api/changes/../quarantine", `{}`},
		{"POST", "/api/changes/a%2Fb/approve", `{}`},
		{"POST", "/api/quarantine", `{}`},
		{"POST", "/v1/runs/" + runID + "/approve", `{}`},
		{"GET", "/api/changes/" + runID + "/approve", ""},
		{"GET", "/api/changes/" + session + "/proof", ""},
		{"GET", "/api/changes?tenant=x", ""},
		{"GET", "/v1/runs", ""},
		{"DELETE", "/api/changes/" + session, ""},
		{"PUT", "/api/changes/" + session, "{}"},
		{"OPTIONS", "/api/changes/" + runID + "/approve", ""},
	} {
		if r := w.do(c[0], c[1], c[2]); r.Code < 400 {
			t.Errorf("%s %s %.40s: %d", c[0], c[1], c[2], r.Code)
		}
	}
	if len(w.got) != 0 {
		t.Errorf("refused requests arrived: %q", w.got)
	}
}

// Another site, another local port, a rebound name and a program without the
// code can neither read nor decide.
func TestOnlyThePageItselfDecides(t *testing.T) {
	w := newWorld(t, false)
	approve := "/api/changes/" + runID + "/approve"
	for _, h := range [][]string{
		{"Origin", "https://evil.example"}, {"Origin", "http://127.0.0.1:9999"}, {"Origin", "null"}, {"Origin", ""}, {"Origin", "https://" + host},
		{"Sec-Fetch-Site", "cross-site"}, {"Sec-Fetch-Site", "same-site"},
		{"Host", "evil.example"}, {"Host", "localhost:7702"}, {"Host", "127.0.0.1"},
		{"Content-Type", "text/plain"}, {"Content-Type", "application/x-www-form-urlencoded"}, {"Content-Type", ""},
		{sessionHeader, ""}, {sessionHeader, "guess"}, {sessionHeader, w.s.code}, {sessionHeader, token},
	} {
		if r := w.do("POST", approve, `{}`, h...); r.Code < 400 {
			t.Errorf("POST with %v: %d", h, r.Code)
		}
		if h[0] == "Content-Type" || h[0] == "Origin" && h[1] == "" {
			continue
		}
		if r := w.do("GET", "/api/changes", "", h...); r.Code < 400 {
			t.Errorf("GET with %v: %d", h, r.Code)
		}
	}
	if len(w.got) != 0 {
		t.Fatalf("they arrived: %q", w.got)
	}
	r := w.do("GET", "/api/changes", "")
	if r.Header().Get("Access-Control-Allow-Origin") != "" || r.Header().Get("Set-Cookie") != "" || r.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", r.Header())
	}
}

func TestLogin(t *testing.T) {
	w := newWorld(t, true)
	for _, body := range []string{`{}`, `{"code":""}`, `{"code":"guess"}`, `{"code":"` + token + `"}`, `{"code":"` + w.s.session + `"}`} {
		if r := w.do("POST", "/api/login", body, sessionHeader, ""); r.Code != 401 || strings.Contains(r.Body.String(), w.s.code) {
			t.Errorf("%s: %d", body, r.Code)
		}
	}
	if r := w.do("POST", "/api/login", `{"code":"`+w.s.code+`"}`, sessionHeader, "", "Origin", "http://127.0.0.1:9999"); r.Code != 403 {
		t.Errorf("login from another origin: %d", r.Code)
	}
	r := w.do("POST", "/api/login", `{"code":" `+w.s.code+` "}`, sessionHeader, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), w.s.session) || !strings.Contains(r.Body.String(), `"read_only":true`) {
		t.Errorf("login: %d %s", r.Code, r.Body)
	}
	other := newWorld(t, false)
	if other.s.code == w.s.code || other.s.session == w.s.session || w.s.code == w.s.session || len(w.s.code) < 32 {
		t.Error("codes are not random")
	}
	if r := w.do("POST", "/api/changes/"+runID+"/approve", `{}`); r.Code != 403 || len(w.got) != 0 {
		t.Errorf("read-only: %d %q", r.Code, w.got)
	}
	if r := w.do("GET", "/api/changes", ""); r.Code != 200 {
		t.Errorf("read-only list: %d", r.Code)
	}
}

// A session that was copied before the sign-out opens nothing after it.
func TestSignOutEndsTheSession(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		w := newWorld(t, readOnly)
		copied := w.s.session
		for _, h := range [][]string{
			{"Origin", "https://evil.example"}, {"Origin", ""}, {"Host", "evil.example"}, {"Sec-Fetch-Site", "cross-site"},
			{"Content-Type", "text/plain"}, {sessionHeader, ""}, {sessionHeader, "guess"}, {sessionHeader, w.s.code},
		} {
			if r := w.do("POST", "/api/logout", `{}`, h...); r.Code < 400 {
				t.Errorf("sign-out with %v: %d", h, r.Code)
			}
		}
		if r := w.do("GET", "/api/logout", ""); r.Code < 400 {
			t.Errorf("sign-out by GET: %d", r.Code)
		}
		if r := w.do("GET", "/api/changes", "", sessionHeader, copied); r.Code != 200 {
			t.Fatalf("a refused sign-out ended the session: %d", r.Code)
		}
		if r := w.do("POST", "/api/logout", `{}`); r.Code != 200 || strings.Contains(r.Body.String(), w.s.session) {
			t.Fatalf("sign-out: %d %s", r.Code, r.Body)
		}
		w.got = nil
		for _, c := range [][3]string{{"GET", "/api/changes", ""}, {"POST", "/api/changes/" + runID + "/approve", `{}`}, {"POST", "/api/logout", `{}`}} {
			if r := w.do(c[0], c[1], c[2], sessionHeader, copied); r.Code != 401 {
				t.Errorf("%s with the old session: %d", c[1], r.Code)
			}
		}
		if len(w.got) != 0 {
			t.Errorf("they arrived: %q", w.got)
		}
		r := w.do("POST", "/api/login", `{"code":"`+w.s.code+`"}`, sessionHeader, "")
		if r.Code != 200 || strings.Contains(r.Body.String(), copied) || w.do("GET", "/api/changes", "").Code != 200 {
			t.Errorf("signing in again: %d %s", r.Code, r.Body)
		}
	}
}

func TestPageLoadsNothingFromElsewhere(t *testing.T) {
	w := newWorld(t, false)
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		r := w.do("GET", path, "", sessionHeader, "", "Sec-Fetch-Site", "none")
		text := r.Body.String()
		csp := r.Header().Get("Content-Security-Policy")
		if r.Code != 200 || !strings.HasPrefix(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: %d %s", path, r.Code, csp)
		}
		for _, bad := range []string{"http://", "https://", "//cdn", "innerHTML", "insertAdjacentHTML", "document.write", "eval(", "onclick", "style=", "@import", "url(", w.s.code, w.s.session} {
			if strings.Contains(text, bad) {
				t.Errorf("%s contains %q", path, bad)
			}
		}
	}
}

func TestAnswersOfTheServer(t *testing.T) {
	w := newWorld(t, false)
	for _, c := range []struct {
		status int
		answer string
		want   int
	}{
		{409, `{"error":"changed"}`, 409}, {422, `{"error":"no"}`, 422}, {401, `{"error":"bad token"}`, 502},
		{200, `<html>`, 502}, {302, `{}`, 502}, {200, `"` + strings.Repeat("x", maxAnswer) + `"`, 502},
	} {
		w.status, w.answer = c.status, c.answer
		if r := w.do("GET", "/api/changes", ""); r.Code != c.want {
			t.Errorf("%d %.20s: %d, want %d", c.status, c.answer, r.Code, c.want)
		}
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []Options{
		{"http://127.0.0.1:1", token, "0.0.0.0:7702", false}, {"http://127.0.0.1:1", token, "localhost:7702", false}, {"http://127.0.0.1:1", token, ":7702", false}, {"http://127.0.0.1:1", token, "127.0.0.1:0", false},
		{"http://seigo.example", token, host, false}, {"http://localhost:1", token, host, false}, {"https://u:p@seigo.example", token, host, false}, {"https://seigo.example/path", token, host, false}, {"file:///x", token, host, false},
		{"http://127.0.0.1:1", "", host, false}, {"http://127.0.0.1:1", "a\nb", host, false},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%+v is accepted", o)
		}
	}
	if _, err := New(Options{"https://seigo.example:7700/", token, "[::1]:7702", false}); err != nil {
		t.Error(err)
	}
}

func TestTenantScopedSagaRoutes(t *testing.T) {
	w := newWorld(t, false)
	for _, c := range []struct {
		path string
		want string
	}{
		{"/api/changes/tenant%2Facme%2Ftx-1", "GET /v1/changes/tenant%2Facme%2Ftx-1"},
		{"/api/changes/tenant%2Facme%2520corp%2Ftx-uncertain", "GET /v1/changes/tenant%2Facme%2520corp%2Ftx-uncertain"},
		{"/api/changes/tenant%2Fa%252Fb%2Ftx%3A9", "GET /v1/changes/tenant%2Fa%252Fb%2Ftx:9"},
		{"/api/changes/tx%3Adefault-1", "GET /v1/changes/tx:default-1"},
	} {
		w.got = nil
		if r := w.do("GET", c.path, ""); r.Code != 200 || len(w.got) != 1 || w.got[0] != c.want {
			t.Errorf("%s: %d %q, want %q", c.path, r.Code, w.got, c.want)
		}
	}
	w.got = nil
	for _, c := range [][3]string{
		{"GET", "/api/changes/tenant/acme/tx-1", ""},
		{"GET", "/api/changes/..", ""},
		{"GET", "/api/changes/.", ""},
		{"GET", "/api/changes/a%2Fb", ""},
		{"GET", "/api/changes/tenant%2Facme%2F..", ""},
		{"GET", "/api/changes/tenant%2F..%2Ftx-1", ""},
		{"GET", "/api/changes/tenant%2Facme%2Ftx%2Fextra", ""},
		{"GET", "/api/changes/tenant%2Fdefault%2Ftx-1", ""},
		{"GET", "/api/changes/tenant%2Facme%2Ftx-1/proof", ""},
		{"GET", "/api/changes/tenant%2Facme%2Ftx-1/receipt", ""},
		{"POST", "/api/changes/tenant%2Facme%2Ftx-1/approve", `{}`},
		{"POST", "/api/changes/tenant%2Facme%2Ftx-1/deny", `{"reason":"no"}`},
	} {
		if r := w.do(c[0], c[1], c[2]); r.Code < 400 {
			t.Errorf("%s %s: %d", c[0], c[1], r.Code)
		}
	}
	if len(w.got) != 0 {
		t.Errorf("refused saga requests arrived: %q", w.got)
	}
}

func TestRuleRoutesAndProtections(t *testing.T) {
	w := newWorld(t, false)
	for _, c := range []struct {
		method, path, body, want string
	}{
		{"GET", "/api/rules/apps/billing", "", "GET /v1/shadow/rules?app=billing"},
		{"GET", "/api/rules/apps/billing/summary", "", "GET /v1/shadow/rules/summary?app=billing"},
		{"GET", "/api/rules/rule_1/catches", "", "GET /v1/shadow/rules/rule_1/catches"},
		{"POST", "/api/rules/rule_1/mode", `{"mode":"observe"}`, `POST /v1/shadow/rules/rule_1/mode {"mode":"observe"}`},
		{"POST", "/api/rules/rule_1/mode", `{"mode":"enforce"}`, `POST /v1/shadow/rules/rule_1/mode {"mode":"enforce"}`},
		{"POST", "/api/rules/rule_1/false-rejects", `{"catch_id":"run_99"}`, `POST /v1/shadow/rules/rule_1/false-rejects {"catch_id":"run_99"}`},
	} {
		w.got = nil
		if r := w.do(c.method, c.path, c.body); r.Code != 200 || len(w.got) != 1 || w.got[0] != c.want {
			t.Errorf("%s %s: %d %q, want %q", c.method, c.path, r.Code, w.got, c.want)
		}
	}

	// Refused routes, bad inputs, traversal, and arbitrary proxy attempts.
	w.got = nil
	for _, c := range [][3]string{
		{"GET", "/api/rules/apps/..", ""},
		{"GET", "/api/rules/apps/.", ""},
		{"GET", "/api/rules/apps/billing/other", ""},
		{"GET", "/api/rules/apps/billing?app=other", ""},
		{"GET", "/api/rules/a%2Fb/catches", ""},
		{"GET", "/api/rules/rule_1/mode", ""},
		{"POST", "/api/rules/rule_1/mode", `{"mode":"bypass"}`},
		{"POST", "/api/rules/rule_1/mode", `{}`},
		{"POST", "/api/rules/rule_1/false-rejects", `{}`},
		{"POST", "/api/rules/rule_1/false-rejects", `{"catch_id":"a\nb"}`},
		{"POST", "/api/rules/rule_1/retire", `{}`},
		{"POST", "/api/rules/a%2Fb/mode", `{"mode":"observe"}`},
		{"POST", "/api/rules/rule_1/mode", `{"mode":"observe","extra":1}`},
		{"DELETE", "/api/rules/rule_1", ""},
	} {
		if r := w.do(c[0], c[1], c[2]); r.Code < 400 {
			t.Errorf("%s %s %s: %d", c[0], c[1], c[2], r.Code)
		}
	}

	// Origin / Host / Sec-Fetch-Site / session checks on rule endpoints.
	for _, h := range [][]string{
		{"Origin", "https://evil.example"},
		{"Origin", ""},
		{"Host", "evil.example"},
		{"Sec-Fetch-Site", "cross-site"},
		{sessionHeader, ""},
		{sessionHeader, "wrong"},
	} {
		if r := w.do("POST", "/api/rules/rule_1/mode", `{"mode":"observe"}`, h...); r.Code < 400 {
			t.Errorf("POST rule mode with %v: %d", h, r.Code)
		}
		if h[0] == "Origin" && h[1] == "" {
			continue
		}
		if r := w.do("GET", "/api/rules/apps/billing/summary", "", h...); r.Code < 400 {
			t.Errorf("GET rule summary with %v: %d", h, r.Code)
		}
	}
	if len(w.got) != 0 {
		t.Errorf("refused rule requests arrived: %q", w.got)
	}

	// Read-only Studio allows reading rule summary/list/catches, refuses mode and false-rejects.
	ro := newWorld(t, true)
	for _, path := range []string{"/api/rules/apps/billing", "/api/rules/apps/billing/summary", "/api/rules/rule_1/catches"} {
		if r := ro.do("GET", path, ""); r.Code != 200 {
			t.Errorf("read-only GET %s: %d", path, r.Code)
		}
	}
	ro.got = nil
	if r := ro.do("POST", "/api/rules/rule_1/mode", `{"mode":"observe"}`); r.Code != 403 {
		t.Errorf("read-only mode: %d", r.Code)
	}
	if r := ro.do("POST", "/api/rules/rule_1/false-rejects", `{"catch_id":"run_1"}`); r.Code != 403 {
		t.Errorf("read-only false-rejects: %d", r.Code)
	}
	if len(ro.got) != 0 {
		t.Errorf("read-only writes arrived: %q", ro.got)
	}
}

func TestApp(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is needed to run the page's code")
	}
	if out, err := exec.Command(node, "app_test.mjs").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
