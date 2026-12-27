package main

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testHost = "127.0.0.1:7701"

func inspectRequest(handler http.Handler, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+testHost+path, nil)
	req.Header.Set("X-Seigo-Inspect-Token", handler.(*inspector).accessToken)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}
func TestReadOnlyDashboardAndRoutes(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.Method != "GET" {
			t.Error("upstream mutation")
		}
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Error("missing operator credential")
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Injected") != "" || r.URL.RawQuery != "" {
			t.Error("caller-controlled upstream request")
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/runs":
			_, _ = io.WriteString(w, `{"runs":[{"ID":"run_1","State":"UNCERTAIN","ActionName":"write"}],"circuit_open":false}`)
		case "/v1/tx":
			_, _ = io.WriteString(w, `{"sagas":[{"tx_id":"tx_1","state":"OPEN","steps":{"step_1":{"id":"step_1","state":"COMMITTED"}},"step_order":["step_1"]}]}`)
		case "/v1/runs/run_1":
			_, _ = io.WriteString(w, `{"run":{"ID":"run_1"},"events":[]}`)
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	client := &http.Client{}
	handler, err := newInspector(server.URL, "fixture-token", testHost, client)
	if err != nil {
		t.Fatal(err)
	}
	page := inspectRequest(handler, "GET", "/", nil)
	if page.Code != 200 {
		t.Fatal(page.Code)
	}
	html := page.Body.String()
	for _, label := range []string{"Run Inspector", "Saga ledger", "Live event stream", "READ ONLY", "<svg", "/app.js"} {
		if !strings.Contains(html, label) {
			t.Errorf("missing %q", label)
		}
	}
	if strings.Contains(html, "fixture-token") || strings.Contains(html, "innerHTML") || strings.Contains(html, server.URL) {
		t.Fatal("credential/upstream leaked or unsafe DOM")
	}
	if !strings.Contains(page.Header().Get("Content-Security-Policy"), "nonce-") || page.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing browser guards")
	}
	for _, path := range []string{"/api/runs", "/api/tx", "/api/run?id=run_1"} {
		r := inspectRequest(handler, "GET", path, map[string]string{"Cookie": "private-cookie", "X-Injected": "yes", "Authorization": "Bearer caller"})
		if r.Code != 200 || r.Header().Get("Content-Type") != "application/json" {
			t.Fatal(path, r.Code, r.Body.String())
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "HEAD"} {
		if r := inspectRequest(handler, method, "/api/runs", nil); r.Code != 405 {
			t.Fatal(method, r.Code)
		}
	}
	for _, path := range []string{"/v1/tx", "/api/run/approve", "/proxy/service/write", "/api/run?id=../approve", "/api/run?id=x&id=y", "/api/run?id=x&target=other", "/api/runs?target=other"} {
		if r := inspectRequest(handler, "GET", path, nil); r.Code == 200 {
			t.Fatal("untrusted path accepted", path)
		}
	}
	for _, headers := range []map[string]string{{"Origin": "https://untrusted.invalid"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}} {
		if r := inspectRequest(handler, "GET", "/api/runs", headers); r.Code != 403 {
			t.Fatal(r.Code)
		}
	}
	req := httptest.NewRequest("GET", "http://untrusted.invalid/api/runs", nil)
	record := httptest.NewRecorder()
	handler.ServeHTTP(record, req)
	if record.Code != 403 {
		t.Fatal("DNS rebinding accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 3 {
		t.Fatalf("unexpected upstream calls: %v", paths)
	}
	if client.CheckRedirect != nil {
		t.Fatal("caller client mutated")
	}
}
func TestInspectorSSEAndCancellation(t *testing.T) {
	upstreamClosed := make(chan struct{})
	started := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/events" || r.Method != "GET" {
			t.Error("unexpected SSE request")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": connected\n\ndata: {\"event\":{\"summary\":\"observed\"}}\n\n")
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
		close(upstreamClosed)
	}))
	defer upstream.Close()
	handler, err := newInspector(upstream.URL, "", testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	local := httptest.NewServer(handler)
	defer local.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", local.URL+"/api/events", nil)
	req.Host = testHost
	req.Header.Set("X-Seigo-Inspect-Token", handler.accessToken)
	response, err := local.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 || response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal("not SSE")
	}
	reader := bufio.NewReader(response.Body)
	found := false
	for range 5 {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "data:") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("SSE not flushed")
	}
	<-started
	cancel()
	response.Body.Close()
	select {
	case <-upstreamClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream stream leaked after client disconnect")
	}
}
func TestInspectorUpstreamFailureAndRedirect(t *testing.T) {
	var forwarded atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { forwarded.Add(1) }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Secret-Header", "private")
		http.Redirect(w, r, target.URL, 302)
	}))
	defer redirect.Close()
	handler, err := newInspector(redirect.URL, "fixture-token", testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := inspectRequest(handler, "GET", "/api/runs", nil); r.Code != 502 || strings.Contains(r.Body.String(), target.URL) || r.Header().Get("Secret-Header") != "" {
		t.Fatal("redirect/error leaked")
	}
	if forwarded.Load() != 0 {
		t.Fatal("followed redirect")
	}
	for _, status := range []int{401, 403, 404, 500} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "sensitive upstream error")
		}))
		handler, _ := newInspector(server.URL, "", testHost, nil)
		response := inspectRequest(handler, "GET", "/api/tx", nil)
		want := 502
		if status == 401 || status == 403 {
			want = status
		}
		if response.Code != want || strings.Contains(response.Body.String(), "sensitive") {
			t.Fatal(response.Code, response.Body.String())
		}
		server.Close()
	}
	large := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, strings.Repeat("x", maxSnapshotBytes+1))
	}))
	defer large.Close()
	handler, _ = newInspector(large.URL, "", testHost, nil)
	if r := inspectRequest(handler, "GET", "/api/runs", nil); r.Code != 502 {
		t.Fatal("unbounded response")
	}
}
func TestInspectorConfiguration(t *testing.T) {
	for _, url := range []string{"file:///private", "http://user:password@example.invalid", "https://example.invalid/path", "https://example.invalid?token=private", "https://example.invalid#fragment", "relative"} {
		if _, err := newInspector(url, "", testHost, nil); err == nil {
			t.Fatal("invalid upstream accepted")
		}
	}
	if _, err := newInspector("http://example.invalid", "fixture-token", testHost, nil); err == nil {
		t.Fatal("remote bearer token over HTTP accepted")
	}
	if _, err := newInspector("http://127.0.0.1:7700", "bad\r\nheader", testHost, nil); err == nil {
		t.Fatal("token injection accepted")
	}
	for _, addr := range []string{"0.0.0.0:7701", ":7701", "localhost:7701", "example.invalid:7701", "127.0.0.1"} {
		if loopbackAddress(addr) == nil {
			t.Fatal("unsafe listener accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:7701", "[::1]:7701"} {
		if err := loopbackAddress(addr); err != nil {
			t.Fatal(err)
		}
	}
}

// In a container the program listens on the container's own interface. The
// browser still uses a loopback address of the host, and only that Host works.
func TestInspectorPublishedAddress(t *testing.T) {
	for _, c := range []struct {
		listen, published, want string
	}{
		{"127.0.0.1:7701", "", "127.0.0.1:7701"},
		{"0.0.0.0:7701", "", ""},
		{"0.0.0.0:7701", "127.0.0.1:7701", "127.0.0.1:7701"},
		{"0.0.0.0:7701", "127.0.0.1:8801", "127.0.0.1:8801"},
		{"0.0.0.0:7701", "0.0.0.0:7701", ""},
		{"0.0.0.0:7701", "localhost:7701", ""},
		{"0.0.0.0:7701", "10.0.0.4:7701", ""},
		{"0.0.0.0", "127.0.0.1:7701", ""},
	} {
		if got, err := browserHost(c.listen, c.published); (err == nil) != (c.want != "") || err == nil && got != c.want {
			t.Errorf("%+v: %q %v", c, got, err)
		}
	}
}

func TestInspectorLocalAccessToken(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("X-Seigo-Inspect-Token") != "" || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" {
			t.Error("local access credential leaked upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"runs":[]}`)
	}))
	defer upstream.Close()
	handler, err := newInspector(upstream.URL, "", testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newInspector(upstream.URL, "", testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(handler.accessToken) < 32 || handler.accessToken == other.accessToken {
		t.Fatal("missing per-launch randomness")
	}
	request := func(path, host, token, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://"+testHost+path, nil)
		req.Host = host
		if token != "" {
			req.Header.Set("X-Seigo-Inspect-Token", token)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		return result
	}
	for _, path := range []string{"/", "/app.js", "/api/runs", "/api/tx", "/api/events"} {
		if request(path, testHost, "", "").Code != 401 {
			t.Fatal("unauthenticated request accepted", path)
		}
		if request(path, testHost, other.accessToken, "").Code != 401 {
			t.Fatal("wrong token accepted", path)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unauthenticated request reached upstream")
	}
	if request("/api/runs", "evil.attacker.example", handler.accessToken, "").Code != 403 {
		t.Fatal("DNS rebinding accepted")
	}
	login := request("/?access_token="+handler.accessToken, testHost, "", "")
	if login.Code != 303 || login.Header().Get("Location") != "/" {
		t.Fatal("token not removed from URL")
	}
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/" {
		t.Fatal("unsafe local cookie")
	}
	if request("/api/runs", testHost, "", cookies[0].String()).Code != 200 {
		t.Fatal("valid cookie rejected")
	}
	if request("/api/runs", testHost, handler.accessToken, "").Code != 200 {
		t.Fatal("valid header rejected")
	}
	if request("/api/runs?access_token="+handler.accessToken, testHost, "", "").Code != 401 {
		t.Fatal("API query token accepted")
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected upstream requests")
	}
	for _, invalid := range []string{"short", strings.Repeat("a", 32) + "\n", strings.Repeat("a", 32) + ";"} {
		if _, err := inspectAccessToken(invalid); err == nil {
			t.Fatal("invalid configured access token accepted")
		}
	}
	configured := strings.Repeat("fixture-", 5)
	if got, err := inspectAccessToken(configured); err != nil || got != configured {
		t.Fatal("configured access token rejected")
	}
	if _, err := newInspector(upstream.URL, "", "0.0.0.0:7701", nil); err == nil {
		t.Fatal("nonloopback inspector constructed")
	}
}

func TestInspectorScriptAndCSP(t *testing.T) {
	handler, err := newInspector("http://127.0.0.1:7700", "", testHost, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := inspectRequest(handler, "GET", "/", nil)
	csp := page.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "'unsafe-inline'") {
		t.Fatal("unsafe script CSP")
	}
	if !strings.Contains(page.Body.String(), `<script src="/app.js" defer></script>`) || strings.Contains(page.Body.String(), "async function") {
		t.Fatal("inline executable script")
	}
	script := inspectRequest(handler, "GET", "/app.js", nil)
	if script.Code != 200 || script.Header().Get("Content-Type") != "application/javascript; charset=utf-8" || script.Body.String() != dashboardJS {
		t.Fatal("script asset unavailable")
	}
	if strings.Contains(dashboardJS, "innerHTML") || strings.Contains(dashboardJS, "insertAdjacentHTML") {
		t.Fatal("unsafe dynamic DOM")
	}
	if strings.Contains(script.Body.String(), handler.accessToken) {
		t.Fatal("access credential in script")
	}
}

func TestInspectorDashboardRendering(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for dashboard execution regression")
	}
	out, err := exec.Command(node, "app_test.mjs").CombinedOutput()
	if err != nil {
		t.Fatalf("dashboard regression: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}
