package inference_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/adapters/inference"
	"github.com/sheringfords/seigo/internal/adapters/livetest"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/speculate"
)

const (
	token         = "inference-token-for-tests-0123456789"
	priorityToken = "priority-token-for-tests-01234567890"
)

// The adapter is real. The engine is a stub that shows what it received.
func TestWaitClassBecomesPriority(t *testing.T) {
	var body map[string]any
	var header http.Header
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, header = map[string]any{}, r.Header
		_ = json.Unmarshal(raw, &body)
		w.Header().Set("Content-Type", "text/event-stream")
		for _, s := range []string{"data: one\n\n", "data: [DONE]\n\n"} {
			_, _ = io.WriteString(w, s)
			w.(http.Flusher).Flush()
		}
	}))
	defer engine.Close()

	claim := func(class, token string) map[string]string {
		return map[string]string{speculate.HeaderHintVersion: "1", speculate.HeaderSeigoWaitClass: class, inference.HeaderPriorityToken: token}
	}
	hint := func(class string) map[string]string { return claim(class, priorityToken) }
	for _, c := range []struct {
		name    string
		engine  inference.Engine
		headers map[string]string
		want    any // nil: no priority
	}{
		{"vllm fast", inference.VLLM, hint("fast_fenced"), -10.0},
		{"vllm reconciling", inference.VLLM, hint("reconciling"), 0.0},
		{"vllm approval", inference.VLLM, hint("human_approval_long"), 10.0},
		{"sglang fast", inference.SGLang, hint("fast_fenced"), 10.0},
		{"sglang approval", inference.SGLang, hint("human_approval_long"), -10.0},
		{"sglang low first", inference.SGLangLowFirst, hint("fast_fenced"), -10.0},
		{"unknown class waits", inference.VLLM, hint("urgent!!"), 10.0},
		{"no hint", inference.VLLM, nil, nil},
		{"no version", inference.VLLM, map[string]string{speculate.HeaderSeigoWaitClass: "fast_fenced", inference.HeaderPriorityToken: priorityToken}, nil},
		{"conflicting hints", inference.VLLM, map[string]string{speculate.HeaderHintVersion: "1", speculate.HeaderSeigoWaitClass: "fast_fenced", speculate.HeaderWaitClass: "reconciling"}, nil},
		// Without the token a class can only make the turn wait.
		{"vllm fast, no token", inference.VLLM, claim("fast_fenced", ""), 0.0},
		{"vllm fast, wrong token", inference.VLLM, claim("fast_fenced", priorityToken+"x"), 0.0},
		{"sglang fast, no token", inference.SGLang, claim("fast_fenced", ""), 0.0},
		{"sglang low first, no token", inference.SGLangLowFirst, claim("fast_fenced", ""), 0.0},
		{"legacy header, no token", inference.VLLM, map[string]string{speculate.HeaderHintVersion: "1", speculate.HeaderWaitClass: "fast_fenced"}, 0.0},
		{"vllm approval, no token", inference.VLLM, claim("human_approval_long", ""), 10.0},
		{"sglang approval, no token", inference.SGLang, claim("human_approval_long", ""), -10.0},
	} {
		a, err := inference.New(inference.Options{Engine: c.engine, Upstream: engine.URL, PriorityToken: priorityToken})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(a)
		// The caller also tries to set the priority itself, in both ways.
		req, _ := http.NewRequest("POST", srv.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","seed":9007199254740993,"stream":true,"priority":-999}`))
		req.Header.Set("X-Vllm-Priority", "-999")
		req.Header.Set("X-Seigo-Lease", "secret")
		req.Header.Set("Authorization", "Bearer engine-key")
		for k, v := range c.headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(out) != "data: one\n\ndata: [DONE]\n\n" {
			t.Errorf("%s: stream %q", c.name, out)
		}
		if got := body["priority"]; got != c.want {
			t.Errorf("%s: priority %v, want %v", c.name, got, c.want)
		}
		if body["model"] != "m" || header.Get("Authorization") != "Bearer engine-key" {
			t.Errorf("%s: the request changed: %v %v", c.name, body, header)
		}
		for k := range header {
			if l := strings.ToLower(k); strings.Contains(l, "seigo") || l == "x-vllm-priority" {
				t.Errorf("%s: the engine saw %s", c.name, k)
			}
		}
		// Nothing else of the engine is reachable, and drafts are off.
		for _, path := range []string{"/v1/load_lora_adapter", "/v1/drafts", "/v1/reads"} {
			if resp, err := http.Post(srv.URL+path, "application/json", strings.NewReader("{}")); err != nil || resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s: %v %v", path, resp, err)
			}
		}
		srv.Close()
	}
}

// Real adapter, Seigo server and cache; the target is a stub.
func TestDraftsLive(t *testing.T) {
	seigo, world, _ := livetest.Start(t, map[string]config.TargetConfig{
		"crm": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, ToolEffects: map[string]string{"lookup": "read_only"}}, "bank": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	// The operator listed two tools as reads. Seigo knows that one is not.
	var obs []inference.Observation
	for _, s := range []string{"crm:lookup", "crm:/items", "bank:wire", "bank:/pay"} {
		o, err := inference.ParseObservation(s)
		if err != nil {
			t.Fatal(err)
		}
		obs = append(obs, o)
	}
	a, err := inference.New(inference.Options{Seigo: livetest.Client(t, seigo, livetest.AgentToken), Observational: obs, ReadBudget: 4, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	defer srv.Close()
	if status, out := livetest.Post(t, seigo.URL+"/v1/epochs/start", livetest.OperatorToken, map[string]any{"session_id": "s1"}); status != http.StatusCreated {
		t.Fatalf("%d %v", status, out)
	}
	send := func(path string, call map[string]any) (int, map[string]any) {
		t.Helper()
		body := map[string]any{"authority": map[string]any{"X-Seigo-Session-Id": "s1", "X-Seigo-Epoch": "1", "X-Seigo-Branch-Id": "main"}, "observation_version": "v1"}
		for k, v := range call {
			body[k] = v
		}
		return livetest.Post(t, srv.URL+path, token, body)
	}
	lookup := map[string]any{"target": "crm", "tool": "lookup", "arguments": map[string]any{"id": 7}}

	// A right guess: one read, used by the final call.
	if status, out := send("/v1/drafts", lookup); status != 200 || out["outcome"] != "done" || out["value"] != nil {
		t.Fatalf("draft: %d %v", status, out)
	}
	if status, out := send("/v1/reads", lookup); status != 200 || out["cached"] != true || out["value"] == nil {
		t.Fatalf("read after the draft: %d %v", status, out)
	}
	if got := world.Effects(); len(got) != 1 {
		t.Fatalf("reads: %v", got)
	}
	// A wrong guess is not adapted.
	other := map[string]any{"target": "crm", "tool": "lookup", "arguments": map[string]any{"id": 8}}
	if _, out := send("/v1/reads", other); out["cached"] == true || out["outcome"] != "done" {
		t.Fatalf("another read: %v", out)
	}
	// Nor is an old one.
	fresh := map[string]any{"target": "crm", "tool": "lookup", "arguments": map[string]any{"id": 7}, "observation_version": "v2"}
	if _, out := send("/v1/reads", fresh); out["cached"] == true {
		t.Fatalf("a stale answer: %v", out)
	}
	if _, out := send("/v1/drafts", map[string]any{"target": "crm", "method": "GET", "path": "/items/7"}); out["outcome"] != "done" {
		t.Fatalf("GET draft: %v", out)
	}

	// Effects, however they are named.
	before := len(world.Effects())
	for name, call := range map[string]map[string]any{
		"unlisted tool":        {"target": "bank", "tool": "refund"},
		"unlisted path":        {"target": "crm", "method": "GET", "path": "/unsubscribe/7"},
		"POST to a listed one": {"target": "bank", "method": "POST", "path": "/pay", "body": map[string]any{}},
	} {
		for _, path := range []string{"/v1/drafts", "/v1/reads"} {
			if status, out := send(path, call); status != http.StatusForbidden || out["error"] != "not_observational" {
				t.Errorf("%s: %d %v", name, status, out)
			}
		}
	}
	for _, path := range []string{"/v1/drafts", "/v1/reads"} { // listed by mistake: Seigo says no
		if _, out := send(path, map[string]any{"target": "bank", "tool": "wire"}); out["outcome"] != "refused" || out["durable"] != false {
			t.Errorf("a mistaken listing: %v", out)
		}
	}
	if got := world.Effects(); len(got) != before {
		t.Fatalf("a draft had an effect: %v", got[before:])
	}
	if status, runs := listRuns(t, seigo.URL); status != 200 || strings.Contains(runs, "wire") {
		t.Fatalf("a draft left a run: %s", runs)
	}

	// The budget is spent: three drafts reached Seigo above.
	send("/v1/drafts", other)
	if status, out := send("/v1/drafts", other); status != http.StatusTooManyRequests {
		t.Fatalf("over budget: %d %v", status, out)
	}
	if _, out := send("/v1/reads", other); out["outcome"] != "done" { // a final read costs no budget
		t.Fatalf("read: %v", out)
	}

	// The answer is not served to somebody whose authority has ended.
	if status, out := livetest.Post(t, seigo.URL+"/v1/quarantine", livetest.OperatorToken, map[string]any{"target": "worker", "reason": "test"}); status >= 300 {
		t.Fatalf("quarantine: %d %v", status, out)
	}
	if _, out := send("/v1/reads", lookup); out["outcome"] == "done" || out["value"] != nil {
		t.Fatalf("a quarantined caller read the cache: %v", out)
	}

	// The harness only.
	if status, _ := livetest.Post(t, srv.URL+"/v1/reads", "wrong", lookup); status != http.StatusUnauthorized {
		t.Fatalf("no token: %d", status)
	}
	if status, _ := livetest.Post(t, srv.URL+"/v1/reads", token, lookup); status != http.StatusBadRequest {
		t.Fatalf("no session: %d", status)
	}
}

func listRuns(t *testing.T, base string) (int, string) {
	req, _ := http.NewRequest("GET", base+"/v1/runs", nil)
	req.Header.Set("Authorization", "Bearer "+livetest.OperatorToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	return resp.StatusCode, b.String()
}

// An adapter without a priority token serves nobody ahead of others, whatever a
// caller sends in the place of one.
func TestNoPriorityTokenMeansNoPriority(t *testing.T) {
	var body map[string]any
	engine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = map[string]any{}
		_ = json.NewDecoder(r.Body).Decode(&body)
	}))
	defer engine.Close()
	a, err := inference.New(inference.Options{Engine: inference.VLLM, Upstream: engine.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, given := range [][]string{nil, {""}, {priorityToken}} {
		req := httptest.NewRequest("POST", "/v1/completions", strings.NewReader(`{"model":"m"}`))
		req.Header.Set(speculate.HeaderHintVersion, "1")
		req.Header.Set(speculate.HeaderSeigoWaitClass, "fast_fenced")
		for _, v := range given {
			req.Header.Add(inference.HeaderPriorityToken, v)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != http.StatusOK || body["priority"] != 0.0 {
			t.Errorf("token %q: status %d, priority %v", given, w.Code, body["priority"])
		}
	}
}

func TestNothingIsOnByDefault(t *testing.T) {
	seigo, _, _ := livetest.Start(t, map[string]config.TargetConfig{"crm": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}}})
	client := livetest.Client(t, seigo, livetest.AgentToken)
	obs := []inference.Observation{{Target: "crm", Tool: "lookup"}}
	for name, o := range map[string]inference.Options{
		"nothing":              {},
		"unknown engine":       {Upstream: "http://127.0.0.1:1", Engine: "tgi"},
		"no engine":            {Upstream: "http://127.0.0.1:1"},
		"no list":              {Seigo: client, ReadBudget: 1, Token: token},
		"no budget":            {Seigo: client, Observational: obs, Token: token},
		"short priority token": {Upstream: "http://127.0.0.1:1", Engine: inference.VLLM, PriorityToken: "x"},
		"priority alone":       {Seigo: client, Observational: obs, ReadBudget: 1, Token: token, PriorityToken: priorityToken},
		"short token":          {Seigo: client, Observational: obs, ReadBudget: 1, Token: "x"},
	} {
		if _, err := inference.New(o); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	for _, s := range []string{"crm", "crm:", ":x", "crm:/a?b=1", "crm:/../v1", "a/b:c"} {
		if _, err := inference.ParseObservation(s); err == nil {
			t.Errorf("accepted observation %q", s)
		}
	}
}
