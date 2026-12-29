package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type attributeEnv struct {
	t       *testing.T
	s       *Server
	url     string
	calls   atomic.Int32      // that the target got
	leaked  atomic.Int32      // of these, those that had an attribute
	headers map[string]string // of every call
}

func newAttributeEnv(t *testing.T, st store.Backend) *attributeEnv {
	e := &attributeEnv{t: t}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-seigo-attr") {
				e.leaked.Add(1)
			}
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	t.Cleanup(up.Close)
	allow := &config.PolicyConfig{Default: config.DefaultAllow}
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"api": {BaseURL: up.URL, Policy: allow}, "other": {BaseURL: up.URL, Policy: allow}},
		SearchAttributes: map[string]string{"customer_id": "string", "amount": "int", "paid": "bool", "due": "timestamp"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.s = New(Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard, Auth: hardeningTenants()})
	front := httptest.NewServer(e.s)
	t.Cleanup(front.Close)
	e.url = front.URL
	return e
}

func (e *attributeEnv) do(token, method, path, body string, headers http.Header) (int, map[string]any) {
	e.t.Helper()
	r, err := http.NewRequest(method, e.url+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for name, values := range headers {
		r.Header[name] = values // as it is spelled
	}
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatalf("%s %s: %d %v", method, path, resp.StatusCode, err)
	}
	return resp.StatusCode, out
}

// list returns what the answer has of each run, and the next cursor.
func (e *attributeEnv) list(token string, params url.Values) (runs []map[string]any, next string) {
	e.t.Helper()
	code, out := e.do(token, http.MethodGet, "/v1/runs?"+params.Encode(), "", nil)
	if code != http.StatusOK {
		e.t.Fatalf("%v: %d %v", params, code, out)
	}
	for _, r := range out["runs"].([]any) {
		runs = append(runs, r.(map[string]any))
	}
	next, _ = out["next_cursor"].(string)
	return runs, next
}

const attributeCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"n":1}}}`

// A call with an attribute that does not fit leaves nothing: no run, and the target
// does not hear of it. This holds for REST and for MCP.
func TestBadAttributesStopBeforeARun(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		e := newAttributeEnv(t, open())
		for name, h := range map[string]http.Header{
			"undeclared":            {"X-Seigo-Attr-Region": {"eu"}},
			"secret":                {"X-Seigo-Attr-Api-Key": {"x"}},
			"129 bytes":             {"X-Seigo-Attr-Customer-Id": {strings.Repeat("a", 129)}},
			"not an int":            {"X-Seigo-Attr-Amount": {"12.5"}},
			"not a bool":            {"X-Seigo-Attr-Paid": {"yes"}},
			"not a time":            {"X-Seigo-Attr-Due": {"tomorrow"}},
			"empty":                 {"X-Seigo-Attr-Customer-Id": {""}},
			"no name":               {"X-Seigo-Attr-": {"a"}},
			"twice":                 {"X-Seigo-Attr-Customer-Id": {"a", "b"}},
			"two spellings":         {"X-Seigo-Attr-Customer-Id": {"a"}, "X-Seigo-Attr-customer_id": {"a"}},
			"bad UTF-8":             {"X-Seigo-Attr-Customer-Id": {"\xff"}},
			"a good one and a bad":  {"X-Seigo-Attr-Customer-Id": {"a"}, "X-Seigo-Attr-Amount": {"x"}},
			"a filter as a name":    {"X-Seigo-Attr-Amount.min": {"1"}},
			"lower case, too large": {"x-seigo-attr-amount": {"99999999999999999999"}},
		} {
			if code, out := e.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, h); code != http.StatusBadRequest || out["error"] != "invalid_search_attribute" {
				t.Errorf("%s: %d %v", name, code, out)
			}
			code, out := e.do("a-token", http.MethodPost, "/mcp/api", attributeCall, h)
			if raw, _ := json.Marshal(out); code != http.StatusBadRequest || !strings.Contains(string(raw), "invalid_search_attribute") {
				t.Errorf("mcp, %s: %d %s", name, code, raw)
			}
		}
		if page, err := e.s.store.QueryRuns(t.Context(), store.RunQuery{AllTenants: true}); err != nil || len(page.Runs) != 0 || e.calls.Load() != 0 {
			t.Fatalf("%d runs and %d calls, %v", len(page.Runs), e.calls.Load(), err)
		}
	})
}

func TestAttributesOfARun(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		e := newAttributeEnv(t, open())
		full := http.Header{"X-Seigo-Attr-Customer-Id": {strings.Repeat("c", 128)}, "X-Seigo-Attr-Amount": {"-5"}, "X-Seigo-Attr-Paid": {"false"},
			"X-Seigo-Attr-Due": {"2026-01-31T14:00:00+02:00"}, "Idempotency-Key": {"one"}}
		want := map[string]any{"customer_id": strings.Repeat("c", 128), "amount": -5.0, "paid": false, "due": "2026-01-31T12:00:00Z"}
		send := func(h http.Header) {
			t.Helper()
			if code, out := e.do("a-token", http.MethodPost, "/proxy/api/pay", `{"n":1}`, h); code != http.StatusOK {
				t.Fatalf("%d %v", code, out)
			}
		}
		send(full)
		// The same key again: the run keeps what it has.
		changed := full.Clone()
		changed.Set("X-Seigo-Attr-Amount", "7")
		send(changed)
		if code, out := e.do("a-token", http.MethodPost, "/mcp/api", attributeCall, http.Header{"X-Seigo-Attr-customer_id": {"https://x.example/?token=hunter2"}}); code != http.StatusOK {
			t.Fatalf("%d %v", code, out)
		}
		send(http.Header{"Idempotency-Key": {"plain"}})
		if e.calls.Load() != 3 || e.leaked.Load() != 0 {
			t.Fatalf("%d calls, %d with attributes", e.calls.Load(), e.leaked.Load())
		}
		runs, next := e.list("a-op-token", nil)
		if len(runs) != 3 || next != "" {
			t.Fatalf("%d runs, next %q", len(runs), next)
		}
		if a, has := runs[0]["search_attributes"]; has {
			t.Errorf("a run without attributes has %v", a)
		}
		if a := fmt.Sprint(runs[1]["search_attributes"]); strings.Contains(a, "hunter2") || !strings.Contains(a, "customer_id") {
			t.Errorf("the list shows %s", a)
		}
		same := func(got any) bool { return fmt.Sprint(got) == fmt.Sprint(want) }
		if !same(runs[2]["search_attributes"]) {
			t.Errorf("got %v, want %v", runs[2]["search_attributes"], want)
		}
		code, out := e.do("a-token", http.MethodGet, "/v1/runs/"+runs[2]["ID"].(string), "", nil)
		if code != http.StatusOK || !same(out["run"].(map[string]any)["search_attributes"]) {
			t.Errorf("one run: %d %v", code, out)
		}
	})
}

// The answer without parameters has the fields it always had, and next_cursor only if
// there is more.
func TestListRunsFiltersAndPages(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		e := newAttributeEnv(t, open())
		add := func(tenant, target string, i int) {
			h := http.Header{"Idempotency-Key": {fmt.Sprint("k", i)}, "X-Seigo-Attr-Customer-Id": {fmt.Sprint("c", i%3)}, "X-Seigo-Attr-Amount": {fmt.Sprint(i)},
				"X-Seigo-Attr-Paid": {fmt.Sprint(i%2 == 0)}, "X-Seigo-Attr-Due": {fmt.Sprintf("2026-01-%02dT00:00:00Z", i+1)}}
			if code, out := e.do(tenant+"-token", http.MethodPost, "/proxy/"+target+"/pay", fmt.Sprintf(`{"n":%d}`, i), h); code != http.StatusOK {
				t.Fatalf("%d %v", code, out)
			}
		}
		for i := range 12 {
			add("a", []string{"api", "other"}[i%2], i)
			add("b", "api", i)
		}
		amounts := func(runs []map[string]any) (out []int) {
			for _, r := range runs {
				out = append(out, int(r["search_attributes"].(map[string]any)["amount"].(float64)))
			}
			return out
		}
		code, plain := e.do("a-op-token", http.MethodGet, "/v1/runs", "", nil)
		if _, more := plain["next_cursor"]; code != http.StatusOK || len(plain) != 3 || plain["open_uncertain"] == nil || plain["circuit_open"] != false || more {
			t.Fatalf("%d %v", code, plain)
		}
		for query, want := range map[string]string{
			"":                                      "[11 10 9 8 7 6 5 4 3 2 1 0]",
			"target=other":                          "[11 9 7 5 3 1]",
			"action=http:api:post:/pay":             "[10 8 6 4 2 0]",
			"action=http:api:*":                     "[10 8 6 4 2 0]",
			"state=UNCERTAIN":                       "[]",
			"principal=a":                           "[11 10 9 8 7 6 5 4 3 2 1 0]",
			"principal=b":                           "[]",
			"attr.customer_id=c1":                   "[10 7 4 1]",
			"attr.customer_id=C1":                   "[]",
			"attr.amount=5":                         "[5]",
			"attr.amount.min=3&attr.amount.max=5":   "[5 4 3]",
			"attr.paid=true&attr.customer_id=c1":    "[10 4]",
			"attr.due.min=2026-01-10T00:00:00Z":     "[11 10 9]",
			"attr.due=2026-01-10T01:00:00%2B01:00":  "[9]",
			"attr.customer_id=c1&target=other":      "[7 1]",
			"attr.amount.max=2&state=" + "VERIFIED": "[]",
		} {
			for _, limit := range []int{1, 2, 100} {
				params, err := url.ParseQuery(query)
				if err != nil {
					t.Fatal(err)
				}
				params.Set("limit", fmt.Sprint(limit))
				got := []int{}
				for {
					runs, next := e.list("a-op-token", params)
					if got = append(got, amounts(runs)...); next == "" {
						break
					}
					params.Set("cursor", next)
				}
				if fmt.Sprint(got) != want {
					t.Errorf("%s, by %d: %v, want %s", query, limit, got, want)
				}
			}
		}
		for query, why := range map[string]string{
			"limit=0": "limit", "limit=101": "limit", "limit=x": "limit", "limit=%2B10": "limit", "limit=010": "limit", "cursor=x": "cursor", "cursor=": "needs one value", "state=nope": "state", "state=A&state=B": "needs one value",
			"customer_id=c1": "no parameter", "tenant=globex": "no parameter", "attr.region=eu": "not declared", "attr.api_key=x": "not declared", "attr.amount=x": "integer",
			"attr.amount.=5": "ends with", "attr.amount=5&attr.amount.=6": "ends with", "attr.amount.above=1": "ends with", "attr.amount.min.x=1": "ends with", "attr.customer_id.min=a": "range", "attr.amount=1&attr.amount.min=1": "range",
			"attr.customer_id=" + strings.Repeat("a", 129): "129 bytes", "action=%00": "control", "principal=%ff": "UTF-8", "a=%zz": "query string", "a;b=1": "query string",
		} {
			if code, out := e.do("a-op-token", http.MethodGet, "/v1/runs?"+query, "", nil); code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["error"]), why) {
				t.Errorf("%s: %d %v, want %q", query, code, out, why)
			}
		}
	})
}

// Each operator sees the runs of its own tenant, whatever filter or cursor it sends.
func TestListRunsKeepsTenantsApart(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		e := newAttributeEnv(t, open())
		for i := range 5 {
			for _, tenant := range []string{"a", "b"} {
				h := http.Header{"Idempotency-Key": {fmt.Sprint(i)}, "X-Seigo-Attr-Customer-Id": {"same"}}
				if code, out := e.do(tenant+"-token", http.MethodPost, "/proxy/api/pay", fmt.Sprintf(`{"n":%d}`, i), h); code != http.StatusOK {
					t.Fatalf("%d %v", code, out)
				}
			}
		}
		tenants := func(runs []map[string]any) (out []string) {
			for _, r := range runs {
				out = append(out, r["TenantID"].(string))
			}
			slices.Sort(out)
			return slices.Compact(out)
		}
		for _, params := range []url.Values{{}, {"attr.customer_id": {"same"}}, {"target": {"api"}}} {
			for token, want := range map[string]string{"a-op-token": "[acme]", "b-op-token": "[globex]", "root-token": "[acme globex]"} {
				if runs, _ := e.list(token, params); fmt.Sprint(tenants(runs)) != want {
					t.Errorf("%s %v: %v", token, params, tenants(runs))
				}
			}
			params.Set("limit", "2")
			_, next := e.list("a-op-token", params)
			params.Set("cursor", next)
			if code, out := e.do("b-op-token", http.MethodGet, "/v1/runs?"+params.Encode(), "", nil); next == "" || code != http.StatusBadRequest || out["runs"] != nil {
				t.Errorf("the cursor of another tenant: %d %v", code, out)
			}
			if runs, _ := e.list("a-op-token", params); len(runs) != 2 {
				t.Errorf("its owner gets %d runs", len(runs))
			}
		}
		if code, _ := e.do("a-token", http.MethodGet, "/v1/runs", "", nil); code != http.StatusForbidden {
			t.Errorf("an agent lists the runs: %d", code)
		}
	})
}
