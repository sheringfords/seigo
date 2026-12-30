package server

// Evidence class: implementation evidence through the real HTTP routes and the
// real SQLite store, with an httptest upstream that counts what it applied.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

func hardeningCall(t *testing.T, ts *httptest.Server, method, path, token, key, body string) (int, map[string]any) {
	t.Helper()
	return hardeningCallLease(t, ts, method, path, token, key, body, "")
}

func hardeningCallLease(t *testing.T, ts *httptest.Server, method, path, token, key, body, rawLease string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	if key != "" {
		req.Header.Set("X-Seigo-Key", key)
	}
	if rawLease != "" {
		req.Header.Set("X-Seigo-Lease", rawLease)
	}
	resp, err := testintent.Do(ts.Client(), req)
	if err != nil {
		t.Error(err)
		return 0, nil
	}
	defer func() { _ = resp.Body.Close() }()
	out := map[string]any{}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return resp.StatusCode, out // it does not end
	}
	raw, _ := io.ReadAll(resp.Body)
	st, raw := feedback.Unframe(resp.Header, resp.StatusCode, raw)
	_ = json.Unmarshal(raw, &out)
	return st, out
}

const mcpPay = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":5}}}`

// TestUnboundPrincipalIsRefused: on a server with tenants, a token whose
// principal is in none of them gets nothing, on any route. It used to be put
// into "default", among that tenant's runs.
func TestUnboundPrincipalIsRefused(t *testing.T) {
	var applied atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applied.Add(1)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer upstream.Close()
	ts := tenantBoundServer(t, upstream.URL, AuthConfig{
		AgentTokens:      map[string]string{"acme-token": "acme-agent", "new-token": "new-agent"},
		OperatorTokens:   map[string]string{"op-token": "op", "new-op-token": "new-op", "root-token": "root"},
		PrincipalTenants: map[string]string{"acme-agent": "acme", "op": "default"},
		GlobalOperators:  map[string]bool{"root": true},
	})
	for _, c := range []struct{ method, path, token, body string }{
		{"POST", "/proxy/payments/refunds", "new-token", `{}`},
		{"GET", "/proxy/payments/refunds", "new-token", ``},
		{"POST", "/mcp/tools", "new-token", mcpPay},
		{"POST", "/v1/ifc/scopes", "new-token", `{}`},
		{"GET", "/v1/runs", "new-op-token", ``},
		{"GET", "/v1/events", "new-op-token", ``},
		{"POST", "/v1/quarantine", "new-op-token", `{"target":"acme-agent","reason":"x"}`},
		{"GET", "/v1/runs", "root-token", ``},
	} {
		if st, out := hardeningCall(t, ts, c.method, c.path, c.token, "", c.body); st != http.StatusForbidden || out["error"] != "tenant_unbound" {
			t.Errorf("%s %s as %s: %d %v", c.method, c.path, c.token, st, out)
		}
	}
	if applied.Load() != 0 {
		t.Fatal("a call of an unbound principal reached the target")
	}
	// The operator of "default" has no hold on a name that is in no tenant.
	if st, out := hardeningCall(t, ts, "POST", "/v1/quarantine", "op-token", "", `{"target":"new-agent","reason":"x"}`); st != http.StatusForbidden || out["error"] != "tenant_scope_denied" {
		t.Errorf("quarantine of an unbound principal: %d %v", st, out)
	}
	if st, _ := hardeningCall(t, ts, "GET", "/v1/runs", "op-token", "", ``); st != http.StatusOK {
		t.Errorf("a principal bound to default by name: %d", st)
	}
	if st, _ := hardeningCall(t, ts, "GET", "/v1/runs", "wrong-token", "", ``); st != http.StatusUnauthorized {
		t.Errorf("unknown token: %d", st)
	}
}

func TestAuthConfigTenantBindings(t *testing.T) {
	a := AuthConfig{AgentTokens: map[string]string{"t": "b-agent"}, OperatorTokens: map[string]string{"o": "a-op"}, MTLSOperators: map[string]bool{"w": true}}
	if got := a.UnboundPrincipals(); got != nil {
		t.Errorf("a server without tenants reports %v", got)
	}
	a.PrincipalTenants = map[string]string{"w": "acme"}
	if got := fmt.Sprint(a.UnboundPrincipals()); got != "[a-op b-agent]" {
		t.Error(got)
	}
	for name, tenant := range map[string]string{" ": "acme", "x": " "} {
		if err := (AuthConfig{PrincipalTenants: map[string]string{name: tenant}}).Validate(); err == nil {
			t.Errorf("%q -> %q was accepted", name, tenant)
		}
	}
}

func hardeningTenants() AuthConfig {
	return AuthConfig{
		AgentTokens:      map[string]string{"a-token": "a", "a2-token": "a2", "b-token": "b"},
		OperatorTokens:   map[string]string{"a-op-token": "a-op", "b-op-token": "b-op", "root-token": "root"},
		PrincipalTenants: map[string]string{"a": "acme", "a2": "acme", "a-op": "acme", "b": "globex", "b-op": "globex", "root": "default"},
		GlobalOperators:  map[string]bool{"root": true},
	}
}

func addRun(t *testing.T, s *Server, id, tenant, at string) {
	t.Helper()
	r := store.RunRecord{ID: id, TenantID: tenant, PrincipalID: "p", ActionName: "x", IdempotencyKey: id, InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if _, _, err := s.store.CreateRunWithEventIfNotExists(context.Background(), s.identity, r, store.AdmittedEvent(r, "test")); err != nil {
		t.Fatal(err)
	}
}

// TestBusyTenantDoesNotHideAnothersRuns: 120 newer runs of one tenant used to
// fill the 100 places that were read before the tenant was looked at.
func TestBusyTenantDoesNotHideAnothersRuns(t *testing.T) {
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"crm": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://127.0.0.1:1"}}}, Auth: hardeningTenants()})
	ts := httptest.NewServer(s)
	defer ts.Close()
	for i := range 3 {
		addRun(t, s, fmt.Sprint("b", i), "globex", fmt.Sprintf("2026-01-01T00:00:%02d.000000Z", i))
	}
	for i := range 120 {
		addRun(t, s, fmt.Sprint("a", i), "acme", fmt.Sprintf("2026-01-02T00:%02d:%02d.000000Z", i/60, i%60))
	}
	list := func(token string) (ids []string) {
		st, out := hardeningCall(t, ts, "GET", "/v1/runs", token, "", "")
		if st != http.StatusOK {
			t.Fatalf("%s: %d %v", token, st, out)
		}
		for _, r := range out["runs"].([]any) {
			ids = append(ids, r.(map[string]any)["ID"].(string))
		}
		return ids
	}
	if got := fmt.Sprint(list("b-op-token")); got != "[b2 b1 b0]" {
		t.Errorf("the quiet tenant sees %s", got)
	}
	got := list("a-op-token")
	if len(got) != store.MaxRunPage || got[0] != "a119" || strings.Contains(fmt.Sprint(got), "b") {
		t.Errorf("the busy tenant sees %d runs: %v", len(got), got)
	}
	if got := list("root-token"); len(got) != store.MaxRunPage || got[0] != "a119" {
		t.Errorf("the global operator sees %d runs", len(got))
	}
}

// TestEventStreamKeepsUpWithABusyTenant: 1000 events of another tenant are
// ten batches. The stream reads them at once, and not one per poll (3 s).
func TestEventStreamKeepsUpWithABusyTenant(t *testing.T) {
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"crm": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://127.0.0.1:1"}}}, Auth: hardeningTenants()})
	ts := httptest.NewServer(s)
	defer ts.Close()
	// Filled before the stream asks for its first batch.
	fill := make(chan struct{})
	hold := &holdEvents{Backend: s.store, ready: fill}
	s.store = hold
	// What the stream asks to wait for, not how long that takes on this host.
	var mu sync.Mutex
	var waits []time.Duration
	s.after = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		defer mu.Unlock()
		waits = append(waits, d)
		return time.After(d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/events", nil)
	req.Header.Set("Authorization", "Bearer b-op-token")
	resp, err := testintent.Do(ts.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	sc := bufio.NewScanner(resp.Body)
	sc.Scan() // ": connected": the cursor is set
	for i := range 1000 {
		addRun(t, s, fmt.Sprint("a", i), "acme", "2026-01-02T00:00:00.000000Z")
	}
	addRun(t, s, "b0", "globex", "2026-01-02T00:00:00.000000Z")
	close(fill)
	for sc.Scan() {
		if line := sc.Text(); strings.HasPrefix(line, "data: ") {
			if !strings.Contains(line, `"run_id":"b0"`) {
				t.Fatalf("another tenant's event: %s", line)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(waits) < 11 || waits[0] == 0 || slices.Max(waits[1:11]) != 0 {
				t.Errorf("the stream waited %v before its batches, want one wait before the first", waits)
			}
			return
		}
	}
	t.Fatal("the stream ended without the event")
}

type holdEvents struct {
	store.Backend
	ready chan struct{}
}

func (h *holdEvents) ListEventsSince(ctx context.Context, after store.EventCursor, limit int) ([]store.StoredEvent, error) {
	<-h.ready
	return h.Backend.ListEventsSince(ctx, after, limit)
}

// TestCircuitBreakerHoldsForSimultaneousCalls sends many calls at the same
// moment. The target takes each one and drops the connection, so each ends
// UNCERTAIN. No more may be sent than the breaker's limit.
func TestCircuitBreakerHoldsForSimultaneousCalls(t *testing.T) {
	const calls, limit = 12, 2
	for name, route := range map[string]struct{ path, body string }{
		"rest": {"/proxy/pay/charge", `{"amount":5}`},
		"mcp":  {"/mcp/pay", mcpPay},
	} {
		for _, scope := range []string{"target", "global"} {
			t.Run(name+"/"+scope, func(t *testing.T) {
				var taken atomic.Int64
				var lose atomic.Bool
				lose.Store(true)
				release := make(chan struct{})
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					taken.Add(1)
					<-release
					if lose.Load() {
						panic(http.ErrAbortHandler)
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
				}))
				defer upstream.Close()
				cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL}}}
				breaker := &config.PolicyConfig{MaxOpenUncertain: limit}
				if scope == "target" {
					cfg.Targets["pay"] = config.TargetConfig{BaseURL: upstream.URL, Policy: breaker}
					breaker.Default = config.DefaultAllow
				} else {
					breaker.GlobalCircuit = true
					cfg.CircuitBreaker = breaker
				}
				s := v07Server(t, Options{Config: cfg})
				ts := httptest.NewServer(s)
				defer ts.Close()

				var mu sync.Mutex
				refused := []string{}
				var wg sync.WaitGroup
				for i := range calls {
					wg.Go(func() {
						key := fmt.Sprint("k", i)
						st, out := hardeningCall(t, ts, "POST", route.path, "agent-test-token", key, route.body)
						if st == http.StatusServiceUnavailable && out["error"] == "circuit_breaker_open" {
							mu.Lock()
							refused = append(refused, key)
							if len(refused) == calls-limit {
								close(release) // everyone has been decided about
							}
							mu.Unlock()
						}
					})
				}
				time.AfterFunc(10*time.Second, func() {
					mu.Lock()
					defer mu.Unlock()
					if len(refused) < calls-limit {
						close(release)
					}
				})
				wg.Wait()
				if n := taken.Load(); n != limit || len(refused) != calls-limit {
					t.Fatalf("%d calls were sent and %d refused under a limit of %d", n, len(refused), limit)
				}
				if n, err := s.store.CountOpenUncertain(context.Background(), ""); err != nil || n != limit {
					t.Fatalf("%d UNCERTAIN runs: %v", n, err)
				}
				// The refusal did not use the key up: it works once there is room.
				lose.Store(false)
				runs, _ := s.store.ListRuns(context.Background(), 100)
				for _, r := range runs {
					if r.State == store.StateUncertain {
						if st, out := hardeningCall(t, ts, "POST", "/v1/runs/"+r.ID+"/reconcile", "operator-test-token", "", `{"disposition":"succeeded","reason":"seen"}`); st != http.StatusOK {
							t.Fatalf("reconcile: %d %v", st, out)
						}
					}
				}
				if st, out := hardeningCall(t, ts, "POST", route.path, "agent-test-token", refused[0], route.body); st != http.StatusOK {
					t.Fatalf("retry of a refused key: %d %v", st, out)
				}
				if n := taken.Load(); n != limit+1 {
					t.Fatalf("the retry reached the target %d times", n-limit)
				}
			})
		}
	}
}

// TestAgentsOfOneTenantDoNotShareKeys: an agent cannot take a key away from
// another agent of its tenant by using it first.
func TestAgentsOfOneTenantDoNotShareKeys(t *testing.T) {
	var applied atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"n":%d}}`, applied.Add(1))
	}))
	defer upstream.Close()
	ts := tenantBoundServer(t, upstream.URL, hardeningTenants())
	for _, c := range []struct{ path, key, body string }{
		{"/proxy/payments/refunds", "refund-7", `{"order":7}`},
		{"/proxy/payments/refunds", "", `{"order":8}`}, // derived
		{"/mcp/tools", "refund-7", mcpPay},
		{"/mcp/tools", "", mcpPay},
	} {
		n := applied.Load()
		answers := map[string]string{}
		for range 2 { // the second round answers from the record
			for _, token := range []string{"a-token", "a2-token", "b-token", "a-op-token"} {
				st, out := hardeningCall(t, ts, "POST", c.path, token, c.key, c.body)
				if st != http.StatusOK {
					t.Fatalf("%s key %q as %s: %d %v", c.path, c.key, token, st, out)
				}
				got := fmt.Sprint(out["result"])
				if result, ok := out["result"].(map[string]any); ok { // without what Seigo adds
					got = fmt.Sprint(result["n"])
				}
				if first, ok := answers[token]; ok && first != got {
					t.Errorf("%s: a repeat answered %s, not %s", token, got, first)
				}
				answers[token] = got
			}
		}
		if got := applied.Load() - n; got != 4 {
			t.Errorf("%s key %q: %d effects for four principals", c.path, c.key, got)
		}
	}
}

// leasedServer has one target, pay, that every test gives its own policy, and a
// lease of three calls that is limited to the resource prefix.
func leasedServer(t *testing.T, target config.TargetConfig, action, prefix string) (*Server, func(method, path, token, key, body string) (int, map[string]any)) {
	t.Helper()
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": target}}})
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	l, err := s.leases.Issue(context.Background(), lease.Lease{AllowedActions: []string{action}, ResourcePrefix: prefix, MaxCalls: 3,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(l)
	return s, func(method, path, token, key, body string) (int, map[string]any) {
		return hardeningCallLease(t, ts, method, path, token, key, body, string(raw))
	}
}

// TestCircuitRefusalCostsNoLeaseCall: a call that the breaker refuses at the
// last moment gives its lease call back, and can be sent again under its key,
// with a lease that is limited to the resource.
func TestCircuitRefusalCostsNoLeaseCall(t *testing.T) {
	for name, route := range map[string]struct{ path, body, action, prefix string }{
		"rest": {"/proxy/pay/charge", `{"amount":5}`, "http:pay:post:/charge", "/charge"},
		"mcp":  {"/mcp/pay", mcpPay, "mcp-http:pay:pay", "pay"},
	} {
		t.Run(name, func(t *testing.T) {
			var taken atomic.Int64
			arrived, release := make(chan struct{}), make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if taken.Add(1) == 1 {
					close(arrived)
					<-release
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
			}))
			defer upstream.Close()
			_, call := leasedServer(t, config.TargetConfig{BaseURL: upstream.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 1}}, route.action, route.prefix)
			send := func(key string) (int, map[string]any) {
				return call("POST", route.path, "agent-test-token", key, route.body)
			}
			first := make(chan int, 1)
			go func() { st, _ := send("k1"); first <- st }()
			select {
			case <-arrived:
			case st := <-first:
				t.Fatalf("k1 did not reach the target: %d", st)
			}
			for i := range 5 { // k2 is new once and then a retry; k3 is new
				key := "k2"
				if i == 4 {
					key = "k3"
				}
				if st, out := send(key); st != http.StatusServiceUnavailable || out["error"] != "circuit_breaker_open" {
					t.Errorf("%s: %d %v", key, st, out)
				}
			}
			close(release)
			if st := <-first; st != http.StatusOK {
				t.Fatalf("k1: %d", st)
			}
			for _, key := range []string{"k2", "k3"} {
				if st, out := send(key); st != http.StatusOK {
					t.Fatalf("%s after the breaker closed: %d %v", key, st, out)
				}
			}
			// Three calls were sent, so the lease is used up now and not later.
			if st, out := send("k4"); st != http.StatusForbidden || out["error"] != "lease_denied" || taken.Load() != 3 {
				t.Fatalf("k4: %d %v, %d calls were sent", st, out, taken.Load())
			}
		})
	}
}

// TestApprovedRunKeepsItsResource: an approved run is checked against the
// resource it was admitted with: its lease fits, and it holds the same fence as
// any other call of the operation.
func TestApprovedRunKeepsItsResource(t *testing.T) {
	var s *Server
	var fenced atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := s.guards.Concurrency.Acquire(t.Context(), guard.LockKey("default", "effect:/charge"), "other", "other", 0, time.Minute)
		fenced.Store(err != nil)
	}))
	defer upstream.Close()
	s, call := leasedServer(t, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, Effect: "pivot",
		Reconcile: &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: upstream.URL + "/status"}}, "http:pay:post:/charge", "/charge")
	st, out := call("POST", "/proxy/pay/charge", "agent-test-token", "k1", `{"amount":5}`)
	if st != http.StatusAccepted {
		t.Fatalf("%d %v", st, out)
	}
	if st, out := call("POST", fmt.Sprintf("/v1/runs/%s/approve", out["run_id"]), "operator-test-token", "", ""); st != http.StatusOK {
		t.Fatalf("%d %v", st, out)
	}
	if !fenced.Load() {
		t.Fatal("the approved call did not hold the fence effect:/charge")
	}
}

// TestLeaseScopeIsWhatTheCallTouches: a lease for one customer does not pay
// another, whatever resource key the caller names. The key still names a lock.
func TestLeaseScopeIsWhatTheCallTouches(t *testing.T) {
	for name, route := range map[string]struct{ path, body, action string }{
		"rest": {"/proxy/pay/refund", `{"customer":"%s","n":%d}`, "http:pay:post:/refund"},
		"mcp":  {"/mcp/pay", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{"customer":"%s","n":%d}}}`, "mcp-http:pay:refund"},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int64
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
			}))
			defer upstream.Close()
			target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL}
			n := 0
			call := func(guards *config.GuardPolicy, l lease.Lease, customer, resourceKey string) (int64, string) {
				t.Helper()
				n++
				target.Guards = guards
				s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": target}}})
				ts := httptest.NewServer(s)
				defer ts.Close()
				l.AllowedActions, l.MaxCalls, l.ExpiresAt = []string{route.action}, 3, time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
				issued, err := s.leases.Issue(t.Context(), l)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(issued)
				req, _ := http.NewRequest("POST", ts.URL+route.path, strings.NewReader(fmt.Sprintf(route.body, customer, n)))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("Authorization", "Bearer agent-test-token")
				req.Header.Set("X-Seigo-Lease", string(raw))
				if resourceKey != "" {
					req.Header.Set("X-Seigo-Resource-Key", resourceKey)
				}
				before := hits.Load()
				resp, err := testintent.Do(ts.Client(), req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, _ := io.ReadAll(resp.Body)
				return hits.Load() - before, string(body)
			}
			field := lease.Lease{ResourcePrefix: "customer:42/"}
			caveat := lease.Lease{Caveats: []lease.Caveat{{Type: "resource_prefix", Value: "customer:42/"}}}
			byCustomer := &config.GuardPolicy{LeaseResource: "customer:{customer}/"}
			for _, c := range []struct {
				what          string
				guards        *config.GuardPolicy
				lease         lease.Lease
				customer, key string
				sent          int64
			}{
				{"a key that names the lease's customer", nil, field, "99", "customer:42/x", 0},
				{"the same with a caveat", nil, caveat, "99", "customer:42/x", 0},
				{"another customer", byCustomer, field, "99", "customer:42/x", 0},
				{"another customer, a caveat", byCustomer, caveat, "99", "customer:42/x", 0},
				{"a customer beneath by its name only", byCustomer, field, "42/x", "", 0},
				{"the lease's customer", byCustomer, field, "42", "", 1},
				{"the lease's customer, another lock", byCustomer, caveat, "42", "ledger", 1},
				{"a lease for everybody", byCustomer, lease.Lease{}, "99", "", 1},
			} {
				sent, body := call(c.guards, c.lease, c.customer, c.key)
				if sent != c.sent || c.sent == 0 && !strings.Contains(body, "lease_denied") {
					t.Errorf("%s: sent %d times: %s", c.what, sent, body)
				}
			}
		})
	}
}
