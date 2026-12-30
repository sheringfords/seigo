package server

// Capability leases, resource locks and gitfence scopes are per tenant. Every
// request goes through the real routes and authentication.

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/store"
)

func tenantCaller(t *testing.T, e *phaseCEnv) func(int, string, string, string, string, map[string]string) map[string]any {
	return func(want int, method, path, token, body string, hdr map[string]string) map[string]any {
		t.Helper()
		st, out := e.req(t, method, path, token, body, hdr)
		if st != want {
			t.Fatalf("%s %s as %s: %d %v, want %d", method, path, token, st, out, want)
		}
		return out
	}
}

// The amounts of a lease go through JSON and the header without being rounded.
func TestLeaseTotalsOverHTTP(t *testing.T) {
	e := openTenants(t)
	e.s.cfg.Targets["leased"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: e.s.cfg.Targets["gated"].BaseURL, Guards: &config.GuardPolicy{RequireLease: true}}
	must := tenantCaller(t, e)
	issue := func(want int, more string) string {
		t.Helper()
		raw, _ := json.Marshal(must(want, "POST", "/v1/leases", "globex-op", `{"allowed_actions":["http:leased:post:/pay"],"max_calls":9,"ttl_seconds":600`+more+`}`, nil))
		return string(raw)
	}
	pay := func(want int, lease, body string) {
		t.Helper()
		out := must(want, "POST", "/proxy/leased/pay", "globex-agent", body, map[string]string{
			"X-Seigo-Key": "k-" + newRunID(), "X-Seigo-Lease": base64.StdEncoding.EncodeToString([]byte(lease))})
		if want == 403 && out["error"] != "lease_denied" {
			t.Errorf("%s: %v", body, out)
		}
	}
	// 0.1 + 0.2 is 0.3, and a number is as good as a text.
	for _, total := range []string{`0.3`, `"0.30"`} {
		lease := issue(201, `,"max_total_amount":`+total+`,"currency":"usd","max_total_tokens":100`)
		if !strings.Contains(lease, `"max_total_amount":"0.3"`) || !strings.Contains(lease, `"currency":"USD"`) {
			t.Fatalf("%s", lease)
		}
		pay(200, lease, `{"amount":0.1,"currency":"USD","max_tokens":10}`)
		pay(403, lease, `{"amount":0.1,"currency":"EUR","max_tokens":10}`)
		pay(403, lease, `{"amount":0.1,"currency":"USD"}`)
		pay(403, lease, `{"amount":0.1,"currency":"USD","max_tokens":91}`)
		pay(403, lease, `{"amount":0.20000000000000001,"currency":"USD","max_tokens":10}`)
		pay(200, lease, `{"amount":"0.2","currency":"USD","max_tokens":10}`)
		pay(403, lease, `{"amount":0.01,"currency":"USD","max_tokens":10}`)
	}
	issue(400, `,"max_total_amount":5`)
	issue(400, `,"max_total_amount":5,"currency":"USDT"`)
}

func TestLeasesStayInsideTenant(t *testing.T) {
	e := openTenants(t)
	e.s.cfg.Targets["leased"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: e.s.cfg.Targets["gated"].BaseURL, Guards: &config.GuardPolicy{RequireLease: true}}
	must := tenantCaller(t, e)
	const spec = `"allowed_actions":["http:leased:post:/pay"],"max_calls":5,"ttl_seconds":600`
	issue := func(token, parent string) (string, string) {
		t.Helper()
		body := "{" + spec + "}"
		if parent != "" {
			body = `{"parent_lease":` + parent + "," + strings.Replace(spec, `"max_calls":5,"ttl_seconds":600`, `"max_calls":1,"ttl_seconds":60`, 1) + "}"
		}
		out := must(201, "POST", "/v1/leases", token, body, nil)
		raw, _ := json.Marshal(out)
		return out["id"].(string), string(raw)
	}
	pay := func(want int, token, lease string) map[string]any {
		t.Helper()
		key := "k-" + newRunID()
		return must(want, "POST", "/proxy/leased/pay", token, `{"n":"`+key+`"}`, map[string]string{
			"X-Seigo-Key": key, "X-Seigo-Lease": base64.StdEncoding.EncodeToString([]byte(lease))})
	}
	id, globex := issue("globex-op", "")
	if !strings.HasPrefix(id, "tenant/globex/lease_") {
		t.Fatalf("lease ID %q", id)
	}
	revoke := func(id string) string { return "/v1/leases/" + url.PathEscape(id) + "/revoke" }
	bare := strings.TrimPrefix(id, "tenant/globex/")

	// Another tenant can neither spend, attenuate nor revoke it.
	if out := pay(403, "acme-agent", globex); out["error"] != "lease_denied" {
		t.Fatalf("%v", out)
	}
	must(403, "POST", "/v1/leases", "acme-op", `{"parent_lease":`+globex+`,`+spec+`}`, nil)
	must(403, "POST", revoke(id), "acme-op", "", nil)
	must(200, "POST", revoke(bare), "acme-op", "", nil) // names a lease of acme's own namespace
	pay(200, "globex-agent", globex)

	// A child belongs to its parent's tenant, also when a global operator
	// makes it.
	child, childRaw := issue("root-op", globex)
	if !strings.HasPrefix(child, "tenant/globex/lease_") {
		t.Fatalf("child ID %q", child)
	}
	pay(200, "globex-agent", childRaw)

	// Its own operator revokes it by the bare ID.
	must(200, "POST", revoke(bare), "globex-op", "", nil)
	if out := pay(403, "globex-agent", globex); out["error"] != "lease_denied" {
		t.Fatalf("%v", out)
	}
	// A global operator revokes in any tenant.
	id2, raw2 := issue("globex-op", "")
	must(200, "POST", revoke(id2), "root-op", "", nil)
	pay(403, "globex-agent", raw2)

	// The default tenant keeps bare IDs.
	if id, _ := issue("root-op", ""); !strings.HasPrefix(id, "lease_") {
		t.Fatalf("default tenant lease ID %q", id)
	}
}

func TestResourceLocksStayInsideTenant(t *testing.T) {
	e := openTenants(t)
	e.s.cfg.Targets["plain"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: e.s.cfg.Targets["gated"].BaseURL}
	must := tenantCaller(t, e)
	call := func(want int, token, resource string, more ...string) map[string]any {
		t.Helper()
		hdr := map[string]string{"X-Seigo-Key": newRunID(), "X-Seigo-Resource-Key": resource}
		for i := 0; i+1 < len(more); i += 2 {
			hdr[more[i]] = more[i+1]
		}
		return must(want, "POST", "/proxy/plain/pay", token, `{}`, hdr)
	}
	version := func(token, key string) any {
		t.Helper()
		return must(200, "GET", "/v1/concurrency/"+url.PathEscape(key), token, "", nil)["version"]
	}

	// globex holds order-1. acme works on its own order-1; globex waits.
	held, err := e.s.concurrency.Acquire(t.Context(), guard.LockKey("globex", "order-1"), "other-run", "globex-worker", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	call(200, "acme-agent", "order-1")
	call(200, "acme-agent", "tenant/acme/order-1") // the full name of the same resource
	if out := call(409, "globex-agent", "order-1"); out["error"] != "resource_conflict" {
		t.Fatalf("%v", out)
	}
	if a, g := version("acme-op", "order-1"), version("globex-op", "order-1"); a != 2.0 || g != 0.0 {
		t.Fatalf("versions acme=%v globex=%v", a, g)
	}
	if err := e.s.concurrency.ValidateFence(t.Context(), held); err != nil {
		t.Fatalf("globex lost its lock: %v", err)
	}

	// No name reaches another tenant's lock or one of the server's own.
	for _, key := range []string{"tenant/globex/order-1", "tenant/", "tenant/acme/gitfence/edit/repo:x", "gitfence/edit/repo:x", "server/checkpoint/s"} {
		call(400, "acme-agent", key)
		must(403, "GET", "/v1/concurrency/"+url.PathEscape(key), "acme-op", "", nil)
	}
	if v := version("root-op", "tenant/acme/order-1"); v != 2.0 {
		t.Fatalf("global operator reads %v", v)
	}
	if err := e.s.concurrency.Abort(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	call(200, "globex-agent", "order-1", "X-Seigo-Expected-Version", "0")
}

// A run that waited for approval takes the lock of its own tenant.
func TestApprovedRunLocksItsTenant(t *testing.T) {
	e := openTenants(t)
	must := tenantCaller(t, e)
	must(202, "POST", "/proxy/gated/pay", "globex-agent", `{}`, map[string]string{"X-Seigo-Resource-Key": "order-1"})
	run := e.only(t, "globex")
	held, err := e.s.concurrency.Acquire(t.Context(), guard.LockKey("globex", "order-1"), "other-run", "x", 0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	must(409, "POST", "/v1/runs/"+run.ID+"/approve", "globex-op", `{}`, nil)
	if err := e.s.concurrency.Abort(t.Context(), held); err != nil {
		t.Fatal(err)
	}
	if held, err = e.s.concurrency.Acquire(t.Context(), "order-1", "other-run", "x", 0, time.Minute); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.s.concurrency.Abort(t.Context(), held) }()
	must(200, "POST", "/v1/runs/"+run.ID+"/approve", "globex-op", `{}`, nil)
	if r := e.only(t, "globex"); r.State != store.StateReported {
		t.Fatalf("run %s", r.State)
	}
}

func TestGitFenceStaysInsideTenant(t *testing.T) {
	e := openTenants(t)
	e.s.cfg.Targets["plain"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: e.s.cfg.Targets["gated"].BaseURL}
	must := tenantCaller(t, e)
	const whole = `{"scopes":["repo:app"],"run_id":"edit"}`
	globex, _ := must(201, "POST", "/v1/gitfence/acquire", "globex-agent", whole, nil)["lease_id"].(string)
	acme, _ := must(201, "POST", "/v1/gitfence/acquire", "acme-agent", whole, nil)["lease_id"].(string)
	inside := `{"scopes":["repo:app/pkg:api"],"run_id":"e2"}`
	must(409, "POST", "/v1/gitfence/acquire", "globex-op", inside, nil) // inside a tenant they still conflict
	must(201, "POST", "/v1/gitfence/acquire", "root-op", inside, nil)   // the default tenant is a third namespace

	// Another tenant neither releases the lease nor writes under it, not even
	// a principal that moved between tenants.
	release := `{"lease_id":"` + globex + `"}`
	must(403, "POST", "/v1/gitfence/release", "acme-op", release, nil)
	under := map[string]string{"X-Seigo-Git-Intent": "repo:app/pkg:api", "X-Seigo-Git-Lease-Id": globex}
	must(403, "POST", "/proxy/plain/pay", "acme-agent", `{}`, under)
	e.s.auth.PrincipalTenants["globex-worker"] = "acme"
	must(403, "POST", "/v1/gitfence/release", "globex-agent", release, nil)
	must(403, "POST", "/proxy/plain/pay", "globex-agent", `{}`, under)
	e.s.auth.PrincipalTenants["globex-worker"] = "globex"
	must(200, "POST", "/proxy/plain/pay", "globex-agent", `{}`, under)

	// Releasing acme's lease leaves globex's in force, and the other way round.
	must(204, "POST", "/v1/gitfence/release", "acme-agent", `{"lease_id":"`+acme+`"}`, nil)
	must(409, "POST", "/v1/gitfence/acquire", "globex-op", inside, nil)
	must(204, "POST", "/v1/gitfence/release", "globex-agent", release, nil)
	must(201, "POST", "/v1/gitfence/acquire", "globex-op", inside, nil)
}
