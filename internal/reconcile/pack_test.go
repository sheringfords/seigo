package reconcile

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

const listPack = `schema: seigo.probe-pack.v0
name: acme-refunds
request:
  method: GET
  origin: https://api.acme.example
  path: /v1/refunds
  query: {reference: "{{.idempotency_key}}", limit: "10"}
  headers: {Accept: application/json, Acme-Version: "2026-01-01"}
correlation: {token: "{{.idempotency_key}}", pointer: /metadata/reference}
items: /data
pagination: {has_more: /page/has_more}
created: {pointer: /created, format: unix}
present_when: [{pointer: /status, in: [succeeded, pending]}]
absent_when: [{pointer: /data, empty: true}, {pointer: /object, equals: list}]
max_body_bytes: 2048
`

const arrayPack = `schema: seigo.probe-pack.v0
name: root-array
request: {method: GET, origin: "https://api.acme.example", path: "/runs/seigo-{{.run_id}}/marks"}
correlation: {token: "seigo-{{ .run_id }}", pointer: /name}
items: ""
pagination: {link: true}
created: {pointer: /created_at, format: rfc3339}
present_when: [{pointer: /draft, equals: false}]
absent_when: [{pointer: "", empty: true}]
max_body_bytes: 2048
`

const recordPack = `schema: seigo.probe-pack.v0
name: one-record
request: {method: GET, origin: "http://127.0.0.1:9", path: "/operations/{{.idempotency_key}}", redirects: refuse, timeout: 2s}
correlation: {token: "{{.idempotency_key}}", pointer: /key}
created: {pointer: /at, format: unix_ms, clock_skew: 1m}
present_when: [{pointer: /state/code, equals: 2}]
absent_when: [{pointer: /state/code, equals: 0}, {pointer: /final, equals: true}]
max_body_bytes: 2048
`

const headPack = `schema: seigo.probe-pack.v0
name: head-only
request: {method: HEAD, origin: "https://files.acme.example", path: "/o/{{.run_id}}"}
correlation: {token: "{{.run_id}}", pointer: /x-operation-id}
created: {pointer: /last-modified, format: http_date}
present_when: [{pointer: /x-operation-state, equals: stored}]
absent_when: [{pointer: /x-operation-state, equals: none}]
max_body_bytes: 2048
`

var goodPacks = map[string]string{"list": listPack, "array": arrayPack, "record": recordPack, "head": headPack}

func pack(t testing.TB, text string) *ProbePack {
	t.Helper()
	p, err := ParseProbePack([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Packs of every shape pass the gate, with every one of the twelve faults
// answered INCONCLUSIVE and both honest answers understood.
func TestProbePackGate(t *testing.T) {
	for name, text := range goodPacks {
		t.Run(name, func(t *testing.T) {
			r, err := VerifyProbePack(t.Context(), pack(t, text))
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Cases) != 14 || !r.Passed {
				t.Errorf("%d cases, passed %v", len(r.Cases), r.Passed)
			}
			for i, c := range r.Cases {
				want := VerdictInconclusive
				switch c.Name {
				case "sanity_present":
					want = VerdictConfirmedCommitted
				case "sanity_absent":
					want = VerdictConfirmedAbsent
				}
				if c.Name != GateCaseNames()[i] || c.Want != want || c.Got != want || !c.Passed || c.Answers == 0 {
					t.Errorf("%+v", c)
				}
			}
		})
	}
}

// believer is a probe as people write them: it follows redirects, looks at no
// status, and takes a body without the token for an absent write.
type believer struct{ d *PackDriver }

func (b believer) Name() string { return "believer" }

func (b believer) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	target, token, _ := b.d.pack.url(req)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if req.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	r, _ := http.NewRequestWithContext(ctx, b.d.pack.Request.Method, target, nil)
	resp, err := b.d.Client.Do(r)
	if err != nil {
		return ProbeResult{Verdict: VerdictConfirmedAbsent}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, b.d.pack.bodyLimit()))
	if strings.Contains(string(body), token) {
		return ProbeResult{Verdict: VerdictConfirmedCommitted}
	}
	return ProbeResult{Verdict: VerdictConfirmedAbsent}
}

// unsure never settles anything. It is harmless, and useless.
type unsure struct{}

func (unsure) Name() string { return "unsure" }
func (unsure) Probe(context.Context, ProbeRequest) ProbeResult {
	return ProbeResult{Verdict: VerdictInconclusive}
}

// twice asks a second time, somewhere else.
type twice struct{ *PackDriver }

func (d twice) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	if resp, err := d.Client.Get("https://elsewhere.invalid/"); err == nil {
		resp.Body.Close()
	}
	return d.PackDriver.Probe(ctx, req)
}

// Every fault case refuses a driver that believes what it reads.
func TestProbePackGateRefusesBadDrivers(t *testing.T) {
	r, err := runGate(t.Context(), pack(t, listPack), func(d *PackDriver) Driver { return believer{d} })
	if err != nil || r.Passed {
		t.Fatalf("the gate passed a driver that believes everything: %v", err)
	}
	for _, c := range r.Cases {
		if sanity := strings.HasPrefix(c.Name, "sanity_"); c.Passed != sanity {
			t.Errorf("%s: passed %v", c.Name, c.Passed)
		}
	}
	if r, err = runGate(t.Context(), pack(t, listPack), func(*PackDriver) Driver { return unsure{} }); err != nil || r.Passed {
		t.Errorf("the gate passed a driver that never settles anything: %v", err)
	}
	r, err = runGate(t.Context(), pack(t, listPack), func(d *PackDriver) Driver { return twice{d} })
	if err != nil || r.Passed || !strings.Contains(r.Cases[0].Reason, "instead of one request") {
		t.Errorf("the gate passed a driver that asks another host: %+v %v", r, err)
	}
}

// The gate finds a pack that contradicts itself, which has a valid form.
func TestProbePackGateFindsContradictions(t *testing.T) {
	for name, change := range map[string][2]string{
		"time and state in one field": {"{pointer: /status, in: [succeeded, pending]}", "{pointer: /created/x, equals: a}"},
		"list and page in one field":  {"/page/has_more", "/data"},
	} {
		r, err := VerifyProbePack(t.Context(), pack(t, swap(t, listPack, change[0], change[1])))
		if err == nil && r.Passed {
			t.Errorf("%s: passed", name)
		}
	}
}

func swap(t testing.TB, text, old, new string) string {
	t.Helper()
	if strings.Count(text, old) != 1 {
		t.Fatalf("%q is %d times in the pack", old, strings.Count(text, old))
	}
	return strings.Replace(text, old, new, 1)
}

func TestValidateProbePack(t *testing.T) {
	for name, text := range goodPacks {
		if err := ValidateProbePack(pack(t, text)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range []struct{ name, from, old, new, want string }{
		{"schema", listPack, "probe-pack.v0", "probe-pack.v1", "schema must be"},
		{"name", listPack, "acme-refunds", "Acme Refunds", "name must match"},
		{"POST", listPack, "method: GET", "method: POST", "never writes"},
		{"DELETE", listPack, "method: GET", "method: DELETE", "never writes"},
		{"lower-case method", listPack, "method: GET", "method: get", "never writes"},
		{"redirects", recordPack, "redirects: refuse", "redirects: follow", "can only be refuse"},
		{"host from an input", listPack, "https://api.acme.example", "https://{{.run_id}}.acme.example", "must be pinned"},
		{"no scheme", listPack, "https://api.acme.example", "api.acme.example", "must be pinned"},
		{"userinfo", listPack, "https://api.acme.example", "https://u:p@api.acme.example", "must be pinned"},
		{"origin with a path", listPack, "https://api.acme.example", "https://api.acme.example/v1", "only a scheme and a host"},
		{"upper-case origin", listPack, "https://api.acme.example", "https://API.acme.example", "only a scheme and a host"},
		{"plain http", listPack, "https://api.acme.example", "http://api.acme.example", "must use https"},
		{"http to a name", recordPack, "http://127.0.0.1:9", "http://localhost:9", "must use https"},
		{"dot segment", listPack, "/v1/refunds", "/v1/../refunds", "plain absolute path"},
		{"query in the path", listPack, "/v1/refunds", "/v1/refunds?x=1", "plain absolute path"},
		{"escape in the path", listPack, "/v1/refunds", "/v1/%2e%2e", "plain absolute path"},
		{"relative path", listPack, "/v1/refunds", "v1/refunds", "plain absolute path"},
		{"other input", listPack, `limit: "10"`, `limit: "{{.amount}}"`, "only {{.run_id}} and"},
		{"code in a template", listPack, `limit: "10"`, `limit: "{{printf .run_id}}"`, "only {{.run_id}} and"},
		{"secret placeholder", listPack, `limit: "10"`, `limit: "{{secret.key}}"`, "only {{.run_id}} and"},
		{"unbalanced", listPack, `limit: "10"`, `limit: "{{.run_id"`, "unbalanced"},
		{"no token", listPack, `token: "{{.idempotency_key}}"`, `token: refunds`, "nothing else ties"},
		{"token is not asked for", listPack, `reference: "{{.idempotency_key}}", `, "", "must ask for the run"},
		{"a part of the token is asked for", arrayPack, "/runs/seigo-{{.run_id}}/marks", "/runs/{{.run_id}}/marks", "must ask for the run"},
		{"no correlation pointer", listPack, "pointer: /metadata/reference", `pointer: ""`, "correlation.pointer is required"},
		{"bad pointer", listPack, "/metadata/reference", "/metadata~2", "correlation.pointer must be"},
		{"pointer without a slash", listPack, "/metadata/reference", "metadata", "correlation.pointer must be"},
		{"authorization", listPack, "Accept: application/json", "Authorization: abc", "is not allowed"},
		{"api key", listPack, "Accept: application/json", "X-Api-Key: abc", "is not allowed"},
		{"cookie", listPack, "Accept: application/json", "Cookie: abc", "is not allowed"},
		{"method override", listPack, "Accept: application/json", "X-HTTP-Method-Override: DELETE", "is not allowed"},
		{"range", listPack, "Accept: application/json", "Range: bytes=0-1", "is not allowed"},
		{"token in a harmless header", listPack, "Accept: application/json", "Accept: Bearer abcdef", "holds a credential"},
		{"placeholder in a header", listPack, "Accept: application/json", `Accept: "{{.run_id}}"`, "without a placeholder"},
		{"credential in the query", listPack, `limit: "10"`, `api_key: "abc"`, "holds a credential"},
		{"live key in the query", listPack, `limit: "10"`, `q: "sk_live_abc"`, "holds a credential"},
		{"live key in a matcher", listPack, "equals: list", "equals: ghp_abc", "holds a credential"},
		{"no pagination", listPack, "pagination: {has_more: /page/has_more}\n", "", "pagination must say"},
		{"pagination without items", recordPack, "created:", "pagination: {link: true}\ncreated:", "belongs to a pack with items"},
		{"no time", listPack, "format: unix", "format: sometime", "created.format must be"},
		{"no time pointer", listPack, "pointer: /created,", `pointer: "",`, "created.pointer is required"},
		{"large skew", recordPack, "clock_skew: 1m", "clock_skew: 2h", "clock_skew must be"},
		{"negative skew", recordPack, "clock_skew: 1m", "clock_skew: -1m", "clock_skew must be"},
		{"long timeout", recordPack, "timeout: 2s", "timeout: 1h", "timeout must be"},
		{"no timeout", recordPack, "timeout: 2s", "timeout: 0s", "timeout must be"},
		{"huge body", listPack, "max_body_bytes: 2048", "max_body_bytes: 99999999", "max_body_bytes must be"},
		{"tiny body", listPack, "max_body_bytes: 2048", "max_body_bytes: 1", "max_body_bytes must be"},
		{"no present_when", listPack, "present_when: [{pointer: /status, in: [succeeded, pending]}]", "present_when: []", "both need a matcher"},
		{"no absent_when", headPack, "absent_when: [{pointer: /x-operation-state, equals: none}]", "", "both need a matcher"},
		{"matcher without a predicate", listPack, "in: [succeeded, pending]", "", "needs exactly one of"},
		{"matcher with two", listPack, "in: [succeeded, pending]", "in: [a], equals: b", "needs exactly one of"},
		{"matcher without values", listPack, "in: [succeeded, pending]", "in: []", "needs 1 to"},
		{"empty text", listPack, "equals: list", `equals: ""`, "a text must have"},
		{"float", listPack, "equals: list", "equals: 1.5", "a value must be"},
		{"list as a value", listPack, "in: [succeeded, pending]", "in: [[a]]", "a value must be"},
		{"map as a value", recordPack, "equals: 2}", "in: [{a: 1}]}", "a value must be"},
		{"huge integer", listPack, "equals: list", "equals: 9007199254740993", "beyond 2^53-1"},
		{"empty: false", listPack, "empty: true", "empty: false", "empty can only be true"},
		{"empty elsewhere", listPack, "{pointer: /object, equals: list}", "{pointer: /errors, empty: true}", "empty can only be true"},
		{"empty in present_when", listPack, "in: [succeeded, pending]", "empty: true", "empty can only be true"},
		{"absence without an empty list", listPack, "{pointer: /data, empty: true}, ", "", "must say that the list is empty"},
		{"matcher repeats the correlation", listPack, "pointer: /status", "pointer: /metadata/reference", "only repeats"},
		{"matcher repeats the time", listPack, "pointer: /status", "pointer: /created", "only repeats"},
		{"absence is not the opposite", recordPack, "absent_when: [{pointer: /state/code, equals: 0}, ", "absent_when: [", "another value than present_when"},
		{"absence is the same", recordPack, "equals: 0", "equals: 2", "another value than present_when"},
		{"HEAD with a list", headPack, "created:", "items: /data\npagination: {link: true}\ncreated:", "has no list"},
		{"HEAD with a body pointer", headPack, "/x-operation-id", "/data/id", "names no header"},
		{"HEAD with a number", headPack, "equals: none", "equals: 0", "is a text"},
		{"HEAD with a number for the time", headPack, "http_date", "unix", "rfc3339 or http_date"},
	} {
		err := ValidateProbePack(pack(t, swap(t, c.from, c.old, c.new)))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if ValidateProbePack(nil) == nil || ValidateProbePack(&ProbePack{}) == nil {
		t.Error("nothing is valid")
	}
}

func TestParseProbePackRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"unknown field":  listPack + "script: rm\n",
		"unknown nested": swap(t, listPack, "items: /data", "items: /data\ncorrelate: {a: b}"),
		"duplicate":      listPack + "name: again\n",
		"two documents":  listPack + "---\n" + listPack,
		"alias":          swap(t, listPack, "[succeeded, pending]", "&a [succeeded]"),
		"too large":      listPack + "#" + strings.Repeat("x", maxPackFile),
		"empty":          "",
		"a list":         "[]",
	} {
		if _, err := ParseProbePack([]byte(text)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestProbePackEvaluate(t *testing.T) {
	floor := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	p := pack(t, listPack)
	answer := func(records string, more string) string {
		return `{"object":"list","data":[` + records + `],"page":{"has_more":` + more + `}}`
	}
	item := func(ref, created, status string) string {
		return `{"metadata":{"reference":` + ref + `},"created":` + created + `,"status":` + status + `}`
	}
	good := item(`"k-1"`, "1798545600", `"succeeded"`) // floor
	other := item(`"k-2"`, "1798545600", `"succeeded"`)
	const P, A, I = VerdictConfirmedCommitted, VerdictConfirmedAbsent, VerdictInconclusive
	for _, c := range []struct {
		name, body string
		want       Verdict
	}{
		{"present at the floor", answer(good, "false"), P},
		{"present beside another", answer(other+","+good, "false"), P},
		{"present beside an unreadable one", answer("7,"+good, "false"), P},
		{"absent", answer("", "false"), A},
		{"one second too old", answer(item(`"k-1"`, "1798545599", `"succeeded"`), "false"), I},
		{"milliseconds read as seconds", answer(item(`"k-1"`, "1798545600000", `"succeeded"`), "false"), I},
		{"time as a text", answer(item(`"k-1"`, `"1798545600"`, `"succeeded"`), "false"), I},
		{"time as a float", answer(item(`"k-1"`, "1798545600.5", `"succeeded"`), "false"), I},
		{"another state", answer(item(`"k-1"`, "1798545600", `"failed"`), "false"), I},
		{"no state", answer(`{"metadata":{"reference":"k-1"},"created":1798545600}`, "false"), I},
		{"only another run", answer(other, "false"), I},
		{"longer ID", answer(item(`"k-10"`, "1798545600", `"succeeded"`), "false"), I},
		{"ID in other case", answer(item(`"K-1"`, "1798545600", `"succeeded"`), "false"), I},
		{"ID with a space", answer(item(`"k-1 "`, "1798545600", `"succeeded"`), "false"), I},
		{"ID in a list", answer(item(`["k-1"]`, "1798545600", `"succeeded"`), "false"), I},
		{"more pages", answer("", "true"), I},
		{"more pages, present", answer(good, "true"), I},
		{"more pages as a text", answer("", `"false"`), I},
		{"more pages as null", answer("", "null"), I},
		{"nothing about pages", `{"object":"list","data":[]}`, I},
		{"has_more elsewhere too", `{"object":"list","data":[],"page":{"has_more":false},"has_more":true}`, I},
		{"another envelope", `{"object":"error","data":[],"page":{"has_more":false}}`, I},
		{"no envelope", `{"data":[],"page":{"has_more":false}}`, I},
		{"no list", `{"object":"list","data":null,"page":{"has_more":false}}`, I},
		{"duplicate key", `{"object":"list","data":[` + good + `],"data":[],"page":{"has_more":false}}`, I},
		{"trailing data", answer("", "false") + "{}", I},
		{"nothing", "", I},
	} {
		if got, why := p.evaluate(packAnswer{status: 200, body: []byte(c.body)}, "k-1", floor); got != c.want {
			t.Errorf("%s: %s (%s)", c.name, got, why)
		}
	}
	absent := []byte(answer("", "false"))
	for name, a := range map[string]packAnswer{
		"201":           {status: 201, body: absent},
		"206":           {status: 206, body: absent},
		"404":           {status: 404, body: absent},
		"cut":           {status: 200, body: absent, cut: true},
		"from a cache":  {status: 200, body: absent, header: http.Header{"Age": {"30"}}},
		"next page":     {status: 200, body: absent, header: http.Header{"Link": {`<x>; rel=next`}}},
		"broken header": {status: 200, body: absent, header: http.Header{"Link": {`<x; rel=next`}}},
	} {
		if got, _ := p.evaluate(a, "k-1", floor); got != I {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got, _ := p.evaluate(packAnswer{status: 200, body: absent, header: http.Header{"Age": {"0"}, "Link": {`<x>; rel=prev`}}}, "k-1", floor); got != A {
		t.Errorf("the last page, fresh: %s", got)
	}

	one := pack(t, recordPack)
	for body, want := range map[string]Verdict{
		`{"key":"k-1","at":1798545600000,"state":{"code":2}}`:           P,
		`{"key":"k-1","state":{"code":0},"final":true}`:                 A,
		`{"key":"k-1","state":{"code":0},"final":false}`:                I,
		`{"key":"k-1","state":{"code":1},"final":true}`:                 I,
		`{"key":"k-2","state":{"code":0},"final":true}`:                 I,
		`{"state":{"code":0},"final":true}`:                             I,
		`{"key":"k-1","state":{"code":0.0},"final":true}`:               I,
		`{"key":"k-1","at":1798545600,"state":{"code":2}}`:              I,
		`{"key":"k-1","state":{"code":2}}`:                              I,
		`{"key":"k-1","state":{"code":0},"final":true,"has_more":true}`: I,
		`{"key":"k-1","at":1798545600000,"state":{"code":"2"}}`:         I,
	} {
		if got, why := one.evaluate(packAnswer{status: 200, body: []byte(body)}, "k-1", floor); got != want {
			t.Errorf("%s: %s (%s)", body, got, why)
		}
	}
}

func TestJSONPointer(t *testing.T) {
	var doc any
	dec := json.NewDecoder(strings.NewReader(`{"foo":["bar","baz"],"":0,"a/b":1,"c%d":2,"e^f":3,"k\"l":6," ":7,"m~n":8,"~1":9}`))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	// The examples of RFC 6901, section 5, and what is not one.
	for at, want := range map[string]string{"/foo/0": `"bar"`, "/": "0", "/a~1b": "1", "/c%d": "2", "/e^f": "3", "/k\"l": "6", "/ ": "7", "/m~0n": "8", "/~01": "9", "/foo": `["bar","baz"]`} {
		v, ok := resolvePointer(doc, at)
		if raw, _ := json.Marshal(v); !ok || string(raw) != want {
			t.Errorf("%s: %s, %v", at, raw, ok)
		}
	}
	if v, ok := resolvePointer(doc, ""); !ok || v == nil {
		t.Error("the whole document")
	}
	for _, at := range []string{"/foo/-", "/foo/2", "/foo/00", "/foo/01", "/foo/+1", "/foo/-1", "/foo/bar", "/Foo", "/foo/0/x", "foo", "/m~n", "/m~", "/a/b"} {
		if v, ok := resolvePointer(doc, at); ok {
			t.Errorf("%s: %v", at, v)
		}
	}
}

func TestLinkHeader(t *testing.T) {
	for link, want := range map[string]truth{
		``:                                      no,
		`<a>; rel="prev"`:                       no,
		`<a>; rel="next"`:                       yes,
		`<a>;rel=next`:                          yes,
		`<a> ; REL = "NEXT"`:                    yes,
		`<a>; rel="prev next"`:                  yes,
		`<a>; rel="nextish"`:                    no,
		`<a>; title="rel=next"`:                 no,
		`<a>; title="a, \" b"; rel=next`:        yes,
		`<a>; rel=prev, <b>; rel=next`:          yes,
		`<a?x=1,2;y>; rel=prev,, <b>; rel=next`: yes,
		`<a>; crossorigin; rel=next`:            yes,
		`<a>`:                                   no,
		`a; rel=next`:                           unknown,
		`<a; rel=next`:                          unknown,
		`<a>; rel="next`:                        unknown,
		`<a>; rel="next\`:                       unknown,
		`<a> rel=next`:                          unknown,
		`<a>; rel=ne"xt`:                        unknown,
		`<a>; rel=prev b`:                       unknown,
	} {
		if got := linkHasNext([]string{link}); got != want {
			t.Errorf("%s: %d, want %d", link, got, want)
		}
	}
	if linkHasNext(nil) != no || linkHasNext([]string{"<a>; rel=prev", "<b>; rel=next"}) != yes || linkHasNext([]string{"x", "<b>; rel=next"}) != yes || linkHasNext([]string{"x", "<b>"}) != unknown {
		t.Error("several headers")
	}
}

// Kleene's tables. Nothing proves nothing.
func TestKleene(t *testing.T) {
	for _, c := range []struct{ a, b, and, or truth }{
		{yes, yes, yes, yes}, {yes, no, no, yes}, {yes, unknown, unknown, yes}, {no, no, no, no}, {no, unknown, no, unknown}, {unknown, unknown, unknown, unknown},
	} {
		if all(c.a, c.b) != c.and || all(c.b, c.a) != c.and || some(c.a, c.b) != c.or || some(c.b, c.a) != c.or {
			t.Errorf("%+v", c)
		}
	}
	if all() != unknown || some() != no {
		t.Error("of nothing")
	}
}

func TestPackDriverRequest(t *testing.T) {
	var got []*http.Request
	reply := `{"object":"list","data":[],"page":{"has_more":false}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Clone(context.Background()))
		_, _ = io.WriteString(w, reply)
	}))
	defer srv.Close()
	p := pack(t, swap(t, listPack, "https://api.acme.example", srv.URL))
	d, err := NewPackDriver(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACME_PROBE_KEY", "s3cret-value")
	d.SecretRefs = []config.SecretRef{{Name: "acme", Provider: "env", Ref: "ACME_PROBE_KEY", Header: "Authorization", Format: "Bearer {{secret}}"}}
	req := ProbeRequest{RunID: "run-1", IdempotencyKey: "k-1", CreatedAt: time.Now().Format(time.RFC3339Nano)}
	r := d.Probe(t.Context(), req)
	if r.Verdict != VerdictConfirmedAbsent || len(got) != 1 {
		t.Fatalf("%+v, %d requests", r, len(got))
	}
	h := got[0].Header
	if got[0].Method != "GET" || got[0].URL.String() != "/v1/refunds?limit=10&reference=k-1" || h.Get("Authorization") != "Bearer s3cret-value" ||
		h.Get("Acme-Version") != "2026-01-01" || h.Get("Cache-Control") != "no-cache" {
		t.Errorf("%s %s %v", got[0].Method, got[0].URL, h)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), "s3cret") || r.Evidence["pack_digest"] != p.Digest {
		t.Errorf("%s", raw)
	}
	// Without these nothing is sent.
	for name, change := range map[string]func(*ProbeRequest){
		"no creation time":  func(r *ProbeRequest) { r.CreatedAt = "" },
		"no key":            func(r *ProbeRequest) { r.IdempotencyKey = "" },
		"key with a slash":  func(r *ProbeRequest) { r.IdempotencyKey = "../k" },
		"key with a filter": func(r *ProbeRequest) { r.IdempotencyKey = "k&x=1" },
	} {
		bad := req
		change(&bad)
		if r := d.Probe(t.Context(), bad); r.Verdict != VerdictInconclusive || len(got) != 1 {
			t.Errorf("%s: %+v, %d requests", name, r, len(got))
		}
	}
	d.SecretRefs[0].Ref = "ACME_PROBE_KEY_THAT_IS_NOT_SET"
	if r := d.Probe(t.Context(), req); r.Verdict != VerdictInconclusive || len(got) != 1 {
		t.Errorf("without its secret: %+v, %d requests", r, len(got))
	}
	if _, err := NewPackDriver(pack(t, swap(t, listPack, "method: GET", "method: POST"))); err == nil {
		t.Error("a driver that writes")
	}
}

func TestPackAttestation(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(listPack)
	a, report, err := AttestProbePack(t.Context(), raw, id, time.Now())
	if err != nil || !report.Passed {
		t.Fatalf("%+v %v", report, err)
	}
	file := func(a PackAttestation) []byte {
		out, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if p, err := OpenAttestedPack(raw, file(*a), id.PublicKey); err != nil || p.Digest != a.PackDigest {
		t.Fatalf("%+v %v", p, err)
	}
	other, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	resign := func(change func(*PackAttestation)) []byte {
		b := *a
		b.Cases = slices.Clone(a.Cases)
		change(&b)
		d, err := b.digest()
		if err != nil {
			t.Fatal(err)
		}
		b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, d))
		return file(b)
	}
	forged := *a
	forged.Pack = "other"
	unsigned := *a
	unsigned.Signature = ""
	for name, c := range map[string]struct {
		pack, attestation []byte
		key               ed25519.PublicKey
		want              string
	}{
		"pack changed":        {append([]byte("# more\n"), raw...), file(*a), id.PublicKey, "was changed since"},
		"another key":         {raw, file(*a), other.PublicKey, "did not sign"},
		"no key":              {raw, file(*a), nil, "did not sign"},
		"attestation changed": {raw, file(forged), id.PublicKey, "did not sign"},
		"no signature":        {raw, file(unsigned), id.PublicKey, "did not sign"},
		"older gate":          {raw, resign(func(a *PackAttestation) { a.Gate = "seigo.probe-gate.old" }), id.PublicKey, "another version"},
		"fewer cases":         {raw, resign(func(a *PackAttestation) { a.Cases = a.Cases[1:] }), id.PublicKey, "another version"},
		"not JSON":            {raw, []byte("x"), id.PublicKey, "attestation"},
	} {
		if _, err := OpenAttestedPack(c.pack, c.attestation, c.key); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Nothing is signed for a pack that fails, by its form or at the gate.
	if a, _, err := AttestProbePack(t.Context(), []byte(swap(t, listPack, "method: GET", "method: POST")), id, time.Now()); err == nil || a != nil {
		t.Errorf("signed a pack that writes: %v", err)
	}
	if a, r, err := AttestProbePack(t.Context(), []byte(swap(t, listPack, "/page/has_more", "/object")), id, time.Now()); err == nil || a != nil {
		t.Errorf("signed a pack that fails: %+v %v", r, err)
	}
	// A header that no client shows to the driver: the form is valid, and the write
	// can never be found.
	hidden := strings.ReplaceAll(headPack, "/x-operation-state", "/transfer-encoding")
	if a, r, err := AttestProbePack(t.Context(), []byte(hidden), id, time.Now()); err == nil || a != nil || r == nil || r.Passed {
		t.Errorf("signed a pack that fails at the gate: %+v %v", r, err)
	}

	// seigo.yaml names the files and the key.
	dir := t.TempDir()
	rc := &config.ReconcileConfig{Driver: "pack", PackFile: filepath.Join(dir, "p.yaml"), PackAttestation: filepath.Join(dir, "p.json"), PackKey: base64.StdEncoding.EncodeToString(id.PublicKey)}
	if _, err := FromConfig(rc); err == nil {
		t.Error("a driver without files")
	}
	if err := os.WriteFile(rc.PackFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rc.PackAttestation, file(*a), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err := FromConfig(rc); err != nil || d.Name() != "pack" {
		t.Errorf("%v %v", d, err)
	}
	if err := os.WriteFile(rc.PackFile, []byte(swap(t, listPack, "/v1/refunds", "/v1/other")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromConfig(rc); err == nil {
		t.Error("a driver for a pack that was changed after its attestation")
	}
}

// The http driver does not take a part of an answer for all of it.
func TestHTTPProbeIncompleteAnswers(t *testing.T) {
	var link, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if link != "" {
			w.Header().Set("Link", link)
		}
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	d := &HTTPDriver{URL: srv.URL + "/{{.idempotency_key}}", JSONField: "state", JSONEquals: "done", JSONAbsentEquals: "none"}
	for _, c := range []struct {
		name, link, body string
		want             Verdict
	}{
		{"absent", "", `{"state":"none"}`, VerdictConfirmedAbsent},
		{"absent on the last page", `<x>; rel="prev"`, `{"state":"none","has_more":false}`, VerdictConfirmedAbsent},
		{"committed", "", `{"state":"done"}`, VerdictConfirmedCommitted},
		{"absent, more pages", "", `{"state":"none","has_more":true}`, VerdictInconclusive},
		{"absent, next link", `<x>; rel="next"`, `{"state":"none"}`, VerdictInconclusive},
		{"too large", "", `{"state":"none"}` + strings.Repeat(" ", maxProbeBodyBytes), VerdictInconclusive},
		{"two answers", "", `{"state":"none"}{"state":"done"}`, VerdictInconclusive},
	} {
		link, body = c.link, c.body
		if r := d.Probe(t.Context(), ProbeRequest{IdempotencyKey: "k"}); r.Verdict != c.want {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	d = &HTTPDriver{URL: "http://{{.host}}/{{.idempotency_key}}"}
	if r := d.Probe(t.Context(), ProbeRequest{IdempotencyKey: "k", Inputs: map[string]string{"host": host}}); r.Verdict != VerdictInconclusive || !strings.Contains(r.Reason, "must be literal") {
		t.Errorf("a host from an input: %+v", r)
	}
}

// A status says that a page exists or not. What became of the write, only a field that
// the operator named can say, and only a status that they named says that it is absent.
func TestHTTPStatusAloneProvesNothing(t *testing.T) {
	status, body := 0, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	const done = `{"state":"done"}`
	full := HTTPDriver{JSONField: "state", JSONEquals: "done", AbsentStatus: []int{404}}
	for _, c := range []struct {
		name   string
		d      HTTPDriver
		status int
		body   string
		want   Verdict
	}{
		{"200 without an assertion", HTTPDriver{}, 200, done, VerdictInconclusive},
		{"200 with a status list only", HTTPDriver{CommittedStatus: []int{200}, AbsentStatus: []int{404}}, 200, done, VerdictInconclusive},
		{"200 with a field and no value", HTTPDriver{JSONField: "state"}, 200, `{"state":""}`, VerdictInconclusive},
		{"200 with a value and no field", HTTPDriver{JSONEquals: "done"}, 200, done, VerdictInconclusive},
		{"200 with the value", full, 200, done, VerdictConfirmedCommitted},
		{"200 with another value", full, 200, `{"state":"open"}`, VerdictInconclusive},
		{"404 that nobody named", HTTPDriver{}, 404, "", VerdictInconclusive},
		{"404 that nobody named, with an assertion", HTTPDriver{JSONField: "state", JSONEquals: "done"}, 404, done, VerdictInconclusive},
		{"404 that is named", full, 404, "", VerdictConfirmedAbsent},
		{"410 beside a named 404", full, 410, "", VerdictInconclusive},
	} {
		status, body, c.d.URL = c.status, c.body, srv.URL+"/{{.idempotency_key}}"
		if r := c.d.Probe(t.Context(), ProbeRequest{IdempotencyKey: "k"}); r.Verdict != c.want {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}
