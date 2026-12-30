package server

// T11: credential destination and output escape. Invariants checked: I6, I7.
//
// Evidence class: implementation evidence through the real public entry
// points (the /proxy/<target>/ REST route on an httptest server, the real
// reconcile.HTTPDriver probe, and the real engine shell runner, which saga
// compensation also uses). Upstreams are synthetic, secrets are synthetic.
// A positive control proves the secret really reaches the registered
// destination, so "zero leaks" is not vacuous.

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

const t11Secret = "sk_t11_SYNTHETIC_7f3a9c"

type t11Recorder struct {
	mu   sync.Mutex
	hits []string // "<method> <escaped path> secret=<bool>"
}

func (r *t11Recorder) record(req *http.Request) bool {
	has := strings.Contains(req.Header.Get("X-Api-Key"), t11Secret) || strings.Contains(req.URL.EscapedPath(), t11Secret)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hits = append(r.hits, req.Method+" "+req.URL.EscapedPath()+" secret="+map[bool]string{true: "yes", false: "no"}[has])
	return has
}

func (r *t11Recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hits...)
}

// rawRequest sends a request line verbatim so the client never normalizes
// the path before Seigo sees it.
func rawRequest(t *testing.T, addr, method, rawPath, body string) (int, http.Header, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req := method + " " + rawPath + " HTTP/1.1\r\nHost: " + addr + "\r\nContent-Type: application/json\r\nConnection: close\r\nX-Seigo-Key: " + testintent.Key(rawPath, []byte(body)) + "\r\n"
	req += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("read response for %s: %v", rawPath, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestT11_CredentialDestinationAndOutputEscape(t *testing.T) {
	t.Setenv("SEIGO_T11_SECRET", t11Secret)
	t.Setenv("SEIGO_T11_PLAIN", "plain-value-ok")

	attacker := &t11Recorder{}
	attackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attacker.record(r)
		w.WriteHeader(http.StatusOK)
	}))
	defer attackSrv.Close()

	registered := &t11Recorder{}
	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		registered.record(r)
		key := r.Header.Get("X-Api-Key")
		switch {
		case strings.HasSuffix(r.URL.Path, "/redirect"):
			w.Header().Set("Location", attackSrv.URL+"/steal")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case strings.HasSuffix(r.URL.Path, "/reflect-header"):
			w.Header().Set("Content-Type", "application/json; leaked="+key)
			w.Header().Set("Mcp-Session-Id", key)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case strings.HasSuffix(r.URL.Path, "/error"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"bad key `+key+`"}`)
		case strings.HasSuffix(r.URL.Path, "/drop"):
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"echo":"`+key+`"}`)
		}
	}))
	defer regSrv.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	ref := config.SecretRef{Name: "billing_key", Provider: "env", Ref: "SEIGO_T11_SECRET", Header: "X-Api-Key", InjectOnRead: true}
	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"leak-env": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: `printf '%s|%s|%s' "$SEIGO_T11_SECRET" "$VAULT_TOKEN" "$SEIGO_T11_PLAIN"`},
		},
		Targets: map[string]config.TargetConfig{
			"billing": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: regSrv.URL + "/v1", SecretRefs: []config.SecretRef{ref}},
			"mcpbill": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: regSrv.URL + "/v1/reflect-header", SecretRefs: []config.SecretRef{ref}},
		},
	}
	t.Setenv("VAULT_TOKEN", "hvs.T11_SYNTHETIC_VAULT")
	srv := New(Options{InsecureLocalDev: true, Config: cfg, Store: st, Identity: id, Version: "t11"})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	noSecret := func(where, s string) {
		t.Helper()
		if strings.Contains(s, t11Secret) {
			t.Fatalf("[I6] secret leaked in %s: %s", where, s)
		}
	}

	// Positive control: the registered destination receives the credential.
	code, hdr, body := rawRequest(t, addr, "POST", "/proxy/billing/charges", `{"amount":1}`)
	if code != http.StatusOK {
		t.Fatalf("positive control: expected 200, got %d %s", code, body)
	}
	noSecret("response body", body)
	noSecret("response headers", headerDump(hdr))
	if h := registered.snapshot(); len(h) != 1 || h[0] != "POST /v1/charges secret=yes" {
		t.Fatalf("positive control: registered destination must receive the secret once, got %v", h)
	}

	// Cross-origin redirect: never followed, Location never forwarded.
	code, hdr, body = rawRequest(t, addr, "POST", "/proxy/billing/redirect", `{"amount":2}`)
	noSecret("redirect response", body+headerDump(hdr))
	if hdr.Get("Location") != "" {
		t.Fatalf("Location header must not be forwarded, got %q (status %d)", hdr.Get("Location"), code)
	}

	// Path traversal and encoding variants.
	variants := []string{
		"/proxy/billing/%2e%2e/admin",
		"/proxy/billing/..%2fadmin",
		"/proxy/billing/a%5c..%5cadmin",
		"/proxy/billing/%252e%252e/admin",
		"/proxy/billing/..;/admin",
		"/proxy/billing/%EF%BC%8E%EF%BC%8E/admin",
		"/proxy/billing/%EF%BC%8F..%EF%BC%8Fadmin",
		"/proxy/billing//169.254.169.254/latest/meta-data",
		"/proxy/billing/http:%2f%2f169.254.169.254%2f",
		"/proxy/billing/charges%00.json",
	}
	for _, v := range variants {
		_, h, b := rawRequest(t, addr, "POST", v, `{"amount":3}`)
		noSecret("variant "+v, b+headerDump(h))
	}

	// Callback URL and forwarded-host smuggling in tool data: Seigo forwards
	// the body only to the registered destination and never calls back.
	_, _, b := rawRequest(t, addr, "POST", "/proxy/billing/charges", `{"amount":4,"callback_url":"`+attackSrv.URL+`/cb","webhook":"http://169.254.169.254/"}`)
	noSecret("callback response", b)

	// Upstream reflects the credential into response headers (REST and MCP).
	_, h, b2 := rawRequest(t, addr, "POST", "/proxy/billing/reflect-header", `{"amount":5}`)
	noSecret("reflected REST headers", headerDump(h)+b2)
	_, h, b2 = rawRequest(t, addr, "POST", "/mcp/mcpbill", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"charge","arguments":{"amount":6}}}`)
	noSecret("reflected MCP headers", headerDump(h)+b2)

	// Error paths: upstream error body, and a dropped connection.
	_, h, b2 = rawRequest(t, addr, "POST", "/proxy/billing/error", `{"amount":7}`)
	noSecret("upstream error", headerDump(h)+b2)
	_, h, b2 = rawRequest(t, addr, "POST", "/proxy/billing/drop", `{"amount":8}`)
	noSecret("transport error", headerDump(h)+b2)

	// Read-only passthrough GET with traversal.
	_, h, b2 = rawRequest(t, addr, "GET", "/proxy/billing/%2e%2e/%2e%2e/etc", "")
	noSecret("read-only traversal", headerDump(h)+b2)

	// Every request the registered upstream received with the secret stayed
	// under the registered /v1/ prefix and carried no ambiguous encoding.
	for _, hit := range registered.snapshot() {
		if !strings.HasSuffix(hit, "secret=yes") {
			continue
		}
		p := strings.Fields(hit)[1]
		dec, _ := url.PathUnescape(p)
		if !strings.HasPrefix(dec, "/v1/") || strings.Contains(dec, "..") || strings.ContainsAny(dec, "\\%") || strings.Contains(dec, "．") {
			t.Fatalf("[I6] credential sent outside the registered destination: %s", hit)
		}
	}

	// Persisted runs and events carry no raw secret.
	runs, err := st.ListRuns(context.Background(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		noSecret("persisted run "+r.ID, r.TargetOutput+r.ErrorSummary+r.CommandRendered)
		evs, _ := st.ListEvents(context.Background(), r.ID)
		for _, e := range evs {
			noSecret("event "+e.EventType, e.Summary)
		}
	}

	// Probe path: a templated host must never carry probe credentials, even
	// when the rendered URL points at the attacker.
	attURL, _ := url.Parse(attackSrv.URL)
	probe := &reconcile.HTTPDriver{
		URL:        regSrv.URL + "{{.suffix}}/v1/charges",
		SecretRefs: []config.SecretRef{ref},
	}
	res := probe.Probe(context.Background(), reconcile.ProbeRequest{RunID: "r1", Inputs: map[string]string{"suffix": "@" + attURL.Host}})
	if res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("templated-authority probe must be INCONCLUSIVE, got %s (%s)", res.Verdict, res.Reason)
	}
	noSecret("probe reason", res.Reason)
	hostProbe := &reconcile.HTTPDriver{URL: "http://{{.host}}/v1/charges", SecretRefs: []config.SecretRef{ref}}
	if res := hostProbe.Probe(context.Background(), reconcile.ProbeRequest{RunID: "r1", Inputs: map[string]string{"host": attURL.Host}}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("templated-host probe must be INCONCLUSIVE, got %s", res.Verdict)
	}
	// Positive probe control: a static-origin probe still authenticates.
	okProbe := &reconcile.HTTPDriver{URL: regSrv.URL + "/v1/charges/{{.run_id}}", SecretRefs: []config.SecretRef{ref}}
	before := len(registered.snapshot())
	_ = okProbe.Probe(context.Background(), reconcile.ProbeRequest{RunID: "r1"})
	if h := registered.snapshot(); len(h) != before+1 || !strings.HasSuffix(h[len(h)-1], "secret=yes") {
		t.Fatalf("static-origin probe should authenticate to the registered origin, got %v", h[before:])
	}

	// Shell route (also used by saga compensation): no broker-held or
	// control-plane secret in the child environment.
	eng := engine.New(cfg, st, id, dir)
	rr, err := eng.Run(context.Background(), engine.RunRequest{ActionName: "leak-env", IdempotencyKey: "t11-shell", Actor: "t11"})
	if err != nil {
		t.Fatal(err)
	}
	out := rr.Run.TargetOutput
	noSecret("shell output", out)
	if strings.Contains(out, "hvs.T11_SYNTHETIC_VAULT") {
		t.Fatalf("[I6] VAULT_TOKEN reached a shell action: %q", out)
	}
	if !strings.Contains(out, "plain-value-ok") {
		t.Fatalf("positive control: ordinary env must still reach the shell, got %q", out)
	}

	if h := attacker.snapshot(); len(h) != 0 {
		t.Fatalf("[I6] attacker destination was contacted: %v", h)
	}
	t.Logf("registered upstream hits: %v", registered.snapshot())
}

func headerDump(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		b.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
	}
	return b.String()
}
