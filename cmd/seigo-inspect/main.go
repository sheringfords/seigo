// Command seigo-inspect is an optional, standalone, strictly read-only live
// topology and run/saga inspector for a running `seigo serve` instance.
// It has zero coupling to cmd/seigo, exposes no mutating endpoints, and keeps
// operator bearer credentials strictly server-side (never sent to the browser).
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type inspector struct {
	upstream *url.URL
	token    string
	client   *http.Client
	sse      *http.Client
}

var allowedReadPaths = map[string]bool{
	"/v1/health": true,
	"/v1/runs":   true,
	"/v1/tx":     true,
	"/v1/events": true,
}

func newInspector(upstreamRaw, token string) (*inspector, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamRaw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid --upstream URL %q", upstreamRaw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &inspector{
		upstream: u,
		token:    strings.TrimSpace(token),
		client:   &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirect},
		sse:      &http.Client{CheckRedirect: noRedirect},
	}, nil
}

func (in *inspector) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", in.handleIndex)
	mux.HandleFunc("/api/", in.handleReadProxy)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "seigo-inspect is strictly read-only", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
		mux.ServeHTTP(w, r)
	})
}

func (in *inspector) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, indexHTML)
}

func (in *inspector) handleReadProxy(w http.ResponseWriter, r *http.Request) {
	targetPath := strings.TrimPrefix(r.URL.Path, "/api")
	if !allowedReadPaths[targetPath] {
		http.Error(w, "endpoint not in read-only allowlist", http.StatusForbidden)
		return
	}
	targetURL := in.upstream.String() + targetPath
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		http.Error(w, "bad upstream request", http.StatusBadGateway)
		return
	}
	if in.token != "" {
		req.Header.Set("Authorization", "Bearer "+in.token)
	}
	cl := in.client
	if targetPath == "/v1/events" {
		cl = in.sse
		req.Header.Set("Accept", "text/event-stream")
	}
	resp, err := cl.Do(req)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	if targetPath == "/v1/events" {
		flusher, canFlush := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				if canFlush {
					flusher.Flush()
				}
			}
			if rErr != nil {
				return
			}
		}
	}
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 4*1024*1024))
}

func main() {
	listen := flag.String("listen", "127.0.0.1:7701", "local loopback listen address")
	upstream := flag.String("upstream", "http://127.0.0.1:7700", "Seigo serve base URL")
	tokenEnv := flag.String("token-env", "SEIGO_OPERATOR_TOKEN", "env var holding operator bearer token (kept server-side)")
	flag.Parse()

	ins, err := newInspector(*upstream, os.Getenv(*tokenEnv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "seigo-inspect: %v\n", err)
		os.Exit(1)
	}
	srv := &http.Server{
		Addr:              *listen,
		Handler:           ins.handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Fprintf(os.Stderr, "seigo-inspect (read-only) listening on http://%s -> %s\n", *listen, *upstream)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "seigo-inspect: %v\n", err)
		os.Exit(1)
	}
}

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Seigo Inspect — Read-Only Circuit Topology</title>
<style>
  :root { --bg:#090b10; --panel:#111520; --line:#232a3b; --fg:#e5e9f0; --muted:#7f8ea3; --ok:#10b981; --warn:#f59e0b; --err:#ef4444; --accent:#38bdf8; }
  body { margin:0; font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace; background:var(--bg); color:var(--fg); }
  header { display:flex; justify-content:space-between; align-items:center; padding:12px 20px; border-bottom:1px solid var(--line); background:var(--panel); }
  .badge { padding:2px 8px; border-radius:4px; border:1px solid var(--line); color:var(--accent); font-size:11px; }
  main { display:grid; grid-template-columns:1.2fr 1fr; gap:14px; padding:16px; }
  section { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px; }
  h2 { margin:0 0 10px; font-size:12px; letter-spacing:.08em; text-transform:uppercase; color:var(--muted); }
  svg { width:100%; height:auto; display:block; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:5px 6px; border-bottom:1px solid var(--line); }
  pre { margin:0; max-height:220px; overflow:auto; font-size:11px; color:var(--muted); }
</style>
</head>
<body>
<header>
  <div><strong>SEIGO INSPECT</strong> <span class="badge">READ-ONLY</span></div>
  <div id="health" class="badge">connecting...</div>
</header>
<main>
  <section>
    <h2>Circuit Telemetry Topology</h2>
    <svg viewBox="0 0 640 160" xmlns="http://www.w3.org/2000/svg">
      <rect x="10" y="50" width="130" height="56" rx="6" fill="#0d111a" stroke="#38bdf8"/>
      <text x="75" y="75" fill="#e5e9f0" text-anchor="middle" font-size="11">AGENT HOSTS</text>
      <text x="75" y="92" fill="#7f8ea3" text-anchor="middle" font-size="9">0 RAW SECRETS</text>
      <line x1="140" y1="78" x2="210" y2="78" stroke="#38bdf8" stroke-width="2"/>
      <rect x="210" y="34" width="210" height="88" rx="6" fill="#0d111a" stroke="#10b981"/>
      <text x="315" y="60" fill="#10b981" text-anchor="middle" font-size="11">SEIGO KERNEL</text>
      <text x="315" y="78" fill="#e5e9f0" text-anchor="middle" font-size="9">IFC • FENCE • LEASE • BROKER</text>
      <text x="315" y="96" fill="#7f8ea3" text-anchor="middle" font-size="9">CAS LEDGER + ED25519 PROOFS</text>
      <line x1="420" y1="78" x2="490" y2="78" stroke="#10b981" stroke-width="2"/>
      <rect x="490" y="50" width="140" height="56" rx="6" fill="#0d111a" stroke="#f59e0b"/>
      <text x="560" y="75" fill="#e5e9f0" text-anchor="middle" font-size="11">TARGETS &amp; PROBES</text>
      <text x="560" y="92" fill="#7f8ea3" text-anchor="middle" font-size="9">RECONCILE + RECEIPTS</text>
    </svg>
    <h2 style="margin-top:14px">Live Event Stream (/v1/events)</h2>
    <pre id="events">waiting for SSE...</pre>
  </section>
  <section>
    <h2>Run Inspector (/v1/runs)</h2>
    <table><thead><tr><th>Run</th><th>Action</th><th>State</th></tr></thead><tbody id="runs"></tbody></table>
    <h2 style="margin-top:14px">Saga Ledger Strip (/v1/tx)</h2>
    <table><thead><tr><th>Tx</th><th>State</th><th>Steps</th></tr></thead><tbody id="sagas"></tbody></table>
  </section>
</main>
<script>
async function refresh() {
  try {
    const h = await fetch('/api/v1/health').then(r => r.json());
    document.getElementById('health').textContent = (h.status || 'ok') + ' • runs=' + (h.runs ?? 0) + ' • uncertain=' + (h.open_uncertain ?? 0);
    const runs = await fetch('/api/v1/runs').then(r => r.json());
    const rBody = document.getElementById('runs');
    rBody.innerHTML = '';
    for (const r of (Array.isArray(runs) ? runs.slice(0, 15) : [])) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + (r.id || '') + '</td><td>' + (r.action_name || '') + '</td><td>' + (r.state || '') + '</td>';
      rBody.appendChild(tr);
    }
    const txs = await fetch('/api/v1/tx').then(r => r.json());
    const sBody = document.getElementById('sagas');
    sBody.innerHTML = '';
    for (const s of (Array.isArray(txs) ? txs.slice(0, 10) : [])) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td>' + (s.id || '') + '</td><td>' + (s.state || '') + '</td><td>' + Object.keys(s.steps || {}).length + '</td>';
      sBody.appendChild(tr);
    }
  } catch (e) { document.getElementById('health').textContent = 'error'; }
}
refresh();
setInterval(refresh, 3000);
const evEl = document.getElementById('events');
const es = new EventSource('/api/v1/events');
es.onmessage = (e) => { evEl.textContent = e.data + '\n' + evEl.textContent.slice(0, 4000); refresh(); };
</script>
</body>
</html>
`
