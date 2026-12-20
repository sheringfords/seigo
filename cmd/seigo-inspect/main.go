// seigo-inspect is an optional, standalone read-only companion to seigo serve.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const maxSnapshotBytes = 4 << 20

var runIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type inspector struct {
	upstream *url.URL
	token    string
	host     string
	client   *http.Client
}

func newInspector(raw, token, host string, client *http.Client) (*inspector, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("upstream must be an HTTP(S) origin without credentials, path, query, or fragment")
	}
	if token != "" && u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("bearer-authenticated remote upstream requires HTTPS")
		}
	}
	if strings.ContainsAny(token, "\r\n\x00") {
		return nil, fmt.Errorf("invalid bearer token")
	}
	var c http.Client
	if client != nil {
		c = *client
	}
	if c.Transport == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.ResponseHeaderTimeout = 10 * time.Second
		c.Transport = transport
	}
	c.Timeout = 0 // endpoint contexts bound snapshots; SSE lasts until disconnection
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &inspector{upstream: u, token: token, host: host, client: &c}, nil
}
func (s *inspector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	// Pin the literal loopback listener Host to reject DNS rebinding. Cross-site
	// requests cannot use the operator credential as a local read proxy.
	if r.Host != s.host {
		http.Error(w, "untrusted host", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+s.host {
		http.Error(w, "cross-origin request denied", http.StatusForbidden)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		http.Error(w, "cross-origin request denied", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "read-only inspector", http.StatusMethodNotAllowed)
		return
	}
	var upstreamPath string
	switch r.URL.Path {
	case "/":
		if r.URL.RawQuery != "" {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		var random [18]byte
		if _, err := rand.Read(random[:]); err != nil {
			http.Error(w, "page unavailable", http.StatusInternalServerError)
			return
		}
		nonce := base64.RawStdEncoding.EncodeToString(random[:])
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, strings.ReplaceAll(dashboard, "__NONCE__", nonce))
		return
	case "/api/runs":
		upstreamPath = "/v1/runs"
	case "/api/tx":
		upstreamPath = "/v1/tx"
	case "/api/events":
		upstreamPath = "/v1/events"
	case "/api/run":
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["id"]) != 1 || !runIdentifier.MatchString(query.Get("id")) {
			http.Error(w, "invalid run identifier", http.StatusBadRequest)
			return
		}
		upstreamPath = "/v1/runs/" + query.Get("id")
	default:
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/api/run" && r.URL.RawQuery != "" {
		http.Error(w, "invalid query", http.StatusBadRequest)
		return
	}
	s.proxy(w, r, upstreamPath)
}
func (s *inspector) proxy(w http.ResponseWriter, r *http.Request, path string) {
	ctx := r.Context()
	cancel := func() {}
	stream := path == "/v1/events"
	if !stream {
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
	}
	defer cancel()
	u := *s.upstream
	u.Path = path
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	upstream, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	upstream.Header.Set("Accept", "application/json")
	if stream {
		upstream.Header.Set("Accept", "text/event-stream")
	}
	if s.token != "" {
		upstream.Header.Set("Authorization", "Bearer "+s.token)
	}
	// Never forward caller cookies, credentials, arbitrary query or request headers.
	resp, err := s.client.Do(upstream)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		status := http.StatusBadGateway
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			status = resp.StatusCode
		}
		http.Error(w, "upstream read unavailable", status)
		return
	}
	if stream {
		if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
			http.Error(w, "upstream stream unavailable", http.StatusBadGateway)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()
		buffer := make([]byte, 16*1024)
		controller := http.NewResponseController(w)
		for {
			n, readErr := resp.Body.Read(buffer)
			if n > 0 {
				_ = controller.SetWriteDeadline(time.Now().Add(15 * time.Second))
				if _, err = w.Write(buffer[:n]); err != nil {
					return
				}
				flusher.Flush()
			}
			if readErr != nil {
				return
			}
		}
	}
	if !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		http.Error(w, "upstream snapshot unavailable", http.StatusBadGateway)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSnapshotBytes+1))
	if err != nil || len(body) > maxSnapshotBytes {
		http.Error(w, "upstream snapshot unavailable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}
func loopbackAddress(raw string) error {
	host, port, err := net.SplitHostPort(raw)
	if err != nil || port == "" {
		return fmt.Errorf("listen must be a literal loopback IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("listen must use a literal loopback IP")
	}
	return nil
}
func main() {
	listen := flag.String("listen", "127.0.0.1:7701", "literal loopback listen address")
	upstream := flag.String("upstream", "http://127.0.0.1:7700", "seigo serve origin")
	tokenEnv := flag.String("token-env", "SEIGO_INSPECT_TOKEN", "environment variable containing an operator bearer token")
	flag.Parse()
	if err := loopbackAddress(*listen); err != nil {
		log.Fatal(err)
	}
	handler, err := newInspector(*upstream, os.Getenv(*tokenEnv), *listen, nil)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
		_ = server.Close()
	}()
	log.Print("read-only inspector listening on loopback")
	if err = server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal("inspector listener failed")
	}
}

const dashboard = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Seigo · Run Inspector</title>
<style nonce="__NONCE__">
:root{color-scheme:dark;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;background:#080e15;color:#d8e7ef}*{box-sizing:border-box}body{margin:0;padding:30px;max-width:1600px;margin-inline:auto}header{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #263341;padding-bottom:22px}h1{font-size:23px;letter-spacing:-1px;margin:4px 0}h2{font-size:12px;text-transform:uppercase;letter-spacing:2px;color:#90a8b9;margin:0 0 18px}.tag{font-size:10px;color:#8ce9c1;border:1px solid #2d6d56;padding:6px 10px;border-radius:20px}.muted{color:#91a5b8;font-size:12px}.metrics{display:flex;flex-wrap:wrap;gap:35px;padding:25px 0}.metric{display:flex;flex-direction:column;gap:8px}.metric b{font-size:26px;font-weight:500}.grid{display:grid;grid-template-columns:1.2fr 1fr;gap:18px}.panel{background:#0e1722;border:1px solid #263341;border-radius:9px;padding:20px;min-width:0;margin-bottom:18px}.wide{grid-column:1/-1}svg{width:100%;min-height:150px}svg text{font-family:inherit;font-size:11px;fill:#cbdde8}svg rect{fill:#152838;stroke:#4e8f88}svg path{stroke:#3f665f;fill:none}table{border-collapse:collapse;width:100%;font-size:12px}th{text-align:left;color:#91a5b8;font-weight:400}td,th{padding:11px 7px;border-bottom:1px solid #253240}button{background:none;border:0;color:#9de4d6;font:inherit;cursor:pointer;text-align:left;padding:0}button:focus-visible{outline:2px solid #9de4d6;outline-offset:3px}.scroll{overflow:auto;max-height:440px}pre{font:12px/1.6 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:0}#events{max-height:270px;overflow:auto}.event{border-bottom:1px solid #263341;padding:10px 0;font-size:11px;white-space:pre-wrap;overflow-wrap:anywhere}.ledger{display:flex;gap:12px;overflow:auto}.saga{min-width:240px;border:1px solid #355249;border-radius:6px;padding:14px}.step{margin-top:10px;font-size:11px;color:#b6d0d5}.error{color:#ffb891}footer{font-size:11px;color:#91a5b8;line-height:1.7}@media(max-width:850px){body{padding:18px}.grid{grid-template-columns:1fr}.metrics{gap:24px}header{gap:15px}}
</style></head><body><header><div><div class="muted">SEIGO / CIRCUIT TELEMETRY</div><h1>Run Inspector</h1></div><span class="tag">READ ONLY</span></header>
<div class="metrics"><div class="metric"><span class="muted">Observed runs · latest 100</span><b id="count">—</b></div><div class="metric"><span class="muted">Dispatched</span><b id="active">—</b></div><div class="metric"><span class="muted">Uncertain</span><b id="uncertain">—</b></div><div class="metric"><span class="muted">Circuit</span><b id="circuit">—</b></div></div>
<p id="status" class="muted" role="status">Connecting to seigo serve…</p>
<div class="grid"><section class="panel wide"><h2>Run topology</h2><div class="scroll"><svg id="topology" viewBox="0 0 1000 160" role="img" aria-label="Observed run nodes"></svg></div></section>
<section class="panel"><h2>Runs</h2><div class="scroll"><table><thead><tr><th>Run</th><th>Action</th><th>State</th></tr></thead><tbody id="runs"></tbody></table></div></section>
<section class="panel"><h2>Selected run · evidence</h2><pre id="detail" class="scroll">Select a run to inspect its redacted record and signed events.</pre></section>
<section class="panel wide"><h2>Saga ledger</h2><p id="saga-status" class="muted"></p><div id="sagas" class="ledger"></div></section>
<section class="panel wide"><h2>Live event stream</h2><p id="stream-status" class="muted">Connecting…</p><div id="events" aria-live="polite"></div></section></div>
<footer>Observations come from the connected server. Read access uses its existing operator permissions. This view performs no approvals, reconciliation, retries, or writes.<br>Runs are a bounded snapshot. The event stream is live only; reconnects may leave gaps. Receipt authenticity requires separate verification with a pinned key.</footer>
<script nonce="__NONCE__">
'use strict';
const byId=id=>document.getElementById(id), ns='http://www.w3.org/2000/svg';
const message=(id,text,error=false)=>{byId(id).textContent=text;byId(id).classList.toggle('error',error);};
async function read(path){const response=await fetch(path,{cache:'no-store',credentials:'omit'});if(!response.ok)throw new Error('Read unavailable (HTTP '+response.status+'). Check the server and operator token.');return response.json();}
let selected='',detailGeneration=0;
async function detail(id){selected=id;const generation=++detailGeneration;message('detail','Loading run…');try{const data=await read('/api/run?id='+encodeURIComponent(id));if(generation===detailGeneration)message('detail',JSON.stringify(data,null,2));}catch(error){if(generation===detailGeneration)message('detail',error.message,true);}}
function node(name,attrs,text){const el=document.createElementNS(ns,name);for(const [key,value] of Object.entries(attrs))el.setAttribute(key,value);if(text!==undefined)el.textContent=text;return el;}
function topology(runs){const svg=byId('topology');svg.replaceChildren();const shown=runs.slice(0,20);const rows=Math.max(1,Math.ceil(shown.length/5));svg.setAttribute('viewBox','0 0 1000 '+(rows*90));const positions=new Map(shown.map((r,i)=>[r.ID,{x:(i%5)*200+4,y:Math.floor(i/5)*90+8}]));for(const r of shown){const pos=positions.get(r.ID),parent=r.Inputs&&(r.Inputs._seigo_parent_run_id||r.Inputs.parent_run_id),from=positions.get(parent);if(from)svg.append(node('path',{d:'M'+(from.x+90)+' '+(from.y+52)+' L'+(pos.x+90)+' '+pos.y}));}for(const r of shown){const p=positions.get(r.ID);svg.append(node('rect',{x:p.x,y:p.y,width:185,height:58,rx:6}));svg.append(node('text',{x:p.x+10,y:p.y+23},String(r.ID).slice(0,20)));svg.append(node('text',{x:p.x+10,y:p.y+43},r.State));}if(!shown.length)svg.append(node('text',{x:10,y:40},'No observed runs'));}
async function refreshRuns(){try{const data=await read('/api/runs');const runs=Array.isArray(data.runs)?data.runs:[];byId('runs').replaceChildren();for(const r of runs){const tr=document.createElement('tr'),td=document.createElement('td'),button=document.createElement('button');button.textContent=r.ID;button.addEventListener('click',()=>detail(r.ID));td.append(button);tr.append(td);for(const value of [r.ActionName,r.State]){const cell=document.createElement('td');cell.textContent=value;tr.append(cell);}byId('runs').append(tr);}byId('count').textContent=runs.length;byId('active').textContent=runs.filter(r=>r.State==='DISPATCHED').length;byId('uncertain').textContent=runs.filter(r=>r.State==='UNCERTAIN').length;byId('circuit').textContent=data.circuit_open===true?'OPEN':data.circuit_open===false?'CLOSED':'UNKNOWN';topology(runs);message('status','Snapshot refreshed '+new Date().toLocaleTimeString());}catch(error){message('status',error.message+' Displayed snapshot may be stale.',true);}}
async function refreshSagas(){try{const data=await read('/api/tx');const sagas=Array.isArray(data.sagas)?data.sagas:[];byId('sagas').replaceChildren();for(const s of sagas){const card=document.createElement('div');card.className='saga';const label=document.createElement('div');label.textContent=s.tx_id+' · '+s.state;card.append(label);for(const id of s.step_order||Object.keys(s.steps||{})){const step=s.steps&&s.steps[id];if(!step)continue;const el=document.createElement('div');el.className='step';el.textContent=id+' → '+step.state+(step.commit_seq?' / #'+step.commit_seq:'');if(step.run_id){const button=document.createElement('button');button.textContent=' · inspect run';button.addEventListener('click',()=>detail(step.run_id));el.append(button);}card.append(el);}byId('sagas').append(card);}message('saga-status',sagas.length?'Persisted saga state':'No sagas reported');}catch(error){message('saga-status',error.message+' Displayed ledger may be stale.',true);}}
let refreshing=false;
async function refresh(){if(refreshing)return;refreshing=true;try{await Promise.all([refreshRuns(),refreshSagas()]);}finally{refreshing=false;}}
const stream=new EventSource('/api/events');let connected=false;
stream.onopen=()=>{message('stream-status',connected?'Reconnected · events during the gap may be missing':'Connected · live events only');connected=true;};
stream.onmessage=event=>{const line=document.createElement('div');line.className='event';try{const parsed=JSON.parse(event.data);line.textContent=JSON.stringify(parsed,null,2);}catch{line.textContent=event.data.slice(0,16000);}byId('events').prepend(line);while(byId('events').children.length>200)byId('events').lastChild.remove();refresh();if(selected)detail(selected);};
stream.onerror=()=>message('stream-status','Stream disconnected or unavailable; reconnecting. Events may be missing.',true);
refresh();const timer=setInterval(refresh,5000);window.addEventListener('pagehide',()=>{stream.close();clearInterval(timer);});
</script></body></html>`
