// Package studio serves a local page on which an operator looks at changes and
// decides about them.
//
// It is a process of its own between the browser and a Seigo server. It holds
// the operator's token; the page never gets it. The page gets a session token
// for the access code that Studio prints, keeps it in its own origin and sends
// it as a header. There is no cookie: a browser would add one to requests that
// other sites cause, and to requests to other ports of this machine.
package studio

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/change"
)

const (
	maxAnswer = 16 << 20
	maxBody   = 16 << 10
	readLimit = 30 * time.Second
	// A decision waits for the target's answer, and a promotion can build an
	// index.
	decideLimit   = 90 * time.Minute
	sessionHeader = "X-Seigo-Studio-Session"
)

//go:embed index.html app.js style.css
var files embed.FS

// Options configure a Studio.
type Options struct {
	Upstream string // the Seigo server: https, or http on a loopback IP address
	Token    string // the operator's bearer token
	Host     string // the loopback address that Studio listens on, as host:port
	ReadOnly bool   // refuse every decision
}

// Studio is an http.Handler.
type Studio struct {
	opts   Options
	code   string // what a person types once
	client *http.Client

	mu      sync.Mutex
	session string // what the page then sends; signing out replaces it
}

// New checks the options. It refuses to listen on, or to send the token over,
// a network without TLS.
func New(o Options) (*Studio, error) {
	host, port, err := net.SplitHostPort(o.Host)
	if err != nil || port == "" || port == "0" || !loopback(host) {
		return nil, errors.New("studio must listen on a loopback IP address and a port")
	}
	u, err := url.Parse(strings.TrimRight(o.Upstream, "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" ||
		u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname())) {
		return nil, errors.New("the server must be https://host[:port], or http on a loopback IP address")
	}
	o.Upstream, o.Token = u.String(), strings.TrimSpace(o.Token)
	if o.Token == "" || strings.ContainsAny(o.Token, "\r\n\x00") {
		return nil, errors.New("studio needs the operator's token: whoever opens it acts as that operator")
	}
	s := &Studio{opts: o}
	if s.code, err = secret(); err == nil {
		s.session, err = secret()
	}
	if err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	if u.Scheme == "http" {
		t.Proxy = nil
	}
	s.client = &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, nil
}

func secret() (string, error) {
	raw := make([]byte, 24)
	_, err := rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw), err
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Code is the access code. It is for the person at the terminal only.
func (s *Studio) Code() string { return s.code }

func (s *Studio) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	switch {
	case r.Host != s.opts.Host: // DNS rebinding
		refuse(w, http.StatusForbidden, "untrusted host")
		return
	case origin != "" && origin != "http://"+s.opts.Host, site != "" && site != "same-origin" && site != "none":
		refuse(w, http.StatusForbidden, "cross-origin request")
		return
	case r.URL.RawQuery != "":
		refuse(w, http.StatusBadRequest, "no query is allowed")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.get(w, r)
	case http.MethodPost:
		s.post(w, r, origin)
	default:
		h.Set("Allow", "GET, POST")
		refuse(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func refuse(w http.ResponseWriter, status int, why string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": why})
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Studio) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.session
}

// signOut ends the session that the request brought, in every tab and for
// whoever else has a copy. The access code opens another one.
func (s *Studio) signOut(w http.ResponseWriter, r *http.Request) {
	next, err := secret()
	if err != nil {
		refuse(w, http.StatusInternalServerError, "the session could not be ended")
		return
	}
	s.mu.Lock()
	if same(r.Header.Get(sessionHeader), s.session) { // or another tab was first
		s.session = next
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"signed_out":true}`)
}

func (s *Studio) signedIn(w http.ResponseWriter, r *http.Request) bool {
	if same(r.Header.Get(sessionHeader), s.current()) {
		return true
	}
	refuse(w, http.StatusUnauthorized, "enter the access code")
	return false
}

func (s *Studio) get(w http.ResponseWriter, r *http.Request) {
	// The page itself holds nothing secret.
	for path, f := range map[string][2]string{"/": {"index.html", "text/html"}, "/app.js": {"app.js", "text/javascript"}, "/style.css": {"style.css", "text/css"}} {
		if r.URL.Path == path {
			raw, _ := files.ReadFile(f[0])
			w.Header().Set("Content-Type", f[1]+"; charset=utf-8")
			_, _ = w.Write(raw)
			return
		}
	}
	if !s.signedIn(w, r) {
		return
	}
	if r.URL.Path == "/api/changes" {
		s.forward(w, r, readLimit, http.MethodGet, "/v1/changes", nil, "")
		return
	}
	id, what, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/changes/"), "/")
	switch {
	case !strings.HasPrefix(r.URL.Path, "/api/changes/") || !changeID.MatchString(id):
		refuse(w, http.StatusNotFound, "not found")
	case what == "":
		s.forward(w, r, readLimit, http.MethodGet, "/v1/changes/"+id, nil, "")
	case (what == "proof" || what == "receipt") && !change.IsSessionID(id):
		s.forward(w, r, readLimit, http.MethodGet, "/v1/runs/"+id+"/"+what, nil, "")
	default:
		refuse(w, http.StatusNotFound, "not found")
	}
}

var changeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// decision is the body of a POST. Unknown fields are refused.
type decision struct {
	Code        string `json:"code"`
	Reason      string `json:"reason"`
	Disposition string `json:"disposition"`
	Seen        string `json:"seen"`
}

func (s *Studio) post(w http.ResponseWriter, r *http.Request, origin string) {
	// A browser always names the origin of a POST.
	if origin == "" {
		refuse(w, http.StatusForbidden, "cross-origin request")
		return
	}
	if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(ct) != "application/json" {
		refuse(w, http.StatusUnsupportedMediaType, "send JSON")
		return
	}
	var in decision
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || dec.More() {
		refuse(w, http.StatusBadRequest, "invalid request")
		return
	}
	if r.URL.Path == "/api/login" {
		if !same(strings.TrimSpace(in.Code), s.code) {
			refuse(w, http.StatusUnauthorized, "this is not the access code")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"session": s.current(), "read_only": s.opts.ReadOnly})
		return
	}
	if !s.signedIn(w, r) {
		return
	}
	if r.URL.Path == "/api/logout" {
		s.signOut(w, r)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/changes/")
	id, action, _ := strings.Cut(rest, "/")
	if !ok || !changeID.MatchString(id) {
		refuse(w, http.StatusNotFound, "not found")
		return
	}
	if s.opts.ReadOnly {
		refuse(w, http.StatusForbidden, "this Studio is read-only")
		return
	}
	s.decide(w, r, id, action, in)
}

// decide knows every route that changes something. Nothing else is reachable.
func (s *Studio) decide(w http.ResponseWriter, r *http.Request, id, action string, in decision) {
	run, session := "/v1/runs/"+id+"/", "/v1/shadow/sessions/"+id
	send := func(method, path string, body any, seen string) {
		s.forward(w, r, decideLimit, method, path, body, seen)
	}
	if change.IsSessionID(id) {
		switch action {
		case change.ActVerify:
			send(http.MethodPost, session+"/verify", nil, "")
		case change.ActPromote:
			if in.Seen == "" || strings.ContainsAny(in.Seen, "\r\n\x00") {
				refuse(w, http.StatusBadRequest, "say which verification you looked at")
				return
			}
			send(http.MethodPost, session+"/promote", nil, in.Seen)
		case change.ActDiscard:
			send(http.MethodDelete, session, nil, "")
		default:
			refuse(w, http.StatusNotFound, "not found")
		}
		return
	}
	switch action {
	case change.ActApprove:
		send(http.MethodPost, run+"approve", struct{}{}, "")
	case change.ActDeny:
		send(http.MethodPost, run+"deny", map[string]string{"reason": in.Reason}, "")
	case change.ActProbe:
		send(http.MethodPost, run+"probe", struct{}{}, "")
	case change.ActReconcile:
		if strings.TrimSpace(in.Reason) == "" {
			refuse(w, http.StatusBadRequest, "say how you know the outcome")
			return
		}
		send(http.MethodPost, run+"reconcile", map[string]string{"disposition": in.Disposition, "reason": in.Reason}, "")
	default:
		refuse(w, http.StatusNotFound, "not found")
	}
}

// forward sends a request of its own. Nothing of the browser's request goes
// along.
func (s *Studio) forward(w http.ResponseWriter, r *http.Request, limit time.Duration, method, path string, body any, seen string) {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			refuse(w, http.StatusBadRequest, "invalid request")
			return
		}
		rd = bytes.NewReader(raw)
	}
	client := *s.client
	client.Timeout = limit
	req, err := http.NewRequestWithContext(r.Context(), method, s.opts.Upstream+path, rd)
	if err != nil {
		refuse(w, http.StatusBadGateway, "the Seigo server cannot be asked")
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.opts.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if seen != "" {
		req.Header.Set("X-Seigo-Seen-Witness", seen)
	}
	resp, err := client.Do(req)
	if err != nil {
		// A decision may have arrived all the same.
		refuse(w, http.StatusBadGateway, "no answer from the Seigo server; look at the change again before you repeat a decision")
		return
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(raw) > maxAnswer || !json.Valid(raw) || resp.StatusCode >= 300 && resp.StatusCode < 400 {
		refuse(w, http.StatusBadGateway, fmt.Sprintf("the Seigo server gave no usable answer (HTTP %d)", resp.StatusCode))
		return
	}
	status := resp.StatusCode
	if status == http.StatusUnauthorized { // 401 is for the page's own session
		status = http.StatusBadGateway
		raw = []byte(`{"error":"the Seigo server refuses the operator token of this Studio"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
