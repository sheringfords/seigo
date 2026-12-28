// Package inference connects an agent harness, a vLLM or SGLang server, and
// Seigo. It is off unless somebody starts it, runs as its own process, and has
// two independent parts.
//
// The first sits in front of the engine's OpenAI-compatible API and turns
// Seigo's wait class (how long did this workflow just wait, and for what) into
// the engine's request priority. It changes the order of work and nothing else.
//
// The second runs drafts: reads that a model will probably ask for next. The
// harness names the guess, Seigo runs it as an ordinary authorized read and
// keeps the answer in its own scoped cache, and the final call is checked in
// full again. An effect can never be drafted: the operator lists what may be
// drafted, and Seigo refuses the call if its own configuration disagrees.
package inference

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/speculate"
)

// Engine is an inference server's dialect.
type Engine string

const (
	// VLLM serves lower values first. It must run with priority scheduling:
	// otherwise it refuses every priority but 0.
	VLLM Engine = "vllm"
	// SGLang serves higher values first when it runs with
	// --enable-priority-scheduling.
	SGLang Engine = "sglang"
	// SGLangLowFirst is SGLang with --schedule-low-priority-values-first.
	SGLangLowFirst Engine = "sglang-low-first"
)

// urgency is what a wait class means for the turn that follows the wait. After
// a fast tool call the turn's prefix is likely still cached and somebody is
// waiting. After an approval that took hours, a second more is nothing.
func urgency(w speculate.WaitClass) int {
	switch w {
	case speculate.WaitFastFenced:
		return 10
	case speculate.WaitHumanApprovalLong:
		return -10
	}
	return 0
}

// Priority returns the engine's value for a turn, and false for a turn without
// a valid hint, which keeps the engine's default. The wait class is only what the
// caller says. Without trust it can make a turn wait longer, but never go ahead
// of one that says nothing: a higher class counts as the default.
func (e Engine) Priority(h http.Header, trusted bool) (int, bool) {
	hint, err := speculate.ParseHints(h)
	if err != nil || hint.Version == 0 {
		return 0, false
	}
	p := urgency(hint.WaitClass)
	if !trusted {
		p = min(p, 0)
	}
	if e != SGLang {
		p = -p
	}
	return p, true
}

const (
	maxRequest    = 32 << 20
	maxDraftBody  = 1 << 20
	maxReadBudget = 10_000
	minToken      = 32
)

// HeaderPriorityToken carries Options.PriorityToken. The engine never sees it.
const HeaderPriorityToken = "X-Seigo-Priority-Token"

// Options configures the adapter. A part whose fields are empty is off.
type Options struct {
	Engine   Engine
	Upstream string
	// PriorityToken is what a caller must show, in HeaderPriorityToken, to be
	// served ahead of others. Give it to the harness and not to its agents. With
	// "" nobody can be.
	PriorityToken string

	// Seigo runs drafts. Observational lists what may be drafted, ReadBudget
	// how many drafts a session gets, and Token is what the harness must show.
	Seigo         *effect.Client
	Observational []Observation
	ReadBudget    int
	Token         string
}

// Observation is a read that somebody reviewed: a tool or an HTTP path that has
// no side effect, is not single use, and costs nothing scarce.
type Observation struct{ Target, Tool, PathPrefix string }

// ParseObservation reads "target:tool" or "target:/path".
func ParseObservation(s string) (Observation, error) {
	target, rest, _ := strings.Cut(s, ":")
	o := Observation{Target: target, Tool: rest}
	c := effect.Call{Target: target, Tool: rest}
	if strings.HasPrefix(rest, "/") {
		o = Observation{Target: target, PathPrefix: rest}
		c = effect.Call{Target: target, Method: http.MethodGet, Path: rest}
	}
	if err := c.Validate(); err != nil || rest == "" || strings.Contains(rest, "?") {
		return o, fmt.Errorf("inference: %q must be target:tool or target:/path", s)
	}
	return o, nil
}

func (o Observation) name() string { return o.Target + ":" + o.Tool + o.PathPrefix }

// Adapter is the HTTP handler of both parts.
type Adapter struct {
	opts  Options
	mux   *http.ServeMux
	gate  *speculate.Speculator
	token [32]byte
	// priority is the digest of the priority token, or nil when there is none.
	priority *[32]byte
}

// New checks the options. Nothing is on by default.
func New(o Options) (*Adapter, error) {
	a := &Adapter{opts: o, mux: http.NewServeMux()}
	if o.PriorityToken != "" {
		if len(o.PriorityToken) < minToken || o.Upstream == "" {
			return nil, fmt.Errorf("inference: a priority token has at least %d characters and needs an engine", minToken)
		}
		sum := sha256.Sum256([]byte(o.PriorityToken))
		a.priority = &sum
	}
	if o.Upstream != "" {
		if o.Engine != VLLM && o.Engine != SGLang && o.Engine != SGLangLowFirst {
			return nil, fmt.Errorf("inference: unknown engine %q", o.Engine)
		}
		u, err := url.Parse(strings.TrimRight(o.Upstream, "/"))
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Path != "" || u.Scheme != "http" && u.Scheme != "https" {
			return nil, errors.New("inference: the engine address must be scheme://host[:port]")
		}
		proxy := &httputil.ReverseProxy{FlushInterval: -1, Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(u)
			p.Out.Host = u.Host
		}, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, MaxIdleConnsPerHost: 64}}
		for _, path := range []string{"/v1/chat/completions", "/v1/completions"} {
			a.mux.HandleFunc("POST "+path, a.prioritize(proxy))
		}
		a.mux.HandleFunc("GET /v1/models", func(w http.ResponseWriter, r *http.Request) { cleanHeaders(r.Header); proxy.ServeHTTP(w, r) })
	}
	if o.Seigo != nil {
		if len(o.Observational) == 0 || o.ReadBudget < 1 || o.ReadBudget > maxReadBudget || len(o.Token) < minToken {
			return nil, fmt.Errorf("inference: drafts need a list of observations, a read budget of 1 to %d per session, and a token of at least %d characters", maxReadBudget, minToken)
		}
		a.token = sha256.Sum256([]byte(o.Token))
		a.gate = &speculate.Speculator{Enabled: true, ReadBudget: o.ReadBudget, Tools: map[string]speculate.ToolRegistration{}}
		for _, ob := range o.Observational {
			a.gate.Tools[ob.name()] = speculate.ToolRegistration{Name: ob.name(), Effect: protocol.EffectReadOnly, Observational: true}
		}
		a.mux.HandleFunc("POST /v1/drafts", a.read(true))
		a.mux.HandleFunc("POST /v1/reads", a.read(false))
	}
	if o.Upstream == "" && o.Seigo == nil {
		return nil, errors.New("inference: nothing is turned on")
	}
	return a, nil
}

func (a *Adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.mux.ServeHTTP(w, r) }

// cleanHeaders drops what the engine must not see: Seigo's headers, and vLLM's
// header that would override the priority in the body.
func cleanHeaders(h http.Header) {
	for k := range h {
		if l := strings.ToLower(k); strings.HasPrefix(l, "seigo-") || strings.HasPrefix(l, "x-seigo-") || l == "x-vllm-priority" {
			h.Del(k)
		}
	}
}

// mayElevate reports whether the caller showed the priority token.
func (a *Adapter) mayElevate(h http.Header) bool {
	given := h.Values(HeaderPriorityToken)
	if a.priority == nil || len(given) != 1 {
		return false
	}
	got := sha256.Sum256([]byte(given[0]))
	return subtle.ConstantTimeCompare(got[:], a.priority[:]) == 1
}

func (a *Adapter) prioritize(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequest))
		if err != nil {
			fail(w, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		var body map[string]json.RawMessage
		if json.Unmarshal(raw, &body) != nil || body == nil {
			fail(w, http.StatusBadRequest, "invalid_json")
			return
		}
		// Only the wait class sets the priority, and only a caller with the token
		// gets a high one. A caller that names one itself would pass everybody else.
		delete(body, "priority")
		if p, ok := a.opts.Engine.Priority(r.Header, a.mayElevate(r.Header)); ok {
			body["priority"] = json.RawMessage(strconv.Itoa(p))
		}
		if raw, err = json.Marshal(body); err != nil {
			fail(w, http.StatusBadRequest, "invalid_json")
			return
		}
		cleanHeaders(r.Header)
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(raw)), int64(len(raw))
		r.Header.Set("Content-Length", strconv.Itoa(len(raw)))
		next.ServeHTTP(w, r)
	}
}

// readRequest is a guess, or the final call that may meet its answer. Authority
// must hold the session, epoch and branch: Seigo caches nothing without them.
type readRequest struct {
	effect.Call
	Authority          effect.Authority `json:"authority"`
	ObservationVersion string           `json:"observation_version,omitempty"`
}

// observation returns the name of the reviewed read that c is, or "".
func (a *Adapter) observation(c effect.Call) string {
	path, _, _ := strings.Cut(c.Path, "?")
	for _, o := range a.opts.Observational {
		if o.Target != c.Target {
			continue
		}
		prefix := strings.TrimRight(o.PathPrefix, "/")
		if o.Tool != "" && o.Tool == c.Tool ||
			o.PathPrefix != "" && c.Tool == "" && c.Method == http.MethodGet && (path == prefix || strings.HasPrefix(path, prefix+"/")) {
			return o.name()
		}
	}
	return ""
}

func (a *Adapter) read(draft bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		given, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if got := sha256.Sum256([]byte(given)); subtle.ConstantTimeCompare(got[:], a.token[:]) != 1 {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDraftBody))
		var req readRequest
		if err == nil {
			_, err = protocol.JCS(raw)
		}
		if err == nil {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.DisallowUnknownFields()
			err = d.Decode(&req)
		}
		if err == nil {
			err = errors.Join(req.Call.Validate(), req.Authority.Validate())
		}
		if err != nil || strings.ContainsAny(req.ObservationVersion, "\r\n") {
			fail(w, http.StatusBadRequest, "invalid_request")
			return
		}
		auth, session := effect.Authority{}, ""
		for k, v := range req.Authority {
			auth[http.CanonicalHeaderKey(k)] = v
		}
		if session = auth["X-Seigo-Session-Id"]; session == "" || auth["X-Seigo-Epoch"] == "" {
			fail(w, http.StatusBadRequest, "session_and_epoch_required")
			return
		}
		call := speculate.SpeculativeCall{SessionID: session, Tool: a.observation(req.Call)}
		if draft {
			err = a.gate.Admit(call)
		} else if _, ok := a.gate.Tools[call.Tool]; !ok {
			err = speculate.ErrSpeculativeMutation
		}
		if err != nil {
			status, code := http.StatusForbidden, "not_observational"
			if errors.Is(err, speculate.ErrSpeculationBudget) {
				status, code = http.StatusTooManyRequests, "draft_budget_exhausted"
			}
			fail(w, status, code)
			return
		}
		var extra []string
		if req.ObservationVersion != "" {
			extra = []string{speculate.HeaderObservationVersion, req.ObservationVersion}
		}
		res, err := a.opts.Seigo.Observe(r.Context(), req.Call, auth, extra...)
		if err != nil {
			fail(w, http.StatusBadGateway, "observation_failed")
			return
		}
		if draft {
			res.Value = nil // a guess: the harness asks again before using it
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(res)
	}
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": code})
}
