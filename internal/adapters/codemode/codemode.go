// Package codemode puts Seigo between a code-mode sandbox and the tools that
// the code in it calls (programmatic tool calling: the model writes one program
// that makes many tool calls).
//
// Without it the harness sees one action, "run this program", and one approval
// covers every effect in the program. The gateway makes each call its own Seigo
// effect, with its own key, policy decision, lease and IFC check, approval and
// evidence.
//
// The harness registers an execution: which code, which tools, how many calls,
// until when, and under which authority. The sandbox gets a token for that
// execution and nothing else. It can name a tool, arguments and a call number.
// It cannot choose the idempotency key, the principal, the lease or the labels.
//
// The gateway is a separate process outside the kernel. It decides nothing that
// Seigo decides; its own checks only narrow what the sandbox may ask for.
package codemode

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/protocol"
)

const (
	maxCallsLimit = 10_000
	maxExecutions = 10_000
	defaultTTL    = 10 * time.Minute
	maxTTL        = 24 * time.Hour
	maxBody       = 4 << 20
)

// Allow names calls that an execution may make: one tool, or one method below
// a path.
type Allow struct {
	Target     string `json:"target"`
	Tool       string `json:"tool,omitempty"`
	Method     string `json:"method,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
}

func (a Allow) matches(c effect.Call) bool {
	if a.Target != c.Target {
		return false
	}
	if a.Tool != "" || c.Tool != "" {
		return a.Tool == c.Tool
	}
	path, _, _ := strings.Cut(c.Path, "?")
	prefix := strings.TrimRight(a.PathPrefix, "/")
	return a.Method == c.Method && (path == prefix || strings.HasPrefix(path, prefix+"/"))
}

// Registration is what the harness says about one run of generated code.
type Registration struct {
	// ExecutionID names the run. The harness keeps it when it runs the same
	// code again, after a crash or an approval: that is what makes the earlier
	// calls answer from Seigo's record and not happen twice.
	ExecutionID string `json:"execution_id"`
	// CodeSHA256 is the digest of the code. Other code needs another ID.
	CodeSHA256          string            `json:"code_sha256"`
	ToolManifestDigests map[string]string `json:"tool_manifest_digests,omitempty"`
	Allow               []Allow           `json:"allow"`
	MaxCalls            int               `json:"max_calls"`
	TTLSeconds          int               `json:"ttl_seconds,omitempty"`
	Authority           effect.Authority  `json:"authority,omitempty"`
}

var (
	executionID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (r Registration) validate() error {
	switch {
	case !executionID.MatchString(r.ExecutionID):
		return errors.New("execution_id must be 1 to 100 letters, digits, dots, dashes or underscores")
	case !sha256Hex.MatchString(r.CodeSHA256):
		return errors.New("code_sha256 must be 64 lower-case hex digits")
	case r.MaxCalls < 1 || r.MaxCalls > maxCallsLimit:
		return fmt.Errorf("max_calls must be 1 to %d", maxCallsLimit)
	case r.TTLSeconds < 0 || r.TTLSeconds > int(maxTTL/time.Second):
		return fmt.Errorf("ttl_seconds must be at most %d", int(maxTTL/time.Second))
	case len(r.Allow) == 0:
		return errors.New("allow must name at least one tool or route")
	}
	for target, digest := range r.ToolManifestDigests {
		if target == "" || !strings.HasPrefix(digest, "tm1:") || !sha256Hex.MatchString(strings.TrimPrefix(digest, "tm1:")) {
			return errors.New("invalid tool_manifest_digests")
		}
	}
	for i, a := range r.Allow {
		c := effect.Call{Target: a.Target, Tool: a.Tool, Method: a.Method, Path: a.PathPrefix}
		if err := c.Validate(); err != nil || strings.Contains(a.PathPrefix, "?") {
			return fmt.Errorf("allow[%d] must have a target and either a tool or a method and a path_prefix without a query", i)
		}
	}
	return r.Authority.Validate()
}

// TxID groups the execution's runs in Seigo. An operator who quarantines it
// stops every later call of the execution.
func (r Registration) TxID() string { return "codemode-" + r.ExecutionID + "-" + r.CodeSHA256[:16] }

// Key is the idempotency key of call number seq. It does not depend on the
// code or the arguments: when another program, or a program that took another
// path, reaches the same number with other arguments, Seigo refuses the call.
func Key(executionID string, seq int) string {
	h := sha256.Sum256([]byte("seigo-codemode-v1\x00" + executionID + "\x00" + strconv.Itoa(seq)))
	return "cm1_" + hex.EncodeToString(h[:])
}

type callRecord struct {
	Seq     int            `json:"seq"`
	Target  string         `json:"target"`
	Tool    string         `json:"tool,omitempty"`
	Route   string         `json:"route,omitempty"`
	RunID   string         `json:"run_id,omitempty"`
	Outcome effect.Outcome `json:"outcome,omitempty"`
	Code    string         `json:"code,omitempty"`

	digest string
}

type execution struct {
	reg     Registration
	token   [32]byte // SHA-256 of the sandbox's token
	expires time.Time
	revoked bool
	halted  string // set once and final: the program left its recorded path
	calls   map[int]*callRecord
}

// Gateway serves the harness and the sandboxes.
type Gateway struct {
	client  *effect.Client
	control [32]byte
	now     func() time.Time

	mu    sync.Mutex
	execs map[string]*execution
	// byToken holds the same executions by the SHA-256 of their token. A
	// caller cannot steer that digest, so how long a lookup takes tells nothing
	// about a token.
	byToken map[[32]byte]*execution
}

func (g *Gateway) put(e *execution) {
	g.drop(e.reg.ExecutionID) // its old token stops working
	g.execs[e.reg.ExecutionID], g.byToken[e.token] = e, e
}

func (g *Gateway) drop(id string) {
	if e := g.execs[id]; e != nil {
		delete(g.byToken, e.token)
		delete(g.execs, id)
	}
}

// New returns a gateway. controlToken is the harness's and must not reach a
// sandbox.
func New(client *effect.Client, controlToken string, now func() time.Time) (*Gateway, error) {
	if len(controlToken) < 32 {
		return nil, errors.New("codemode: the control token must have at least 32 characters")
	}
	if now == nil {
		now = time.Now
	}
	return &Gateway{client: client, control: sha256.Sum256([]byte(controlToken)), now: now,
		execs: map[string]*execution{}, byToken: map[[32]byte]*execution{}}, nil
}

// Handler serves /v1/executions to the harness and /v1/call to sandboxes.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/executions", g.harness(g.handleRegister))
	mux.HandleFunc("GET /v1/executions/{id}", g.harness(g.handleGet))
	mux.HandleFunc("DELETE /v1/executions/{id}", g.harness(g.handleRevoke))
	mux.HandleFunc("POST /v1/call", g.handleCall)
	return mux
}

func bearer(r *http.Request) [32]byte {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return sha256.Sum256([]byte(t))
}

func (g *Gateway) harness(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if got := bearer(r); subtle.ConstantTimeCompare(got[:], g.control[:]) != 1 {
			refuse(w, http.StatusUnauthorized, "unauthorized", "the control token is missing or wrong")
			return
		}
		next(w, r)
	}
}

func (g *Gateway) handleRegister(w http.ResponseWriter, r *http.Request) {
	var reg Registration
	if err := decode(w, r, &reg); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := reg.validate(); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_registration", err.Error())
		return
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		refuse(w, http.StatusInternalServerError, "no_randomness", "")
		return
	}
	token := "cmx_" + base64.RawURLEncoding.EncodeToString(secret)
	ttl := time.Duration(reg.TTLSeconds) * time.Second
	if ttl == 0 {
		ttl = defaultTTL
	}
	now := g.now()

	g.mu.Lock()
	defer g.mu.Unlock()
	if old := g.execs[reg.ExecutionID]; old != nil && (old.reg.CodeSHA256 != reg.CodeSHA256 || !maps.Equal(old.reg.ToolManifestDigests, reg.ToolManifestDigests)) {
		refuse(w, http.StatusConflict, "execution_code_changed", "this execution_id belongs to other code; use a new one")
		return
	}
	if g.execs[reg.ExecutionID] == nil && len(g.execs) >= maxExecutions {
		for id, e := range g.execs {
			if !now.Before(e.expires) {
				g.drop(id)
			}
		}
		if len(g.execs) >= maxExecutions {
			refuse(w, http.StatusServiceUnavailable, "too_many_executions", "")
			return
		}
	}
	// Registering again starts the program over. The old token stops working
	// and the calls are checked against Seigo's record, not this process's.
	e := &execution{reg: reg, token: sha256.Sum256([]byte(token)), expires: now.Add(ttl), calls: map[int]*callRecord{}}
	g.put(e)
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusCreated, map[string]any{"execution_id": reg.ExecutionID, "token": token, "tx_id": reg.TxID(),
		"expires_at": e.expires.UTC().Format(time.RFC3339)})
}

func (g *Gateway) handleGet(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.execs[r.PathValue("id")]
	if e == nil {
		refuse(w, http.StatusNotFound, "not_found", "")
		return
	}
	calls := make([]callRecord, 0, len(e.calls))
	for _, c := range e.calls {
		calls = append(calls, *c)
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].Seq < calls[j].Seq })
	reply(w, http.StatusOK, map[string]any{"execution_id": e.reg.ExecutionID, "code_sha256": e.reg.CodeSHA256, "tool_manifest_digests": e.reg.ToolManifestDigests, "tx_id": e.reg.TxID(),
		"expires_at": e.expires.UTC().Format(time.RFC3339), "revoked": e.revoked, "halted": e.halted, "waiting_for": e.waiting(), "calls": calls})
}

func (g *Gateway) handleRevoke(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.execs[r.PathValue("id")]
	if e == nil {
		refuse(w, http.StatusNotFound, "not_found", "")
		return
	}
	e.revoked = true
	reply(w, http.StatusOK, map[string]any{"execution_id": e.reg.ExecutionID, "revoked": true})
}

// waiting returns the lowest call that is uncertain or waits for approval, or 0.
func (e *execution) waiting() int {
	low := 0
	for seq, c := range e.calls {
		if (c.Outcome == effect.Uncertain || c.Outcome == effect.AwaitingApproval) && (low == 0 || seq < low) {
			low = seq
		}
	}
	return low
}

type callRequest struct {
	Seq int `json:"seq"`
	effect.Call
}

func (g *Gateway) handleCall(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	var req callRequest
	if err := decode(w, r, &req); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := req.Call.Validate(); err != nil {
		refuse(w, http.StatusBadRequest, "invalid_call", err.Error())
		return
	}
	raw, err := json.Marshal(req.Call)
	if err == nil {
		raw, err = protocol.JCS(raw)
	}
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_call", "the arguments have no canonical form: "+err.Error())
		return
	}
	sum := sha256.Sum256(raw)

	e, status, code, detail := g.admit(token, req, hex.EncodeToString(sum[:]))
	if code != "" {
		refuse(w, status, code, detail)
		return
	}
	// The sandbox may hang up. The outcome is still recorded.
	extra := []string{"X-Seigo-Tx-Id", e.reg.TxID(), "X-Seigo-Code-Mode", "true"}
	if req.Tool != "" {
		if digest := e.reg.ToolManifestDigests[req.Target]; digest != "" {
			extra = append(extra, "X-Seigo-Tool-Manifest", digest)
		}
	}
	res, err := g.client.Do(context.WithoutCancel(r.Context()), Key(e.reg.ExecutionID, req.Seq), req.Call, e.reg.Authority, extra...)
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_call", err.Error())
		return
	}
	g.mu.Lock()
	c := e.calls[req.Seq]
	c.Outcome, c.RunID, c.Code = res.Outcome, res.RunID, res.Code
	if res.Code == "idempotency_conflict" {
		e.halted = divergedDetail(req.Seq)
	}
	g.mu.Unlock()
	reply(w, http.StatusOK, res)
}

func divergedDetail(seq int) string {
	return fmt.Sprintf("call %d is not the call that this execution made before under that number", seq)
}

// admit applies the execution's own limits.
func (g *Gateway) admit(token [32]byte, req callRequest, digest string) (e *execution, status int, code, detail string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e = g.byToken[token]; e == nil {
		return nil, http.StatusUnauthorized, "unauthorized", "unknown execution token"
	}
	if e.revoked || !g.now().Before(e.expires) {
		return nil, http.StatusForbidden, "execution_ended", "the execution was revoked or has expired"
	}
	if e.halted != "" {
		return nil, http.StatusConflict, "execution_diverged", e.halted
	}
	if req.Seq < 1 || req.Seq > e.reg.MaxCalls {
		return nil, http.StatusForbidden, "call_budget_exhausted", fmt.Sprintf("seq must be 1 to %d", e.reg.MaxCalls)
	}
	allowed := false
	for _, a := range e.reg.Allow {
		allowed = allowed || a.matches(req.Call)
	}
	if !allowed {
		return nil, http.StatusForbidden, "tool_not_allowed", "the execution was not registered for this call"
	}
	if old := e.calls[req.Seq]; old != nil && old.digest != digest {
		e.halted = divergedDetail(req.Seq)
		return nil, http.StatusConflict, "execution_diverged", e.halted
	}
	// What comes after an unsettled effect may rest on it.
	if w := e.waiting(); w != 0 && req.Seq > w {
		return nil, http.StatusConflict, "execution_waiting", fmt.Sprintf("call %d is %s; repeat it until it settles", w, e.calls[w].Outcome)
	}
	if e.calls[req.Seq] == nil {
		route := ""
		if req.Tool == "" {
			path, _, _ := strings.Cut(req.Path, "?")
			route = req.Method + " " + path
		}
		e.calls[req.Seq] = &callRecord{Seq: req.Seq, Target: req.Target, Tool: req.Tool, Route: route, digest: digest}
	}
	return e, 0, "", ""
}

// decode reads one strict JSON object, with a single meaning for every parser.
func decode(w http.ResponseWriter, r *http.Request, out any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return errors.New("the body is too large or unreadable")
	}
	if _, err := protocol.JCS(raw); err != nil {
		return fmt.Errorf("ambiguous or invalid JSON: %w", err)
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, code, detail string) {
	reply(w, status, map[string]any{"outcome": effect.Refused, "code": code, "detail": detail})
}
