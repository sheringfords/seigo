// Package effect is the HTTP client that the ecosystem adapters share. It
// sends one effect to a Seigo server under a caller-chosen idempotency key and
// says what the caller may do next.
//
// It lives outside the kernel: it holds an ordinary caller's token, and every
// decision (policy, lease, IFC, approval, evidence) is the server's. A bug here
// can lose or misreport an answer. It cannot let an effect through.
package effect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
)

// Outcome says what the caller may do next. Every resend uses the same key.
type Outcome string

const (
	// Done: the effect happened, or a read was answered.
	Done Outcome = "done"
	// AwaitingApproval: nothing was sent. Send the call again after a person
	// approved the run.
	AwaitingApproval Outcome = "awaiting_approval"
	// Retry: no answer about the effect. It may be running, or Seigo could not
	// be reached. Sending the same key again is safe.
	Retry Outcome = "retry"
	// Uncertain: the effect was sent and may have happened. The caller must
	// neither treat it as failed nor use a new key. Sending the same key again
	// makes Seigo probe the target.
	Uncertain Outcome = "uncertain"
	// Failed: the run ended without the effect. This key is used up.
	Failed Outcome = "failed"
	// Refused: Seigo did not admit the call. Sending it again gives the same
	// answer until its rules or the caller's authority change.
	Refused Outcome = "refused"
)

// Result is the outcome of one call.
type Result struct {
	Outcome Outcome `json:"outcome"`
	RunID   string  `json:"run_id,omitempty"`
	State   string  `json:"state,omitempty"`
	// Code and Detail are Seigo's reason, when it gave one.
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Deduplicated: an earlier call with this key had the effect.
	Deduplicated bool `json:"deduplicated,omitempty"`
	// Durable is true when the call has a Seigo run. A read has none.
	Durable bool `json:"durable"`
	Status  int  `json:"status,omitempty"`
	// Cached: Seigo answered a read from its own scoped cache, after checking
	// the caller's authority again.
	Cached bool `json:"cached,omitempty"`
	// Value is the target's answer: JSON, or a JSON string of another body.
	Value json.RawMessage `json:"value,omitempty"`
}

// Call is one effect: an MCP tool call, or an HTTP request below the target's
// base URL.
type Call struct {
	Target string `json:"target"`
	// Tool and Arguments make it an MCP tool call.
	Tool      string          `json:"tool,omitempty"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
	// Method, Path and Body make it an HTTP request. Path may have a query.
	Method string          `json:"method,omitempty"`
	Path   string          `json:"path,omitempty"`
	Body   json.RawMessage `json:"body,omitempty"`
}

var (
	targetName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	callKey    = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,200}$`)

	// ErrCall means that the call is not well formed. Nothing was sent.
	ErrCall = errors.New("effect: invalid call")
)

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// Validate refuses a call whose path could leave the target, or that is two
// kinds of call at once.
func (c Call) Validate() error {
	bad := func(format string, a ...any) error { return fmt.Errorf("%w: "+format, append([]any{ErrCall}, a...)...) }
	if !targetName.MatchString(c.Target) {
		return bad("invalid target name")
	}
	if c.Tool != "" {
		if c.Method != "" || c.Path != "" || len(c.Body) > 0 {
			return bad("a tool call has no method, path or body")
		}
		if args := bytes.TrimSpace(c.Arguments); len(args) > 0 && (args[0] != '{' || !json.Valid(args)) {
			return bad("arguments must be a JSON object")
		}
		return nil
	}
	if len(c.Arguments) > 0 {
		return bad("arguments need a tool")
	}
	if !methods[c.Method] {
		return bad("unknown method %q", c.Method)
	}
	path, _, _ := strings.Cut(c.Path, "?")
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(c.Path, "\\#\r\n\t ") || strings.Contains(path, "//") || strings.Contains(path, "%") {
		return bad("path must start with / and must not contain //, %%, \\, # or spaces")
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return bad("path must not contain . or .. segments")
		}
	}
	if len(c.Body) > 0 && !json.Valid(c.Body) {
		return bad("body must be JSON")
	}
	return nil
}

// Authority is what a call may use, as Seigo request headers. The adapter's
// operator or harness sets it. Code that asks for calls never does.
type Authority map[string]string

var authorityHeaders = map[string]bool{
	"X-Seigo-Lease": true, "X-Seigo-Session-Id": true, "X-Seigo-Epoch": true, "X-Seigo-Branch-Id": true,
	"X-Seigo-Parent-Run-Id": true, "X-Seigo-Resource-Key": true, "X-Seigo-Git-Intent": true,
	"X-Seigo-Git-Lease-Id": true, "X-Seigo-Ifc-Session": true, "X-Seigo-Ifc-Scope": true,
	"X-Seigo-Ifc-Envelope": true, "X-Seigo-Ifc-Exceptions": true, "X-Seigo-Taint-Labels": true,
	"X-Seigo-Agent-Id": true, "Mcp-Session-Id": true, "Mcp-Protocol-Version": true,
}

// Validate refuses headers that an adapter sets itself or that Seigo does not
// read as authority, so that a misspelt lease header is an error, not a call
// without a lease.
func (a Authority) Validate() error {
	for k, v := range a {
		if !authorityHeaders[http.CanonicalHeaderKey(k)] {
			return fmt.Errorf("%w: %q is not an authority header", ErrCall, k)
		}
		if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("%w: authority header %q is empty or has a line break", ErrCall, k)
		}
	}
	return nil
}

// Client talks to one Seigo server as one principal.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// maxAnswer bounds what is read of an answer.
const maxAnswer = 16 << 20

// NewClient checks the server's address. It must be https, or http on a
// loopback IP address, because the token travels with every call.
func NewClient(server, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(server), "/"))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("effect: the Seigo address must be scheme://host[:port]")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip != nil && ip.IsLoopback()) {
		return nil, errors.New("effect: the Seigo address must be https, or http on a loopback IP address")
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	return &Client{base: u.String(), token: strings.TrimSpace(token), http: &http.Client{Timeout: timeout,
		// A redirect would carry the token elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Do sends call under key. The error is about the call itself. Everything that
// happens after sending is a Result, so that no caller mistakes a lost answer
// for a failure.
func (c *Client) Do(ctx context.Context, key string, call Call, auth Authority, extra ...string) (Result, error) {
	if err := errors.Join(call.Validate(), auth.Validate()); err != nil {
		return Result{}, err
	}
	if !callKey.MatchString(key) {
		return Result{}, fmt.Errorf("%w: invalid key", ErrCall)
	}
	method, path, body := call.Method, "/proxy/"+call.Target+call.Path, []byte(call.Body)
	if call.Tool != "" {
		args := call.Arguments
		if len(bytes.TrimSpace(args)) == 0 {
			args = json.RawMessage("{}")
		}
		var err error
		if body, err = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": protocol.MCPToolsCall,
			"params": map[string]any{"name": call.Tool, "arguments": args}}); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrCall, err)
		}
		method, path = http.MethodPost, "/mcp/"+call.Target
	}
	h := http.Header{}
	for k, v := range auth {
		h.Set(k, v)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		h.Set(extra[i], extra[i+1])
	}
	h.Set("X-Seigo-Key", key)
	resp, raw, err := c.send(ctx, method, path, h, body)
	if err != nil {
		return Result{Outcome: Retry, Code: "seigo_unreachable", Detail: "no answer from Seigo"}, nil
	}
	return classify(resp, raw, call.Tool != ""), nil
}

// Observe sends a call that must not have an effect. Seigo alone decides which
// calls are reads, by its configuration. A read never uses a key. Any other call
// is refused before it is admitted, because its two keys disagree. So a wrong
// idea of what is a read costs an error here and never an effect.
func (c *Client) Observe(ctx context.Context, call Call, auth Authority, extra ...string) (Result, error) {
	r, err := c.Do(ctx, "observe-only", call, auth, append(extra, "Idempotency-Key", "observe-only-refuse-effects")...)
	if err == nil && r.Durable {
		return r, errors.New("effect: Seigo admitted an observation as an effect")
	}
	return r, err
}

// StatusError is the refusal of a Seigo server.
type StatusError struct {
	Status  int
	Message string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("effect: Seigo answered %d: %s", e.Status, e.Message)
}

// JSON sends a request to one of Seigo's own routes. extra are more headers, as
// names and values.
func (c *Client) JSON(ctx context.Context, method, path string, in any, out any, extra ...string) (int, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return 0, err
		}
	}
	h := http.Header{}
	for i := 0; i+1 < len(extra); i += 2 {
		h.Set(extra[i], extra[i+1])
	}
	resp, raw, err := c.send(ctx, method, path, h, body)
	if err != nil {
		return 0, err
	}
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("effect: unreadable answer: %w", err)
		}
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return resp.StatusCode, &StatusError{Status: resp.StatusCode, Message: e.Error}
	}
	return resp.StatusCode, nil
}

func (c *Client) send(ctx context.Context, method, path string, h http.Header, body []byte) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header = h
	if len(body) > 0 {
		h.Set("Content-Type", "application/json")
	}
	h.Set("Accept", "application/json, text/event-stream")
	if c.token != "" {
		h.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err == nil && len(raw) > maxAnswer {
		err = errors.New("effect: answer too large")
	}
	return resp, raw, err
}

// settledConflicts are 409 answers that sending the same call again will not
// change. Any other 409 passes: a lock, a lost lease, a run in flight.
var settledConflicts = map[string]bool{
	"manifest_drift":     true,
	"stale_epoch_replay": true, "epoch_abandoned": true, "business_intent_replanned": true,
	"stored_request_corrupt": true, "semantic_snapshot_drift": true, "idempotency_conflict": true,
}

// classify reads the outcome from X-Seigo-State, which only Seigo sets. The
// body is Seigo's own only when that header does not say that the target
// answered, so a target cannot fake a state or an error code.
func classify(resp *http.Response, raw []byte, mcp bool) Result {
	h := resp.Header
	r := Result{RunID: h.Get("X-Seigo-Run-Id"), State: h.Get("X-Seigo-State"), Status: resp.StatusCode,
		Deduplicated: h.Get("X-Seigo-Deduplicated") == "true", Cached: h.Get("X-Seigo-Speculation-Cache") == "hit"}
	r.Durable = r.State != ""
	status, raw := feedback.Unframe(h, resp.StatusCode, raw)
	r.Status = status
	ok := status >= 200 && status < 300
	own := func() {
		var b struct {
			Error  json.RawMessage `json:"error"`
			Detail string          `json:"detail"`
			Say    string          `json:"message"`
			Reason string          `json:"reason"`
			RunID  string          `json:"run_id"`
			State  string          `json:"state"`
		}
		_ = json.Unmarshal(raw, &b)
		var rpc struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b.Error, &r.Code) != nil && json.Unmarshal(b.Error, &rpc) == nil {
			r.Code, r.Detail = "rejected", rpc.Message
		}
		if b.Detail != "" {
			r.Detail = b.Detail
		} else if b.Reason != "" {
			r.Detail = b.Reason
		} else if b.Say != "" {
			r.Detail = b.Say
		}
		if r.RunID == "" {
			r.RunID = b.RunID
		}
		r.Durable = r.Durable || b.RunID != ""
	}
	switch r.State {
	case "REPORTED_SUCCESS", "VERIFIED":
		r.Outcome, r.Value = Done, answer(h.Get("Content-Type"), raw, mcp)
		return r
	case "RECONCILED":
		own()
		if r.Outcome = Failed; ok {
			r.Outcome = Done
		}
		return r
	case "FAILED":
		r.Outcome, r.Value = Failed, answer(h.Get("Content-Type"), raw, mcp)
		return r
	case "AWAITING_APPROVAL":
		own()
		r.Outcome = AwaitingApproval
		return r
	case "UNCERTAIN":
		own()
		r.Outcome = Uncertain
		return r
	case "":
		if ok { // a read, which has no run
			r.Outcome, r.Value = Done, answer(h.Get("Content-Type"), raw, mcp)
			return r
		}
	}
	own()
	switch s := status; {
	case s == http.StatusConflict && !settledConflicts[r.Code], s == http.StatusRequestTimeout, s == http.StatusTooManyRequests, s >= 500:
		r.Outcome = Retry
	default:
		r.Outcome = Refused
	}
	return r
}

// answer returns the target's answer as JSON: for MCP the JSON-RPC result.
func answer(contentType string, raw []byte, mcp bool) json.RawMessage {
	if mcp {
		if strings.HasPrefix(strings.ToLower(contentType), "text/event-stream") {
			raw = LastEvent(raw)
		}
		var env struct {
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(raw, &env) == nil {
			if len(env.Result) > 0 {
				return env.Result
			}
			if len(env.Error) > 0 {
				return env.Error
			}
		}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if json.Valid(raw) {
		return raw
	}
	b, _ := json.Marshal(string(raw))
	return b
}

// LastEvent returns the data of the last event that answers a request.
func LastEvent(raw []byte) []byte {
	var out []byte
	for _, ev := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n\n") {
		var data []string
		for _, line := range strings.Split(ev, "\n") {
			if d, ok := strings.CutPrefix(line, "data:"); ok {
				data = append(data, strings.TrimPrefix(d, " "))
			}
		}
		joined := []byte(strings.Join(data, "\n"))
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(joined, &env) == nil && len(env.ID) > 0 && env.Method == "" {
			out = joined
		}
	}
	return out
}
