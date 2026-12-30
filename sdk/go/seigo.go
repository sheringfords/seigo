// Package seigo carries out an effect at most once under a claim from `seigo serve`:
// a SQL statement, an RPC, a message to a queue, or anything else that is no HTTP call
// that Seigo could send itself. It needs only the standard library.
//
//	client, err := seigo.New("http://127.0.0.1:7700", token)
//	transfer := seigo.Effect{Client: client, Target: "ledger", Action: "transfer", Input: input}
//	res, err := transfer.Do(ctx, "invoice-42", func(ctx context.Context, c seigo.Claim) (any, error) {
//		return insertTransfer(ctx, c.OperationKey, c.FenceToken)
//	}, func(ctx context.Context, c seigo.Claim) (seigo.Finding, error) {
//		return lookUpTransfer(ctx, c.OperationKey)
//	})
//
// Seigo cannot see what the function does. Do is safe because it never runs the
// function again while the outcome of an earlier attempt is unknown.
package seigo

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
	"strings"
	"time"
)

// Client talks to one `seigo serve`.
type Client struct {
	base, token string
	// HTTP sends the requests. Its CheckRedirect is not used: a redirect is an error, so
	// that neither the token nor a claim goes anywhere else.
	HTTP *http.Client
	// Timeout bounds each request, with its answer. It is 30 seconds if it is not set,
	// and a settlement takes at most settleTimeout of it. It has to be longer than a
	// claim may wait in line at the server.
	Timeout time.Duration
}

const (
	defaultTimeout = 30 * time.Second
	settleTimeout  = 10 * time.Second
)

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultTimeout
}

// New returns a client. token is that of the agent, or empty for a server without
// authentication. A token is not sent in clear text to another machine.
func New(baseURL, token string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("seigo: %q is not an http or https address", baseURL)
	}
	if ip := net.ParseIP(u.Hostname()); token != "" && u.Scheme != "https" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("seigo: a token needs https:// or a loopback address")
	}
	return &Client{base: u.String(), token: token, HTTP: &http.Client{}}, nil
}

// Effect is one kind of change at a target with worker: true.
type Effect struct {
	Client         *Client
	Target, Action string
	// Input is what the change is about. It is marshalled to a JSON object, which the
	// policy judges and the evidence covers.
	Input any
	// ResourceKey names what must not be changed by two at once.
	ResourceKey      string
	SearchAttributes map[string]string
	CallbackURL      string
}

// Claim is the right to carry out an effect once.
type Claim struct {
	RunID string
	// OperationKey is the same for every attempt. Store it with the change: the probe
	// finds the change by it, and a target that refuses a key twice needs no probe.
	OperationKey string
	// FenceToken grows with each claim of the same resource. A target that keeps the
	// highest one and refuses a lower one is safe from a worker that comes back late.
	// It is empty for a probe.
	FenceToken string
	Generation int64
	Timeout    time.Duration
}

// Func carries out the effect. Its result is stored as JSON and returned to every later
// caller with the same key.
//
// An error means that the outcome is unknown, unless it is a NotApplied. It has to end
// with its context.
type Func func(ctx context.Context, c Claim) (any, error)

// Probe looks whether the effect is there, by Claim.OperationKey. It only reads. An error
// means that it could not tell.
type Probe func(ctx context.Context, c Claim) (Finding, error)

// Verdict is what a probe found.
type Verdict string

const (
	Succeeded    Verdict = "succeeded"
	Failed       Verdict = "failed"           // the target refused it for good
	Absent       Verdict = "confirmed_absent" // the target does not have it
	Inconclusive Verdict = "inconclusive"
)

// Finding is the answer of a probe. Reason says what was read.
type Finding struct {
	Verdict  Verdict
	Reason   string
	Evidence map[string]any
}

// Result is a settled effect that succeeded.
type Result struct {
	RunID string
	State string
	// Value is what the function returned, as JSON. It is empty when a probe settled
	// the effect.
	Value json.RawMessage
	// Receipt is the signed evidence. `seigo verify` checks it without the server. Keep
	// the bytes as they are.
	Receipt []byte
	// Repeated is true if this call did not run the function.
	Repeated bool
}

var (
	// ErrApprovalRequired: a person has to approve the effect. Call Do again later.
	ErrApprovalRequired = errors.New("seigo: the effect waits for an approval")
	// ErrInFlight: somebody else holds the claim, or the resource. Call Do again later.
	ErrInFlight = errors.New("seigo: the effect is being carried out by another caller")
	// ErrUncertain: the effect may have happened. Do can be called again with the same
	// key, after RetryAfter: it probes, and does not repeat the effect blindly.
	ErrUncertain = errors.New("seigo: the outcome of the effect is unknown")
	// ErrFailed: the effect did not happen, and never will under this key.
	ErrFailed = errors.New("seigo: the effect did not happen")
	// ErrRefused: the effect was not carried out and never will be as it was asked for.
	// A policy, a grant or another check refused it, the request is not valid, or its key
	// was used for something else. Error.Code says which.
	ErrRefused = errors.New("seigo: the effect was refused")
)

// Error is every error of Do that comes from an answer of the server. errors.Is finds
// its kind, which is one of the errors above, or nil.
type Error struct {
	Kind   error
	Status int    // of the HTTP answer
	Code   string // the stable name of the error, such as idempotency_conflict
	// Outcome is what is known about the effect: done, failed, refused,
	// awaiting_approval, uncertain or retry. It is empty if the answer does not say.
	Outcome string
	// Retryable is true if the same call may be sent again.
	Retryable  bool
	Detail     string
	RunID      string
	RetryAfter time.Duration
	Cause      error // of the function or the probe
}

func (e *Error) Error() string {
	text := "seigo: the request failed"
	if e.Kind != nil {
		text = e.Kind.Error()
	}
	for _, s := range []string{e.Code, e.Detail} {
		if s != "" {
			text += ": " + s
		}
	}
	if e.Cause != nil {
		text += ": " + e.Cause.Error()
	}
	if e.RunID != "" {
		text += " (run " + e.RunID + ")"
	}
	return text
}

func (e *Error) Unwrap() []error {
	var out []error
	for _, err := range []error{e.Kind, e.Cause} {
		if err != nil {
			out = append(out, err)
		}
	}
	return out
}

type notApplied struct{ error }

func (e notApplied) Unwrap() error { return e.error }

// NotApplied marks an error of a Func that proves that nothing changed: a transaction
// that was rolled back, a request that was refused as invalid. A timeout or a broken
// connection is no such proof.
func NotApplied(err error) error { return notApplied{err} }

// answer is what the server says about an effect.
type answer struct {
	status    int
	Error     string `json:"error"`
	ErrorCode string `json:"code"`
	Retryable bool   `json:"retryable"`
	Detail    string `json:"detail"`
	Reason    string `json:"reason"`
	Decision  string `json:"decision"`
	// Outcome is one of the six values of a problem. Without EffectOutcome, which older
	// servers do not send, it is how the effect ended.
	Outcome       string          `json:"outcome"`
	EffectOutcome string          `json:"effect_outcome"`
	State         string          `json:"state"`
	RunID         string          `json:"run_id"`
	Key           string          `json:"operation_key"`
	Token         string          `json:"fence_token"`
	Owner         string          `json:"dispatch_owner"`
	Generation    int64           `json:"dispatch_generation"`
	TimeoutMS     int64           `json:"timeout_ms"`
	RetryMS       int64           `json:"retry_after_ms"`
	ServerTime    string          `json:"server_time"`
	TargetProbe   bool            `json:"target_probe"`
	Result        json.RawMessage `json:"result"`
	Receipt       string          `json:"receipt"`
}

func (a *answer) claim() Claim {
	return Claim{RunID: a.RunID, OperationKey: a.Key, FenceToken: a.Token, Generation: a.Generation, Timeout: time.Duration(a.TimeoutMS) * time.Millisecond}
}

func (a *answer) fail(kind, cause error) error {
	detail := a.Detail
	if detail == "" {
		detail = a.Reason
	}
	code, outcome := a.ErrorCode, ""
	if code == "" {
		code = a.Error
	}
	switch a.Outcome {
	case "done", "failed", "refused", "awaiting_approval", "uncertain", "retry":
		outcome = a.Outcome
	}
	return &Error{Kind: kind, Status: a.status, Code: code, Outcome: outcome, Retryable: a.Retryable, Detail: detail, RunID: a.RunID, RetryAfter: time.Duration(a.RetryMS) * time.Millisecond, Cause: cause}
}

// known is how the effect ended.
func (a *answer) known() string {
	if a.EffectOutcome != "" {
		return a.EffectOutcome
	}
	return a.Outcome
}

// end returns what the answer says when nothing more can be done now.
func (a *answer) end(repeated bool, cause error) (*Result, error) {
	switch a.known() {
	case "succeeded":
		return &Result{RunID: a.RunID, State: a.State, Value: a.Result, Receipt: []byte(a.Receipt), Repeated: repeated}, nil
	case "failed", "rolled_back":
		return nil, a.fail(ErrFailed, cause)
	case "uncertain":
		return nil, a.fail(ErrUncertain, cause)
	}
	switch {
	case a.Decision == "approval_required" || a.Error == "approval_required":
		return nil, a.fail(ErrApprovalRequired, cause)
	case a.Decision == "in_flight" || a.Error == "operation_in_flight" || a.Error == "resource_conflict":
		return nil, a.fail(ErrInFlight, cause)
	case a.Error == "lease_lost" || a.State == "UNCERTAIN" || a.State == "DISPATCHED":
		return nil, a.fail(ErrUncertain, cause)
	case a.status == http.StatusForbidden || a.Outcome == "refused":
		return nil, a.fail(ErrRefused, cause)
	}
	return nil, a.fail(nil, cause)
}

// Do carries out the effect once for key. fn runs only under a claim, and its outcome is
// settled with the evidence. If an earlier attempt ended without an outcome, probe
// says what became of it before anything is done again. probe may be nil: then the
// server decides alone, by the probe of the target or its effect class.
func (e Effect) Do(ctx context.Context, key string, fn Func, probe Probe) (*Result, error) {
	input := e.Input
	if input == nil {
		input = struct{}{}
	}
	body := map[string]any{"idempotency_key": key, "target": e.Target, "action": e.Action, "input": input}
	if e.ResourceKey != "" {
		body["resource_key"] = e.ResourceKey
	}
	if len(e.SearchAttributes) > 0 {
		body["search_attributes"] = e.SearchAttributes
	}
	if e.CallbackURL != "" {
		body["callback_url"] = e.CallbackURL
	}
	now, err := e.Client.post(ctx, "prepare", body)
	if err != nil {
		return nil, err
	}
	if now.Decision == "uncertain" && probe != nil && !now.TargetProbe {
		if now, err = e.Client.look(ctx, now, probe); err != nil {
			return nil, err
		}
	}
	// The server decides whether an unknown outcome allows another claim.
	if now.Decision != "claim" && now.Decision != "uncertain" {
		return now.end(true, nil)
	}
	got, err := e.Client.post(ctx, url.PathEscape(now.RunID)+"/claim", struct{}{})
	if err != nil {
		return nil, err
	}
	if got.status != http.StatusOK || got.Owner == "" {
		return got.end(true, nil)
	}
	return e.Client.carryOut(ctx, got, fn, probe)
}

// carryOut runs fn under a claim and settles it.
func (c *Client) carryOut(ctx context.Context, got *answer, fn Func, probe Probe) (*Result, error) {
	claim, settled := got.claim(), false
	defer func() {
		if !settled { // fn panicked: whoever recovers must not take this for a failure
			_, _ = c.settle(ctx, got, "uncertain", "the function panicked", nil)
		}
	}()
	inner, cancel := context.WithTimeout(ctx, claim.Timeout)
	value, failure := fn(inner, claim)
	cancel()
	outcome, reason, result := "succeeded", "", json.RawMessage(nil)
	if failure != nil {
		outcome, reason = "uncertain", failure.Error()
		if definite := (notApplied{}); errors.As(failure, &definite) {
			outcome = "failed"
		}
	} else if raw, err := json.Marshal(value); err == nil { // it happened, whatever it returned
		result = raw
	}
	settled = true
	now, err := c.settle(ctx, got, outcome, reason, result)
	if err != nil {
		return nil, &Error{Kind: ErrUncertain, Detail: "the outcome " + outcome + " could not be recorded", RunID: got.RunID, Cause: errors.Join(failure, err)}
	}
	if now.known() == "uncertain" && now.Error == "" && probe != nil && !now.TargetProbe && ctx.Err() == nil {
		if now, err = c.look(ctx, now, probe); err != nil {
			return nil, &Error{Kind: ErrUncertain, RunID: got.RunID, Cause: errors.Join(failure, err)}
		}
	}
	return now.end(false, failure)
}

// look asks the probe about an unknown outcome and reports what it found.
func (c *Client) look(ctx context.Context, now *answer, probe Probe) (*answer, error) {
	claim := now.claim()
	claim.FenceToken, claim.Generation = "", 0
	found, err := probe(ctx, claim)
	if err != nil {
		found = Finding{Verdict: Inconclusive, Reason: "the probe failed: " + err.Error()}
	}
	if found.Reason == "" {
		found.Reason = "the probe of the caller"
	}
	body := map[string]any{"verdict": found.Verdict, "reason": cut(found.Reason)}
	if len(found.Evidence) > 0 {
		body["evidence"] = found.Evidence
	}
	if now.ServerTime != "" {
		body["observed_after"] = now.ServerTime // the probe began after this answer came
	}
	got, err := c.post(ctx, url.PathEscape(now.RunID)+"/reconcile", body)
	if err == nil && got.RunID == "" {
		return nil, got.fail(nil, nil)
	}
	return got, err
}

// settleTries is how often a settlement is sent. The server takes a repetition for what
// it is. Each try has its own timeout, so an answer that never comes leaves time for the
// next one.
const settleTries = 4

// settle records an outcome, also when the caller has left.
func (c *Client) settle(ctx context.Context, claim *answer, outcome, reason string, result json.RawMessage) (*answer, error) {
	ctx = context.WithoutCancel(ctx)
	body := map[string]any{"dispatch_owner": claim.Owner, "dispatch_generation": claim.Generation, "outcome": outcome}
	if reason != "" || outcome != "succeeded" {
		if reason = cut(reason); reason == "" {
			reason = "no reason was given"
		}
		body["reason"] = reason
	}
	if len(result) > 0 {
		body["result"] = result
	}
	var got *answer
	var err error
	for try := range settleTries {
		if try > 0 {
			time.Sleep(time.Duration(try*try) * 100 * time.Millisecond)
		}
		got, err = c.postWithin(ctx, min(c.timeout(), settleTimeout), url.PathEscape(claim.RunID)+"/settle", body)
		if err != nil {
			continue
		}
		silent := got.status == http.StatusOK && got.known() == "" // it does not say what is recorded
		if !silent && got.status < 500 && got.status != http.StatusTooManyRequests {
			break
		}
		err = got.fail(nil, nil)
	}
	if err == nil && got.status != http.StatusOK && got.Error != "lease_lost" {
		if len(result) > 0 && got.status == http.StatusRequestEntityTooLarge { // the outcome counts more than the value
			return c.settle(ctx, claim, outcome, reason, nil)
		}
		err = got.fail(nil, nil)
	}
	return got, err
}

// maxReason is what the server takes.
const maxReason = 1000

func cut(s string) string {
	if len(s) > maxReason {
		s = strings.ToValidUTF8(s[:maxReason], "")
	}
	return strings.TrimSpace(s)
}

const maxAnswer = 64 << 20

func (c *Client) post(ctx context.Context, path string, body any) (*answer, error) {
	return c.postWithin(ctx, c.timeout(), path, body)
}

func (c *Client) postWithin(ctx context.Context, limit time.Duration, path string, body any) (*answer, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("seigo: the input is not JSON: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/effects/"+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	sender := http.Client{}
	if c.HTTP != nil {
		sender = *c.HTTP
	}
	sender.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := sender.Do(req)
	if err != nil {
		return nil, fmt.Errorf("seigo: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 { // nothing in it is an answer of Seigo
		return nil, &Error{Status: resp.StatusCode, Detail: "the server answered with a redirect, which is not followed"}
	}
	text, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, fmt.Errorf("seigo: %w", err)
	}
	out := &answer{status: resp.StatusCode}
	if err := json.Unmarshal(text, out); err != nil {
		return nil, fmt.Errorf("seigo: HTTP %d without a readable answer: %w", resp.StatusCode, err)
	}
	return out, nil
}
