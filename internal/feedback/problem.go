package feedback

import (
	"net/http"

	"github.com/sheringfords/seigo/internal/protocol"
)

// Codes that only the control plane uses.
const (
	CodeNotFound        = "not_found"
	CodeConflict        = "conflict"
	CodePayloadTooLarge = "payload_too_large"
	CodeNotImplemented  = "not_implemented"
	CodeServerError     = "server_error"
)

// ReadControl turns an error answer of the control plane, which is everything but
// /proxy/ and /mcp/, into an envelope. again says that the request changes nothing the
// second time: a read, or a request about an effect.
func ReadControl(status int, again bool, body map[string]any) Envelope {
	text := func(k string) string { v, _ := body[k].(string); return v }
	raw := text("error")
	e := Envelope{V: 1, RunID: text("run_id"), State: text("state"), Code: raw}
	known, listed := codes[raw]
	if !codeForm.MatchString(raw) {
		e.Code, e.Message = controlCode(status), raw
	}
	switch {
	case raw == CodeInternal || !listed && status >= 500 && status != http.StatusNotImplemented:
		// Nobody knows how far a change came. What it did, if anything, is in the state
		// that the caller can read.
		if e.Directive = OutcomeUnknown; again || status == http.StatusServiceUnavailable {
			e.Directive = RetrySame
		}
	case listed:
		e.Directive = known.directive
	case status == http.StatusRequestTimeout, status == http.StatusTooEarly, status == http.StatusTooManyRequests:
		e.Directive = RetrySame
	default:
		e.Directive = FixCall
	}
	e.Outcome = outcomes[e.Directive]
	if e.Message == "" && listed && raw != CodeInternal {
		e.Message = known.message
	}
	return e
}

func controlCode(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return CodeUnauthorized
	case http.StatusForbidden:
		return CodeRefused
	case http.StatusNotFound:
		return CodeNotFound
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return CodeConflict
	case http.StatusRequestEntityTooLarge:
		return CodePayloadTooLarge
	case http.StatusNotImplemented:
		return CodeNotImplemented
	}
	if status >= 500 {
		return CodeServerError
	}
	return CodeInvalidRequest
}

// Problem makes body, an error answer, a problem (RFC 9457). What body has already
// stays, except that the status is the one of the answer. A body gives its own outcome
// as a protocol.Outcome: an "outcome" of another type is another thing.
func (e Envelope) Problem(status int, body map[string]any) {
	set := func(k, v string) {
		if have, _ := body[k].(string); have == "" && v != "" {
			body[k] = v
		}
	}
	set("type", protocol.ProblemType(e.Code))
	set("title", protocol.ProblemTitle(e.Code))
	set("detail", e.Message)
	set("detail", protocol.ProblemTitle(e.Code)+".")
	set("error", e.Code)
	body["status"], body["code"] = status, e.Code
	if own, ok := body["outcome"].(protocol.Outcome); ok {
		e.Outcome = own
	}
	body["outcome"], body["retryable"] = e.Outcome, e.Outcome == Retry
}
