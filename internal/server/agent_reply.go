package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// agentReply is the response writer of the routes that agents call, /proxy/ and
// /mcp/. An answer of Seigo's own (writeJSON, writeProblem) gets the agent
// feedback envelope there, and on /mcp/ it becomes a JSON-RPC response to the
// request's id: an MCP client cannot read anything else. What a target answered
// passes through unchanged.
type agentReply struct {
	http.ResponseWriter
	r     *http.Request
	mcp   bool
	body  []byte // the request, once it is read
	read  bool
	wrote bool
}

// maxUnreadRequest bounds the request that is read only to find its id, for an
// answer given before authentication.
const maxUnreadRequest = 64 << 10

func newAgentReply(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	mcp := strings.HasPrefix(r.URL.Path, "/mcp/")
	if !mcp && !strings.HasPrefix(r.URL.Path, "/proxy/") {
		return &controlReply{ResponseWriter: w, r: r}
	}
	return &agentReply{ResponseWriter: w, r: r, mcp: mcp}
}

func (a *agentReply) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// WriteHeader names the target as the author of each answer that Seigo did not mark as
// its own. The body cannot tell: a target may write what Seigo writes.
func (a *agentReply) WriteHeader(status int) {
	a.wrote = true
	if h := a.Header(); h.Get(headerAnswerStatus) == "" {
		h.Set(protocol.HeaderAnsweredBy, protocol.AnsweredByTarget)
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *agentReply) Write(b []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	return a.ResponseWriter.Write(b)
}

func (c *passthroughCapture) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// agentReplyOf finds the agentReply under w, or returns nil.
func agentReplyOf(w http.ResponseWriter) *agentReply {
	for {
		if a, ok := w.(*agentReply); ok {
			return a
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
}

// request returns the id and the method of the JSON-RPC request, as far as
// they can be read.
func (a *agentReply) request() (json.RawMessage, string) {
	if !a.read {
		a.read = true
		if a.r.Body != nil {
			a.body, _ = io.ReadAll(io.LimitReader(a.r.Body, maxUnreadRequest))
		}
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if json.Unmarshal(a.body, &req) != nil || protocol.MCPIDKey(req.ID) == "" {
		return nil, req.Method
	}
	return req.ID, req.Method
}

// answer writes an answer of Seigo's own. extra is a text of the target's that
// goes with it, on /mcp/ only.
func (a *agentReply) answer(status int, contentType string, body map[string]any, extra string) {
	h := a.Header()
	if _, framed := body["jsonrpc"]; framed && a.mcp { // a protocol fault
		if _, ok := body["id"]; !ok {
			body["id"] = nil
		}
		id, _ := body["id"].(json.RawMessage)
		a.writeRPC(status, protocol.MCPIDKey(id) != "", false, body)
		return
	}
	e := feedback.Read(status, h.Get("X-Seigo-State"), body)
	if e.RunID == "" {
		e.RunID = h.Get("X-Seigo-Run-Id")
	}
	e = e.OnServer()
	if e.Directive != feedback.RetrySame {
		h.Del("Retry-After") // it would say the opposite
	}
	if n, err := strconv.ParseInt(h.Get("Retry-After"), 10, 32); err == nil && n > 0 {
		e.RetryAfterMS = n * 1000
	}
	if !a.mcp {
		e.Extend(body)
		if status >= 400 {
			e.Problem(status, body)
			contentType = protocol.ContentTypeProblem
		}
		h.Set(headerAnswerStatus, strconv.Itoa(status))
		h.Set("Content-Type", contentType)
		a.WriteHeader(status)
		encodeJSON(a, body)
		return
	}
	id, method := a.request()
	a.writeRPC(status, id != nil, e.Directive == feedback.WaitForHuman, e.Respond(id, method == protocol.MCPToolsCall, extra))
}

// writeRPC writes a JSON-RPC response. Many MCP clients read the body of a 2xx
// answer only, so a client that announces the Streamable HTTP transport gets
// 200, and everyone gets 200 for a held call, which is not an error. 401 stays:
// clients start their login on it. 425 stays: a proxy in front sends the request
// again on it. X-Seigo-Status has the status that the
// answer stands for.
func (a *agentReply) writeRPC(status int, hasID, held bool, v any) {
	h := a.Header()
	h.Set(headerAnswerStatus, strconv.Itoa(status))
	h.Set("Content-Type", "application/json")
	streamable := strings.Contains(strings.ToLower(strings.Join(a.r.Header.Values("Accept"), ",")), "text/event-stream")
	if hasID && status != http.StatusUnauthorized && status != http.StatusTooEarly && (held || streamable) {
		status = http.StatusOK
	}
	a.WriteHeader(status)
	encodeJSON(a, v)
}

// headerAnswerStatus is set on /proxy/ and /mcp/ when the answer is Seigo's own. A target
// cannot set it: only the MCP transport headers of a target are copied.
const headerAnswerStatus = protocol.HeaderAnswerStatus

func encodeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// writePolicyDenied ends a call that the policy refused. The answer is made from the refusal
// that is stored with the run, so that a repeated call gets the same one.
func writePolicyDenied(w http.ResponseWriter, targetName string, target config.TargetConfig, runID, summary string, params map[string]any) {
	body := feedback.Denied(target.Disclosure(), targetName, summary, target.Policy, params)
	body["run_id"] = runID
	writeJSON(w, http.StatusForbidden, body)
}

// writeCircuitOpen refuses a call while calls to the target are paused. The
// numbers behind the limit stay with the operator.
func writeCircuitOpen(w http.ResponseWriter, runID string) {
	if w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "30")
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": feedback.CodeCircuitOpen, "run_id": runID})
}

// writeHeld answers a call that waits for approval.
func writeHeld(w http.ResponseWriter, targetName string, target config.TargetConfig, run store.RunRecord, res policy.Result) {
	var rules []string
	if target.Policy != nil {
		rules = target.Policy.RequireApprovalIf
	}
	body := feedback.Rule(target.Disclosure(), targetName, "approve", res.MatchedRule, rules)
	body["approval_required"], body["state"] = true, engine.StateAwaitingApproval
	body["run_id"], body["operation_key"] = run.ID, run.IdempotencyKey
	writeJSON(w, http.StatusAccepted, body)
}

// statusOfRefusal is the HTTP status that a refusal had when it was first given.
var statusOfRefusal = map[string]int{
	feedback.CodeCircuitOpen: http.StatusServiceUnavailable, "stale_epoch_replay": http.StatusConflict,
	"epoch_abandoned": http.StatusConflict, "invalid_guard_input": http.StatusBadRequest,
}

// writeRefusedBefore answers a repeated call that Seigo refused before it was
// sent. The run is FAILED, but nothing failed at the target: the caller is told
// what it was told the first time.
func writeRefusedBefore(w http.ResponseWriter, targetName string, target config.TargetConfig, run store.RunRecord, code string, body []byte) {
	w.Header().Del("X-Seigo-State")
	if code == feedback.CodePolicyDenied {
		params, _ := storedPolicyParams(run.Inputs, body)
		writePolicyDenied(w, targetName, target, run.ID, run.ErrorSummary, params)
		return
	}
	status, ok := statusOfRefusal[code]
	if !ok {
		status = http.StatusForbidden
	}
	writeJSON(w, status, map[string]any{"error": code, "run_id": run.ID})
}

const maxTargetText = 2000

// writeTargetAnswer writes what the target answered. An error page is not an
// answer that an MCP client can read, so on /mcp/ it goes into a response of
// Seigo's as text.
func writeTargetAnswer(w http.ResponseWriter, status int, contentType string, body []byte, isMCP bool) {
	if a := agentReplyOf(w); isMCP && a != nil && (status < 200 || status >= 300) && lastResponse(contentType, body) == nil {
		if id, _ := a.request(); id != nil {
			a.answer(status, "", map[string]any{"error": feedback.CodeTargetFailed}, targetText(body))
			return
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func targetText(body []byte) string {
	text := strings.TrimSpace(strings.ToValidUTF8(string(body), "�"))
	if text == "" {
		return ""
	}
	if len(text) > maxTargetText {
		text = strings.ToValidUTF8(text[:maxTargetText], "") + "..."
	}
	return "The target answered: " + text
}

// lastResponse returns the last JSON-RPC response in a body, or nil.
func lastResponse(contentType string, body []byte) []byte {
	msgs, ok := protocol.MCPMessages(contentType, body)
	if !ok {
		return nil
	}
	var last []byte
	for _, m := range msgs {
		if m.Method == "" && (len(m.Result) > 0 || len(m.Error) > 0) {
			last = m.Raw
		}
	}
	return last
}

// storedMCPAnswer returns the recorded answer to a tools/call as one JSON-RPC
// response to id, or nil if the record holds none. The record of a target that
// answered with an event stream is that stream.
func storedMCPAnswer(stored string, id json.RawMessage) []byte {
	raw := []byte(stored)
	contentType := "text/event-stream"
	if b := bytes.TrimSpace(raw); len(b) > 0 && b[0] == '{' {
		contentType = "application/json"
	}
	if msg := lastResponse(contentType, raw); msg != nil {
		return rewriteJSONRPCID(msg, id)
	}
	return nil
}
