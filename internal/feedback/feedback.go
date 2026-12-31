// Package feedback writes what an agent is told when Seigo, and not the target,
// answers a call.
//
// An agent acts on the first clear instruction that it reads. Every answer
// therefore carries one directive from a closed list and one fixed sentence for
// its code. Thresholds, rule texts, the reasons of a risk classifier and
// commands for operators never reach that sentence: the rule is described only
// as far as the target's disclosure setting allows, and a command for a human
// travels in a field of its own.
package feedback

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// Outcome says what is known about the effect.
type Outcome = protocol.Outcome

const (
	Done             = protocol.OutcomeDone
	Failed           = protocol.OutcomeFailed
	Refused          = protocol.OutcomeRefused
	AwaitingApproval = protocol.OutcomeAwaitingApproval
	Uncertain        = protocol.OutcomeUncertain
	Retry            = protocol.OutcomeRetry
)

// Directive says what the agent does next.
type Directive string

const (
	UseResult           Directive = "done"
	WaitForHuman        Directive = "wait_for_human"
	RetrySame           Directive = "retry_same"
	OutcomeUnknown      Directive = "do_not_retry_outcome_unknown"
	FixCall             Directive = "fix_call"
	ChooseOtherApproach Directive = "choose_other_approach"
	StopSession         Directive = "stop_session"
	TargetFailed        Directive = "failed"
)

// Codes that Seigo's transports use by name.
const (
	CodeApprovalRequired  = "approval_required"
	CodeOutcomeUnknown    = "uncertain_outcome"
	CodeBlockedReplay     = "blocked_blind_replay"
	CodePolicyDenied      = "policy_denied"
	CodeMissingOperand    = "missing_operand"
	CodeCircuitOpen       = "circuit_breaker_open"
	CodeUnknownTool       = "unknown_tool"
	CodeUnknownTarget     = "unknown_target"
	CodeInFlight          = "operation_in_flight"
	CodeTargetFailed      = "target_failed"
	CodeUnauthorized      = "unauthorized"
	CodeUnreachable       = "seigo_unreachable"
	CodeInternal          = "seigo_internal_error"
	CodeOverloaded        = "seigo_overloaded"
	CodeMisconfigured     = "seigo_misconfigured"
	CodeAnswerTooLarge    = "answer_too_large"
	CodeInvalidRequest    = "invalid_request"
	CodeInvalidOccurrence = "invalid_occurrence"
	// CodeInvalidAttribute refuses a call whose X-Seigo-Attr-* headers do not fit search_attributes.
	CodeInvalidAttribute = "invalid_search_attribute"
	// CodeInvalidCallback refuses a call whose X-Seigo-Callback-URL is not in callback_allowlist.
	CodeInvalidCallback = "invalid_callback_url"
	CodeOccurrenceGap   = "occurrence_gap"
	// CodeIntentKeyRequired is for a write that does not say which intent it belongs to.
	CodeIntentKeyRequired = "intent_key_required"
	// CodeDuplicateCall is for a call without a key of its own that was made already.
	CodeDuplicateCall = "duplicate_call"
	// CodeKeyNotCarried is for a tool that is called idempotent and does not get the
	// key of the call.
	CodeKeyNotCarried    = "idempotency_key_not_carried"
	CodeOccurrenceOpen   = "previous_occurrence_open"
	CodeRefused          = "refused"
	CodeNotGranted       = "target_not_granted"
	CodeRouteNotAllowed  = "route_not_allowed"
	CodeToolNotAllowed   = "tool_not_allowed"
	CodeRuleDenied       = "rule_denied"
	CodeRulesUnavailable = "rules_unavailable"
	// CodeRulesLost is for a call that was ended because the rules could not be
	// read at its dispatch: the same call is not tried again.
	CodeRulesLost = "rules_unavailable_at_dispatch"
	// CodeClaimRefused is for a call that was ended because its single-use claim
	// was not good any more when it was about to be sent.
	CodeClaimRefused = "dispatch_claim_refused"
	// CodeRunPruned is for a call whose key belongs to a run that was archived.
	CodeRunPruned = "run_pruned"
	// CodeSagaUndone is for a call that is a step of a saga that is being undone.
	CodeSagaUndone = "saga_undone"
	// CodeDeadlinePassed is for a call that was not sent before its total deadline.
	CodeDeadlinePassed = "total_deadline_passed"
	// CodeTooEarly is for a write in TLS early data, which can be replayed.
	CodeTooEarly = "too_early"
	// CodeUpstreamLimited is for a call that the target answered with "slow down",
	// and that may be sent again after a time.
	CodeUpstreamLimited = "upstream_rate_limited"
	// CodeLeaseLost is for a heartbeat of a worker whose claim ended.
	CodeLeaseLost = "lease_lost"
	// CodeQuiescence and CodeNotUncertain are for a finding about an effect that says
	// nothing yet.
	CodeQuiescence   = "quiescence_pending"
	CodeNotUncertain = "not_uncertain"
)

type entry struct {
	directive Directive
	message   string
}

const (
	sayStop  = "Stop all tool calls and tell the user."
	sayOther = "Nothing was sent. Do not rephrase, split or repeat the call. Choose another plan or ask the user."
	sayAgain = "Send exactly the same call again later. Seigo does not run it twice."
)

// codes is the registry. A code that is not in it is described by the HTTP
// status that came with it.
var codes = map[string]entry{
	CodeApprovalRequired: {WaitForHuman, "Held for approval by a person. Nothing was sent. Stop this line of work and tell the user. Once it is approved, send exactly the same call again to get the result."},

	CodeOutcomeUnknown:    {OutcomeUnknown, "The call was sent and its outcome is unknown: it may have taken effect. Do not repeat it in any form and do not assume that it failed. Tell the user."},
	CodeBlockedReplay:     {OutcomeUnknown, "An earlier attempt of this call may have taken effect, so it was not sent again. Do not repeat it in any form and do not assume that it failed. Tell the user."},
	"dispatch_lease_lost": {OutcomeUnknown, "The outcome of this call could not be recorded: it may have taken effect. Do not repeat it in any form. Tell the user."},

	CodeInFlight:           {RetrySame, "The same call is still running. " + sayAgain},
	CodeUnreachable:        {RetrySame, "Seigo could not be reached or gave no answer. " + sayAgain},
	CodeInternal:           {RetrySame, "Seigo could not complete this call. " + sayAgain},
	CodeOverloaded:         {RetrySame, "Seigo has too much work at once and did not take this call. It changed nothing. " + sayAgain},
	"target_unreachable":   {RetrySame, "The target did not answer this read. " + sayAgain},
	CodeCircuitOpen:        {RetrySame, "Calls to this target are paused. Nothing was sent. " + sayAgain},
	"resource_conflict":    {RetrySame, "Another call holds the same resource. Nothing was sent. " + sayAgain},
	"operation_conflict":   {RetrySame, "Another request is changing the same operation. " + sayAgain},
	CodeOccurrenceOpen:     {RetrySame, "The previous occurrence of this call has not finished. Nothing was sent. " + sayAgain},
	"epoch_ledger_failure": {RetrySame, "Seigo could not complete this call. " + sayAgain},

	CodeUnknownTool:        {FixCall, "The target has no tool of this name. Nothing was sent. List the tools again and use one of them."},
	CodeMissingOperand:     {FixCall, "A required argument is missing or has the wrong type. Nothing was sent. Correct the call."},
	CodeInvalidRequest:     {FixCall, "The call is not valid. Nothing was sent. Correct the call."},
	"invalid_guard_input":  {FixCall, "The call is not valid. Nothing was sent. Correct the call."},
	"idempotency_conflict": {FixCall, "This operation key was already used for a different call. Nothing was sent. Use a new key for a new operation."},
	CodeInvalidAttribute:   {FixCall, "A search attribute of the call is not declared or has a value that is not valid. Nothing was sent."},
	CodeInvalidCallback:    {FixCall, "The callback URL of the call is not allowed here. Nothing was sent. Leave it out or use one that the operator allows."},
	CodeInvalidOccurrence:  {FixCall, "The occurrence number is not valid. Nothing was sent. It is an integer from 1, and not combined with an operation key."},
	CodeOccurrenceGap:      {FixCall, "The previous occurrence of this call does not exist. Nothing was sent. Number the occurrences 1, 2, 3 without gaps."},
	"invalid_taint_labels": {FixCall, "The call is not valid. Nothing was sent. Correct the call."},
	"method_not_allowed":   {ChooseOtherApproach, "This method is not available here. Nothing was sent."},
	CodePolicyDenied:       {ChooseOtherApproach, "This kind of action is not allowed here. " + sayOther},
	CodeRefused:            {ChooseOtherApproach, "This call was refused. " + sayOther},
	CodeUnknownTarget:      {ChooseOtherApproach, "This target is not configured. Nothing was sent. Tell the user."},
	CodeNotGranted:         {ChooseOtherApproach, "This target is not granted to you. " + sayOther},
	CodeRouteNotAllowed:    {ChooseOtherApproach, "This target does not accept this method and path. " + sayOther},
	CodeToolNotAllowed:     {ChooseOtherApproach, "This target does not accept calls of this tool. " + sayOther},
	CodeIntentKeyRequired: {FixCall, "This write names no intent, so a repeat could not be told from a second one. Nothing was sent. " +
		"Send it with a key of its own: the header X-Seigo-Key, or " + protocol.MetaIntentKey + " in _meta of a tools/call. " +
		"If you cannot, tell the user: an operator can declare effect_identity."},
	CodeDuplicateCall: {UseResult, "The same call was made already, and it was not sent again. Use the answer that it got then. Do not change the call to send it again. " +
		"If a second effect is wanted, tell the user: it needs an intent key of its own."},
	CodeKeyNotCarried: {ChooseOtherApproach, "This tool is set up as idempotent and gets no key, so a repeated call would take effect twice. " +
		"Nothing was sent. Tell the user: an operator has to set mcp_idempotency for the target."},
	CodeRuleDenied:       {ChooseOtherApproach, "A rule that people made after an earlier mistake forbids this call. " + sayOther},
	CodeRulesUnavailable: {RetrySame, "Seigo could not read its rules. Nothing was sent. " + sayAgain},
	CodeRulesLost:        {ChooseOtherApproach, "Seigo could not read its rules and ended this call. Nothing was sent. Tell the user."},
	CodeRunPruned: {ChooseOtherApproach, "The run of this operation key is over, and its records were moved to an archive. Nothing was sent now. The state says how it ended. " +
		"Do not send the call under another key to get its answer. Tell the user."},
	CodeSagaUndone:     {ChooseOtherApproach, "This call belongs to a transaction that is being undone. Nothing was sent. Do not repeat it. Tell the user."},
	CodeDeadlinePassed: {ChooseOtherApproach, "The time for this call is over and it was ended. Nothing was sent. Do not repeat it. Tell the user."},
	CodeTooEarly:       {RetrySame, "The call came in TLS early data and was not taken. Nothing was sent. " + sayAgain},
	CodeUpstreamLimited: {RetrySame, "The target asked for a pause, and whether the call took effect is not known yet. Wait for the time in retry_after_ms, then send exactly the same call again. " +
		"Do not change it or send others in its place. Seigo does not run it twice."},
	CodeLeaseLost:    {OutcomeUnknown, "This worker has lost its claim on the run. Stop the work. What it did so far may have taken effect. Do not repeat it in any form. Tell the user."},
	CodeClaimRefused: {ChooseOtherApproach, "Seigo lost the right to send this call and ended it. Nothing was sent. Tell the user."},
	"shadow_only":    {ChooseOtherApproach, "This target accepts writes only through a reviewed shadow session. " + sayOther},
	"ifc_exfiltration_blocked": {ChooseOtherApproach, "This session has read data that this target must not receive. Nothing was sent. " +
		"Finish with internal tools or ask the user."},
	"manifest_drift":            {ChooseOtherApproach, "The MCP tool definitions differ from the approved manifest. Nothing was sent. Ask an operator to review and approve the observed digest."},
	"semantic_snapshot_drift":   {ChooseOtherApproach, "The target or its rules changed after this call was admitted. Nothing was sent. Tell the user."},
	"stored_request_corrupt":    {ChooseOtherApproach, "The stored call can no longer be trusted. Nothing was sent. Tell the user."},
	"business_intent_replanned": {ChooseOtherApproach, "This business action was already admitted under another key. Nothing was sent. Do not plan it again. Tell the user."},

	CodeMisconfigured:           {StopSession, "Seigo's address is not usable from here. Nothing was sent. " + sayStop},
	CodeAnswerTooLarge:          {OutcomeUnknown, "The answer is too large to pass on. The call may have taken effect. Do not repeat it in any form. Tell the user."},
	CodeUnauthorized:            {StopSession, "Seigo does not accept these credentials. Nothing was sent. " + sayStop},
	"unsupported_protocol":      {StopSession, "This client speaks another version of the Seigo protocol. Nothing was sent. " + sayStop},
	"quarantined":               {StopSession, "This session is quarantined. Nothing was sent. " + sayStop},
	"principal_revoked":         {StopSession, "This identity was revoked. Nothing was sent. " + sayStop},
	"workload_revoked":          {StopSession, "This identity was revoked. Nothing was sent. " + sayStop},
	"stale_incarnation":         {StopSession, "This identity was replaced by a newer one. Nothing was sent. " + sayStop},
	"tenant_mismatch":           {StopSession, "These credentials belong to another tenant. Nothing was sent. " + sayStop},
	"tenant_unbound":            {StopSession, "These credentials belong to no tenant. Nothing was sent. " + sayStop},
	"idempotency_key_forbidden": {StopSession, "This operation key belongs to someone else. Nothing was sent. " + sayStop},
	"lease_denied":              {StopSession, "This session's permission does not cover the call, or is used up. Nothing was sent. " + sayStop},
	"stale_epoch_replay":        {StopSession, "This session was rolled back to an earlier point. Nothing was sent. " + sayStop},
	"epoch_abandoned":           {StopSession, "This session was rolled back to an earlier point. Nothing was sent. " + sayStop},

	CodeTargetFailed:            {TargetFailed, "The target refused the call or failed. It took no effect that the target reported. A different call may be planned."},
	"operation_failed":          {TargetFailed, "This call failed earlier and was not sent again. A different call may be planned."},
	"reconciled_non_succeeded":  {TargetFailed, "A person or a probe settled this call as not done. It was not sent again. A different call may be planned."},
	"broker_origin_error":       {OutcomeUnknown, "Seigo could not prepare the credentials for this call. An operator has to settle it. Do not repeat it in any form. Tell the user."},
	"broker_secret_error":       {OutcomeUnknown, "Seigo could not prepare the credentials for this call. An operator has to settle it. Do not repeat it in any form. Tell the user."},
	"ifc_scope_inactive":        {StopSession, "The scope of this session has ended. Nothing was sent. " + sayStop},
	"ifc_taint_persist_failed":  {RetrySame, "Seigo could not complete this call. " + sayAgain},
	"business_intent_unclaimed": {RetrySame, "Seigo could not complete this call. " + sayAgain},

	// Of the API for effects that a worker carries out.
	CodeQuiescence:   {RetrySame, "It is too early to say that the effect is absent. " + sayAgain},
	CodeNotUncertain: {RetrySame, "The outcome of this effect is not in question: somebody holds its claim, or nobody has claimed it yet. " + sayAgain},
}

var outcomes = map[Directive]Outcome{
	UseResult: Done, WaitForHuman: AwaitingApproval, RetrySame: Retry, OutcomeUnknown: Uncertain,
	FixCall: Refused, ChooseOtherApproach: Refused, StopSession: Refused, TargetFailed: Failed,
}

// Envelope is the answer. The field names are part of the wire format.
type Envelope struct {
	V            int       `json:"v"`
	Outcome      Outcome   `json:"outcome"`
	Directive    Directive `json:"directive"`
	Code         string    `json:"code"`
	Message      string    `json:"message"`
	RunID        string    `json:"run_id,omitempty"`
	RetryAfterMS int64     `json:"retry_after_ms,omitempty"`
	// LimitClass is the argument that the refused call was judged by, Rule a
	// stable name of the rule, and RuleText the rule itself. They are set only
	// as far as the disclosure setting allows.
	LimitClass string `json:"limit_class,omitempty"`
	Rule       string `json:"rule,omitempty"`
	RuleText   string `json:"rule_text,omitempty"`

	State        string `json:"-"`
	OperationKey string `json:"-"`
	// OperatorHint is a command for a human. It is never part of what a model
	// is shown as an instruction.
	OperatorHint string `json:"-"`
	// DuplicateOf is the run that a repeated call belongs to.
	DuplicateOf string `json:"duplicate_of,omitempty"`
}

// codeForm is the form of a stable error code. Any other error text is prose
// for a log.
var codeForm = regexp.MustCompile(`^[a-z][a-z0-9]*(_[a-z0-9]+)+$|^(quarantined|unauthorized|refused)$`)

const maxDetail = 200

// Read turns an answer of Seigo's own, as its transports have always written
// it (a status and a body with "error", "state" and "run_id"), into an
// envelope. state is the state of the run, if the caller knows it.
func Read(status int, state string, body map[string]any) Envelope {
	text := func(k string) string { v, _ := body[k].(string); return v }
	if s := text("state"); s != "" {
		state = s
	}
	e := Envelope{V: 1, State: state, RunID: text("run_id"), OperationKey: text("operation_key"),
		LimitClass: text("limit_class"), Rule: text("rule"), RuleText: text("rule_text")}
	raw := text("error")
	blocked, _ := body["blocked_blind_replay"].(bool)
	held, _ := body["approval_required"].(bool)
	known, listed := codes[raw]
	switch {
	case raw == "" && !held && !blocked && status < 300 && settled(state):
		e.Code, e.Outcome, e.Directive = "done", Done, UseResult
		e.Message = "This call was already done. It was not sent again."
		return e
	case held || raw == "" && state == store.StateAwaitingApproval:
		e.Code = CodeApprovalRequired
	case raw == CodeUpstreamLimited:
		e.Code = raw
	case blocked || state == store.StateUncertain && (!listed || known.directive != OutcomeUnknown):
		e.Code = CodeBlockedReplay
	case raw == "" && status < 300 && state == store.StateFailed:
		e.Code = "operation_failed"
	case raw == "" && status < 300:
		e.Code = CodeInFlight
	case listed:
		e.Code = raw
	case codeForm.MatchString(raw):
		e.Code = raw
	default:
		e.Code = codeForStatus(status)
	}
	known, listed = codes[e.Code]
	if !listed {
		known = codes[codeForStatus(status)]
	}
	if e.Code == CodeDuplicateCall {
		e.DuplicateOf = text("duplicate_of")
		if state == store.StateFailed {
			known.directive = TargetFailed
		}
	}
	e.Directive, e.Message, e.Outcome = known.directive, known.message, outcomes[known.directive]
	if e.Directive == FixCall && (e.Code == CodeInvalidRequest || e.Code == "invalid_guard_input") {
		// What is wrong with the call is about the caller's own input.
		why := text("detail")
		if why == "" && raw != e.Code {
			why = raw
		}
		if why = oneLine(why); why != "" {
			e.Message += " Reason: " + why
		}
	}
	if e.Code == CodeMissingOperand && e.LimitClass != "" {
		e.Message = "The argument " + quoteName(e.LimitClass) + " is missing or has the wrong type. Nothing was sent. Correct the call."
	}
	e.OperatorHint = operatorHint(e)
	return e
}

// settled reports whether a run in this state may be called done. An answer that
// names no state is about a call that has none.
func settled(state string) bool {
	switch state {
	case "", store.StateReported, store.StateVerified, store.StateReconciled:
		return true
	}
	return false
}

func codeForStatus(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return CodeUnauthorized
	case status == http.StatusConflict:
		return "operation_conflict"
	case status == http.StatusBadGateway, status == http.StatusGatewayTimeout:
		return "target_unreachable"
	case status == http.StatusForbidden:
		return CodeRefused
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= 500:
		return CodeInternal
	}
	return CodeInvalidRequest
}

func operatorHint(e Envelope) string {
	if e.RunID == "" {
		return ""
	}
	switch e.Directive {
	case WaitForHuman:
		return "seigo approve " + e.RunID
	case OutcomeUnknown:
		return "seigo reconcile " + e.RunID + ` --disposition <succeeded|failed|rolled_back> --reason "..."`
	}
	return ""
}

// namesRule finds the texts in which policy and guard name a rule or repeat the
// reason of the risk classifier.
var namesRule = regexp.MustCompile(`(deny_if|require_approval_if|auto_approve_if) rule|risk classifier`)

// OnServer is e for a run that a server holds: a person approves it there.
func (e Envelope) OnServer() Envelope {
	if e.Directive == WaitForHuman && e.OperatorHint != "" {
		e.OperatorHint = "seigo approve " + e.RunID + " --server <url>"
	}
	return e
}

func oneLine(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r <= ' ' || r == 0x7f }), " ")
	if len(s) > maxDetail {
		s = strings.ToValidUTF8(s[:maxDetail], "") + "..."
	}
	return s
}

func quoteName(s string) string {
	b, _ := json.Marshal(oneLine(s))
	return string(b)
}

// Names of the _meta members of an answer. A model is not shown them.
const (
	metaState = "io.seigo/state"
	metaKey   = "io.seigo/operation_key"
	metaHint  = "io.seigo/operator_hint"

	// MetaDuplicateOf is in the _meta of a tool result that a server gave earlier, for
	// another call with the same key. It names the run.
	MetaDuplicateOf = "io.seigo/duplicate_of"
)

// NullID is the id of an answer to a message whose id could not be read.
var NullID = json.RawMessage("null")

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(id)) == 0 {
		return NullID
	}
	return id
}

// ToolResult is e as the result of an MCP tools/call. extra, if any, is a text
// of the target's that goes with it.
func (e Envelope) ToolResult(extra string) json.RawMessage {
	content := []map[string]string{{"type": "text", "text": "Seigo: " + e.Message}}
	if extra != "" {
		content = append(content, map[string]string{"type": "text", "text": extra})
	}
	out := map[string]any{
		"isError":           e.Outcome != Done || e.Code == CodeDuplicateCall,
		"content":           content,
		"structuredContent": map[string]any{"seigo": e},
	}
	meta := map[string]string{}
	for k, v := range map[string]string{metaState: e.State, metaKey: e.OperationKey, metaHint: e.OperatorHint} {
		if v != "" {
			meta[k] = v
		}
	}
	if len(meta) > 0 {
		out["_meta"] = meta
	}
	return marshal(out)
}

// Message is a JSON-RPC 2.0 response on one line.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC 2.0 error object.
type Error struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// Respond answers the JSON-RPC request id with e: a tools/call gets a tool
// result that is an error, which the model reads as the tool's answer, and any
// other request a JSON-RPC error.
func (e Envelope) Respond(id json.RawMessage, toolCall bool, extra string) Message {
	m := Message{JSONRPC: "2.0", ID: idOrNull(id)}
	if toolCall {
		m.Result = e.ToolResult(extra)
		return m
	}
	code := -32000
	if e.Directive == FixCall {
		code = -32600
	}
	m.Error = &Error{Code: code, Message: "Seigo: " + e.Message, Data: marshal(map[string]any{"seigo": e})}
	return m
}

// Bytes is the message on one line, without the newline.
func (m Message) Bytes() []byte { return marshal(m) }

func marshal(v any) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// Extend adds the envelope to the JSON body of a REST answer. An existing
// "error", "state" or "run_id" stays: clients read them. The operator's command
// is not added, because the caller is the agent, and a "detail" that names a rule
// or repeats a classifier is removed.
func (e Envelope) Extend(body map[string]any) {
	if detail, _ := body["detail"].(string); namesRule.MatchString(detail) {
		delete(body, "detail")
	}
	body["outcome"], body["directive"], body["code"], body["message"] = e.Outcome, e.Directive, e.Code, e.Message
	for k, v := range map[string]string{"limit_class": e.LimitClass, "rule": e.Rule, "rule_text": e.RuleText} {
		if v != "" {
			body[k] = v
		}
	}
	if e.RetryAfterMS > 0 { // many callers see only the body
		body["retry_after_ms"] = e.RetryAfterMS
	}
}
