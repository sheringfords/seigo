package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// DefaultMCPPassthroughMethods is the exact, case-sensitive set of MCP
// methods the proxies forward without admission. Everything else that is
// not tools/call (which is always admitted) fails closed: vendor methods,
// case variants such as "Tools/call", and content-returning reads such as
// resources/read and prompts/get, which an operator must opt into.
var DefaultMCPPassthroughMethods = []string{
	"initialize",
	"notifications/initialized",
	"ping",
	"tools/list",
	"resources/list",
	"resources/templates/list",
	"prompts/list",
	"logging/setLevel",
}

// ErrAmbiguousEnvelope is returned for a JSON-RPC message whose classified
// members are spelled so that Go and an exact-matching server could read
// them differently.
var ErrAmbiguousEnvelope = errors.New("protocol: ambiguous JSON-RPC envelope")

// AmbiguousReplyReason begins the stored reason of a run left UNCERTAIN
// because the reply to its call was not exactly one readable JSON-RPC outcome.
const AmbiguousReplyReason = "ambiguous MCP upstream response (marking UNCERTAIN): "

// IsAmbiguousReply reports whether an UNCERTAIN run's reason is an ambiguous
// reply. The target did answer, so Seigo never sends such a run again by
// itself, whatever its effect class: an operator or a probe that confirms the
// write must reconcile it.
func IsAmbiguousReply(reason string) bool {
	return strings.HasPrefix(reason, AmbiguousReplyReason)
}

// MCPToolsCall is the one method that goes through admission.
const MCPToolsCall = "tools/call"

// MCPMethodAllowlist is an exact-match set of passthrough methods.
type MCPMethodAllowlist map[string]struct{}

// NewMCPMethodAllowlist returns the default set plus extra. extra must be
// exact method names; tools/call (or any case variant of it) and blank or
// padded names are refused, so an allowlist can never route a tool call
// around admission.
func NewMCPMethodAllowlist(extra []string) (MCPMethodAllowlist, error) {
	if err := ValidateMCPPassthroughMethods(extra); err != nil {
		return nil, err
	}
	set := make(MCPMethodAllowlist, len(DefaultMCPPassthroughMethods)+len(extra))
	for _, m := range DefaultMCPPassthroughMethods {
		set[m] = struct{}{}
	}
	for _, m := range extra {
		set[m] = struct{}{}
	}
	return set, nil
}

// ValidateMCPPassthroughMethods checks operator-supplied extra methods.
func ValidateMCPPassthroughMethods(extra []string) error {
	for _, m := range extra {
		if m == "" || strings.TrimSpace(m) != m {
			return fmt.Errorf("mcp passthrough method %q: must be a non-empty exact method name", m)
		}
		if strings.EqualFold(m, MCPToolsCall) {
			return fmt.Errorf("mcp passthrough method %q: tools/call is always admitted and cannot be passed through", m)
		}
	}
	return nil
}

// Allows reports whether method is forwarded without admission. The match
// is exact and case-sensitive.
func (a MCPMethodAllowlist) Allows(method string) bool {
	_, ok := a[method]
	return ok
}

// envelopeMembers are the JSON-RPC members Seigo classifies on, keyed by
// their seigo.profile.v1 fold.
var envelopeMembers = map[string]string{
	"jsonrpc": "jsonrpc", "id": "id", "method": "method", "params": "params", "result": "result", "error": "error",
}

// classifiedMembers returns the members of the JSON object raw. It fails when
// one of names (keyed by fold) is repeated or not spelled exactly.
func classifiedMembers(raw []byte, names map[string]string) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%w: not an object", ErrAmbiguousEnvelope)
	}
	// raw is a valid object: read its keys again, in order.
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
		}
		k, _ := tok.(string)
		if want, ok := names[FoldKey(k)]; ok {
			if k != want {
				return nil, fmt.Errorf("%w: member %q must be spelled %q", ErrAmbiguousEnvelope, k, want)
			}
			if seen[k] {
				return nil, fmt.Errorf("%w: member %q is repeated", ErrAmbiguousEnvelope, k)
			}
			seen[k] = true
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
		}
	}
	return obj, nil
}

// CheckExactEnvelopeMembers rejects a JSON-RPC message whose top-level
// member names, or whose params.name / params.arguments, match a classified
// member only case-insensitively (for example "Method" or "paramſ"). Go's
// decoder would read such a member; an exact-matching downstream server
// would not, so Seigo and the server would disagree about the message. For
// the same reason it rejects a message that is both a request (method) and a
// response (result or error), one that has both result and error (JSON-RPC
// 2.0 section 5), even when one of them is null, and one that repeats a classified member or
// result.isError.
func CheckExactEnvelopeMembers(raw []byte) error {
	top, err := classifiedMembers(raw, envelopeMembers)
	if err != nil {
		return err
	}
	if res := bytes.TrimSpace(top["result"]); len(res) > 0 && res[0] == '{' {
		if _, err := classifiedMembers(res, map[string]string{FoldKey("isError"): "isError"}); err != nil {
			return err
		}
	}
	_, hasResult := top["result"]
	if _, hasError := top["error"]; hasResult && hasError {
		return fmt.Errorf("%w: a message cannot have both result and error", ErrAmbiguousEnvelope)
	}
	if _, isRequest := top["method"]; isRequest {
		for _, k := range []string{"result", "error"} {
			if _, both := top[k]; both {
				return fmt.Errorf("%w: a message cannot have both method and %s", ErrAmbiguousEnvelope, k)
			}
		}
	}
	p, ok := top["params"]
	if !ok {
		return nil
	}
	var params map[string]json.RawMessage
	if json.Unmarshal(p, &params) != nil {
		return nil // params is not an object; nothing is read from it by name
	}
	for k := range params {
		f := FoldKey(k)
		if (f == "name" && k != "name") || (f == "arguments" && k != "arguments") {
			return fmt.Errorf("%w: params member %q must be spelled in lower case", ErrAmbiguousEnvelope, k)
		}
	}
	return nil
}
