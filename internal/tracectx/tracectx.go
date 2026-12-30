// Package tracectx reads the W3C Trace Context of a request: the headers traceparent
// and tracestate, as the Recommendation of 23 November 2021 (Level 1) defines them. Seigo makes no spans. It passes on what the caller sent, unchanged,
// and writes the trace ID into the signed events, so that the trace of a caller and
// the evidence of Seigo can be put side by side.
//
// Nothing here is trusted. The caller chooses a trace ID, so it proves nothing and
// decides nothing, and a header that cannot be read counts as absent.
package tracectx

import "strings"

// The names of the headers, and the inputs of a run that keep them.
const (
	HeaderParent = "Traceparent"
	HeaderState  = "Tracestate"

	InputParent = "_seigo_traceparent"
	InputState  = "_seigo_tracestate"
)

const (
	version00  = 55 // "00-" and 32, 16 and 2 digits with two dashes
	maxParent  = 256
	maxState   = 8 << 10
	maxMembers = 32
	maxKey     = 256
	maxTenant  = 241
	maxSystem  = 14
	maxValue   = 256
)

// Context is the trace context of one request. The zero Context is none.
type Context struct {
	Parent string // traceparent
	State  string // tracestate, only with Parent
}

// Parse reads the values of the two headers. A bad traceparent leaves nothing, and a
// bad tracestate only itself out.
func Parse(parent, state []string) Context {
	if len(parent) != 1 {
		return Context{} // none, or two that contradict each other
	}
	p := strings.Trim(parent[0], " \t")
	if !validParent(p) {
		return Context{}
	}
	// Several headers are one list, in their order.
	s := strings.Trim(strings.Join(state, ","), " \t")
	if !validState(s) {
		s = ""
	}
	return Context{Parent: p, State: s}
}

// FromInputs is the context that a run was admitted with.
func FromInputs(inputs map[string]string) Context {
	p, ok := inputs[InputParent]
	if !ok {
		return Context{}
	}
	return Parse([]string{p}, []string{inputs[InputState]})
}

// Store writes c into the inputs of a run.
func (c Context) Store(inputs map[string]string) {
	if c.Parent == "" {
		return
	}
	inputs[InputParent] = c.Parent
	if c.State != "" {
		inputs[InputState] = c.State
	}
}

// Headers calls set for each header that c has.
func (c Context) Headers(set func(name, value string)) {
	if c.Parent == "" {
		return
	}
	set(HeaderParent, c.Parent)
	if c.State != "" {
		set(HeaderState, c.State)
	}
}

// TraceID is the ID of the trace: 32 lowercase hexadecimal digits, or "".
func (c Context) TraceID() string {
	if c.Parent == "" {
		return ""
	}
	return c.Parent[3:35]
}

func validParent(s string) bool {
	if len(s) < version00 || len(s) > maxParent || s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return false
	}
	version, trace, span, flags := s[:2], s[3:35], s[36:52], s[53:55]
	if !lowerHex(version) || version == "ff" || !lowerHex(trace) || !lowerHex(span) || !lowerHex(flags) {
		return false
	}
	if strings.Trim(trace, "0") == "" || strings.Trim(span, "0") == "" {
		return false
	}
	if len(s) == version00 {
		return true
	}
	// A later version may add fields after another dash. Version 00 has none.
	return version != "00" && s[version00] == '-' && visible(s)
}

func lowerHex(s string) bool {
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func visible(s string) bool {
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

func validState(s string) bool {
	if len(s) > maxState {
		return false
	}
	seen := map[string]bool{}
	for member := range strings.SplitSeq(s, ",") {
		member = strings.Trim(member, " \t")
		if member == "" {
			continue // the list may have empty members
		}
		key, value, ok := strings.Cut(member, "=")
		if !ok || !validKey(key) || !validValue(value) || seen[key] {
			return false
		}
		if seen[key] = true; len(seen) > maxMembers {
			return false
		}
	}
	return true
}

// validKey is section 3.3.1.3.1 of Level 1: a name of up to 256 characters that begins
// with a letter, or tenant@system, where a digit may begin the tenant (241 characters)
// and only a letter the system (14). The draft of Level 2 has another grammar.
func validKey(s string) bool {
	tenant, system, two := strings.Cut(s, "@")
	if !two {
		return keyPart(s, maxKey) && letter(s[0])
	}
	return keyPart(tenant, maxTenant) && (letter(tenant[0]) || digit(tenant[0])) && keyPart(system, maxSystem) && letter(system[0])
}

func keyPart(s string, most int) bool {
	for _, c := range []byte(s) {
		if !letter(c) && !digit(c) && !strings.ContainsRune("_-*/", rune(c)) {
			return false
		}
	}
	return s != "" && len(s) <= most
}

func letter(c byte) bool { return c >= 'a' && c <= 'z' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

func validValue(s string) bool {
	if s == "" || len(s) > maxValue || s[len(s)-1] == ' ' {
		return false
	}
	for _, c := range []byte(s) {
		if c < ' ' || c > '~' || c == ',' || c == '=' {
			return false
		}
	}
	return true
}
