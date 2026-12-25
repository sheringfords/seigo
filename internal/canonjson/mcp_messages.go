package canonjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// MCPMessage is the part of a JSON-RPC message that decides how it is routed.
type MCPMessage struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
	// Raw is the message as received.
	Raw json.RawMessage `json:"-"`
}

// IsServerRequest reports whether a message sent by an MCP server asks the
// client for a reply (sampling, roots, elicitation).
func (m MCPMessage) IsServerRequest() bool { return m.Method != "" && MCPIDKey(m.ID) != "" }

// CheckUnambiguous rejects a message another parser could read differently:
// invalid UTF-8, a repeated key or keys that differ only in case anywhere in
// it, or a JSON-RPC member not spelled exactly.
func (m MCPMessage) CheckUnambiguous() error {
	if _, err := ParseStrict(m.Raw); err != nil {
		return err
	}
	return CheckExactEnvelopeMembers(m.Raw)
}

// CheckExactKeys rejects a JSON object with a key that matches one of names
// only case-insensitively. Go's decoder would read it as that member; an
// exact-matching parser would not.
func CheckExactKeys(raw json.RawMessage, names ...string) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
	}
	for k := range obj {
		for _, want := range names {
			if k != want && FoldKey(k) == FoldKey(want) {
				return fmt.Errorf("%w: member %q must be spelled %q", ErrAmbiguousEnvelope, k, want)
			}
		}
	}
	return nil
}

// MCPIDKey returns a comparable form of a JSON-RPC id: two spellings of one
// JSON value give one key. It is "" for a missing or null id.
func MCPIDKey(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	if c, err := JCS(raw); err == nil {
		return string(c)
	}
	return string(raw)
}

// MCPMessages splits a Streamable-HTTP MCP response body into its JSON-RPC
// messages: the data of each SSE event, or the JSON body (a batch is split).
// ok is false when any part is not a JSON object.
func MCPMessages(contentType string, body []byte) (msgs []MCPMessage, ok bool) {
	var parts [][]byte
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		parts = sseData(body)
	} else if b := bytes.TrimSpace(body); len(b) > 0 {
		parts = [][]byte{b}
	}
	ok = true
	for _, p := range parts {
		items := []json.RawMessage{p}
		if len(p) > 0 && p[0] == '[' {
			items = nil
			if json.Unmarshal(p, &items) != nil {
				ok = false
				continue
			}
		}
		for _, it := range items {
			var m MCPMessage
			if b := bytes.TrimSpace(it); len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &m) != nil {
				ok = false
				continue
			}
			m.Raw = it
			msgs = append(msgs, m)
		}
	}
	return msgs, ok
}

// sseData returns the data of each event in an SSE stream. Events without
// data are skipped.
func sseData(body []byte) [][]byte {
	text := strings.TrimPrefix(string(body), "\xef\xbb\xbf")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	var out [][]byte
	var data []string
	flush := func() {
		if s := strings.TrimSpace(strings.Join(data, "\n")); s != "" {
			out = append(out, []byte(s))
		}
		data = nil
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			flush()
			continue
		}
		if v, isData := strings.CutPrefix(line, "data:"); isData {
			data = append(data, strings.TrimPrefix(v, " "))
		}
	}
	flush() // a final event without its blank line
	return out
}
