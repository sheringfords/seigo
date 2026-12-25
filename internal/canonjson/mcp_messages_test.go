package canonjson

import (
	"encoding/json"
	"testing"
)

func TestMCPMessages(t *testing.T) {
	const req = `{"jsonrpc":"2.0","id":1,"method":"roots/list"}`
	const sse = "text/event-stream; charset=utf-8"
	for _, c := range []struct {
		name, contentType, body string
		n                       int
		ok                      bool
	}{
		{"json", "application/json", req, 1, true},
		{"batch", "application/json", "[" + req + "," + req + "]", 2, true},
		{"empty", "application/json", " ", 0, true},
		{"not an object", "application/json", `"x"`, 0, false},
		{"batch with a bad item", "application/json", "[" + req + ",1]", 1, false},
		{"sse", sse, "event: message\ndata: " + req + "\n\ndata:" + req + "\n\n", 2, true},
		{"sse crlf and BOM", sse, "\xef\xbb\xbfdata: " + req + "\r\n\r\n", 1, true},
		{"sse multi-line data", sse, "data: {\"id\":1,\ndata: \"method\":\"m\"}\n\n", 1, true},
		{"sse final event without blank line", sse, "data: " + req, 1, true},
		{"sse comments and empty events", sse, ": ping\n\nid: 7\n\n", 0, true},
		{"sse bad data", sse, "data: {oops\n\n", 0, false},
	} {
		msgs, ok := MCPMessages(c.contentType, []byte(c.body))
		if len(msgs) != c.n || ok != c.ok {
			t.Errorf("%s: %d messages, ok=%v; want %d, %v", c.name, len(msgs), ok, c.n, c.ok)
		}
		for _, m := range msgs {
			if !m.IsServerRequest() {
				t.Errorf("%s: %+v is not a server request", c.name, m)
			}
		}
	}
}

func TestMCPIDKey(t *testing.T) {
	key := func(s string) string { return MCPIDKey(json.RawMessage(s)) }
	if key(`1`) != key(` 1.0 `) || key(`"a"`) != key(`"a"`) {
		t.Error("two spellings of one id give different keys")
	}
	if key(`1`) == key(`"1"`) {
		t.Error("number and string ids collide")
	}
	if key(``) != "" || key(`null`) != "" {
		t.Error("a missing or null id has a key")
	}
}
