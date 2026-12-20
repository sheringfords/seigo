package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// SSE->stdio bridge regression test: text/event-stream responses must be parsed
// into valid newline-delimited JSON-RPC messages, never raw event:/data: lines.
func TestWriteBridgeResponseSSEAndJSON(t *testing.T) {
	sse := strings.Join([]string{
		": keepalive comment",
		"event: message",
		"id: 1",
		`data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}`,
		"",
		"event: message",
		"id: 2",
		`data: {"jsonrpc":"2.0",`,
		`data:  "id":2,`,
		`data:  "result":{"multi":true}}`,
		"",
	}, "\n")

	var buf bytes.Buffer
	writeBridgeResponse(&buf, "text/event-stream; charset=utf-8", []byte(sse))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC lines from SSE stream, got %d: %q", len(lines), buf.String())
	}
	for i, line := range lines {
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "data:") {
			t.Fatalf("line %d leaked raw SSE framing: %q", i, line)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("line %d is not valid JSON-RPC: %v (%q)", i, err, line)
		}
	}

	// Plain application/json passes through as a single line.
	buf.Reset()
	writeBridgeResponse(&buf, "application/json", []byte(`{"jsonrpc":"2.0","id":3,"result":{}}`))
	if got := strings.TrimSpace(buf.String()); got != `{"jsonrpc":"2.0","id":3,"result":{}}` {
		t.Fatalf("unexpected JSON passthrough: %q", got)
	}
}
