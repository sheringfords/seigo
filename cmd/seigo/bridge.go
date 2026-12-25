package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
)

const (
	maxBridgeLine   = 8 << 20
	maxBridgeAnswer = 32 << 20
	// defaultBridgeTimeout is longer than any sensible target timeout: Seigo's
	// own answer about a slow target should come first.
	defaultBridgeTimeout = config.MaxTargetTimeout + time.Minute
)

// bridge carries the messages of one stdio MCP client to /mcp/<target>. Every
// request on its input gets exactly one JSON-RPC response on its output,
// whatever happens to the server, the network or the answer: an MCP client
// waits for a missing answer for ever, and a line that is not JSON-RPC breaks
// its stream.
type bridge struct {
	send    func(ctx context.Context, body []byte, inbound http.Header) (*http.Response, error)
	out     io.Writer
	log     io.Writer
	timeout time.Duration
	session http.Header
}

func newBridge(client *protocol.ConnectClient, out, log io.Writer, timeout time.Duration) *bridge {
	return &bridge{send: client.Send, out: out, log: log, timeout: timeout, session: make(http.Header)}
}

func (b *bridge) run(in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), maxBridgeLine)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			b.handle(line)
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		b.fault(nil, -32600, "the message is too large")
	}
	return sc.Err()
}

// bridgeRequest is a request of the client that needs an answer.
type bridgeRequest struct {
	id   json.RawMessage
	tool bool // a tools/call
}

// requests lists the requests in a message or a batch.
func requests(line []byte) []bridgeRequest {
	parts := []json.RawMessage{line}
	if line[0] == '[' {
		parts = nil
		_ = json.Unmarshal(line, &parts)
	}
	var out []bridgeRequest
	for _, p := range parts {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(p, &m) == nil && m.Method != "" && protocol.MCPIDKey(m.ID) != "" {
			out = append(out, bridgeRequest{m.ID, m.Method == protocol.MCPToolsCall})
		}
	}
	return out
}

func (b *bridge) handle(line []byte) {
	asked := requests(line)
	if _, _, err := protocol.StripSeigoMeta(line); err != nil {
		if len(asked) == 0 {
			asked = []bridgeRequest{{}}
		}
		for _, r := range asked {
			b.fault(r.id, -32700, "parse error: "+err.Error())
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()
	resp, err := b.send(ctx, line, b.session)
	if err != nil {
		code := feedback.CodeUnreachable
		if errors.Is(err, protocol.ErrRedirectRefused) || errors.Is(err, protocol.ErrInsecureTransport) {
			code = feedback.CodeMisconfigured
		}
		fmt.Fprintf(b.log, "bridge error: %v\n", err)
		b.own(asked, 0, "", map[string]any{"error": code})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	protocol.CopyMCPHeaders(b.session, resp.Header)
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBridgeAnswer+1))
	state := resp.Header.Get(protocol.HeaderState)
	switch {
	case err != nil:
		fmt.Fprintf(b.log, "bridge error: %v\n", err)
		b.own(asked, 0, "", map[string]any{"error": feedback.CodeUnreachable})
		return
	case len(body) > maxBridgeAnswer:
		b.own(asked, 0, "", map[string]any{"error": feedback.CodeAnswerTooLarge})
		return
	}
	// Parts that are not JSON-RPC are left out; what they were to answer is
	// answered below.
	msgs, _ := protocol.MCPMessages(resp.Header.Get("Content-Type"), body)
	var fault *feedback.Error // an answer to a request whose id was not read
	for _, m := range msgs {
		if m.Method != "" {
			b.line(m.Raw) // a notification or a request of the server's
			continue
		}
		if len(m.Result) == 0 && len(m.Error) == 0 {
			continue
		}
		key := protocol.MCPIDKey(m.ID)
		if key == "" {
			var e feedback.Error
			if json.Unmarshal(m.Error, &e) == nil && e.Message != "" {
				fault = &e
			}
			continue
		}
		if i := slices.IndexFunc(asked, func(r bridgeRequest) bool { return protocol.MCPIDKey(r.id) == key }); i >= 0 {
			asked = slices.Delete(asked, i, i+1)
			b.line(m.Raw)
		}
	}
	if fault != nil {
		for _, r := range asked {
			b.message(feedback.Message{JSONRPC: "2.0", ID: r.id, Error: fault})
		}
		return
	}
	if len(asked) == 0 {
		return
	}
	// The rest was not answered in JSON-RPC: by something between this program
	// and Seigo, or by an older Seigo.
	own := map[string]any{}
	_ = json.Unmarshal(body, &own)
	if resp.StatusCode < 300 && state == "" {
		own = map[string]any{"error": feedback.CodeUnreachable}
	}
	b.own(asked, resp.StatusCode, state, own)
}

// own answers the requests in Seigo's name.
func (b *bridge) own(asked []bridgeRequest, status int, state string, body map[string]any) {
	e := feedback.Read(status, state, body).OnServer()
	for _, r := range asked {
		b.message(e.Respond(r.id, r.tool, ""))
	}
}

func (b *bridge) fault(id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = feedback.NullID
	}
	b.message(feedback.Message{JSONRPC: "2.0", ID: id, Error: &feedback.Error{Code: code, Message: message}})
}

func (b *bridge) message(m feedback.Message) { b.line(m.Bytes()) }

// line writes one message on one line.
func (b *bridge) line(raw []byte) {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return
	}
	compact.WriteByte('\n')
	_, _ = b.out.Write(compact.Bytes())
}
