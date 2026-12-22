package server

// Correlation of client responses with server-initiated MCP requests.
//
// An MCP server may ask its client something (sampling, roots, elicitation).
// The client's answer has no method, so the method allowlist cannot judge it.
// Seigo forwards such an answer only when it saw the server ask: every request
// found in an upstream response is recorded for the (tenant, principal,
// target, MCP session) that received it, and an answer consumes its record. An
// answer to nothing, or a second answer, is refused and never forwarded.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/protocol"
)

const (
	mcpServerRequestNamespace = "mcp_server_requests"
	mcpServerRequestTTL       = time.Hour
	maxMCPServerRequests      = 256 // outstanding per peer
)

var (
	errUnsolicitedMCPResponse = errors.New("response does not match an outstanding server request")
	errTooManyMCPRequests     = errors.New("too many outstanding server requests")
)

// mcpPeer is one client's conversation with one target.
type mcpPeer struct{ tenant, principal, target, session string }

func (p mcpPeer) key() string {
	return url.PathEscape(p.tenant) + "/" + url.PathEscape(p.principal) + "/" + url.PathEscape(p.target) + "/" + url.PathEscape(p.session)
}

// mcpSession is the session a response belongs to: the one the server just
// assigned, otherwise the one the client sent.
func mcpSession(response http.Header, sent string) string {
	if v := strings.TrimSpace(response.Get(protocol.HeaderMCPSessionID)); v != "" {
		return v
	}
	return strings.TrimSpace(sent)
}

func (s *Server) updateMCPRequests(ctx context.Context, p mcpPeer, fn func(map[string]time.Time) error) error {
	return s.store.UpdateKV(ctx, mcpServerRequestNamespace, p.key(), func(cur []byte, exists bool) ([]byte, error) {
		open := map[string]time.Time{}
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &open); err != nil {
				return nil, err
			}
		}
		for id, exp := range open {
			if !s.now().Before(exp) {
				delete(open, id)
			}
		}
		if err := fn(open); err != nil {
			return nil, err
		}
		if len(open) == 0 {
			return nil, nil
		}
		return json.Marshal(open)
	})
}

// headerMCPWarning marks an upstream MCP response that Seigo could not fully
// read or record.
const headerMCPWarning = "X-Seigo-MCP-Warning"

const (
	warnAmbiguousResponse = "ambiguous upstream response"
	warnOutcomeNotTrusted = "ambiguous upstream response; outcome not trusted"
)

var errNotJSONRPC = errors.New("the response contains a part that is not a JSON-RPC message")

// checkMCPResponse checks the envelope of every message in an upstream
// response, on which the outcome of a call is classified. Unlike
// serverRequestIDs it accepts ambiguous keys inside a tool's own data.
func checkMCPResponse(contentType string, body []byte) error {
	msgs, ok := protocol.MCPMessages(contentType, body)
	for _, m := range msgs {
		if err := protocol.CheckExactEnvelopeMembers(m.Raw); err != nil {
			return err
		}
		if m.Method == "" && len(m.Result) == 0 && len(m.Error) == 0 {
			ok = false
		}
	}
	if !ok {
		return errNotJSONRPC
	}
	return nil
}

// storedMCPAmbiguous reports whether a stored response body is ambiguous. Its
// content type is not stored, so a body that is not JSON is read as SSE.
func storedMCPAmbiguous(body []byte) bool {
	ct := "text/event-stream"
	if b := bytes.TrimSpace(body); len(b) > 0 && (b[0] == '{' || b[0] == '[') {
		ct = "application/json"
	}
	return errors.Is(checkMCPResponse(ct, body), protocol.ErrAmbiguousEnvelope)
}

// serverRequestIDs returns the IDs of the server requests in an upstream
// response. It fails when any message of the response cannot be read, or could
// be read differently by another parser.
func serverRequestIDs(contentType string, body []byte) ([]string, error) {
	msgs, ok := protocol.MCPMessages(contentType, body)
	if !ok {
		return nil, errNotJSONRPC
	}
	var ids []string
	for _, m := range msgs {
		if err := m.CheckUnambiguous(); err != nil {
			return nil, err
		}
		if m.IsServerRequest() {
			ids = append(ids, protocol.MCPIDKey(m.ID))
		}
	}
	return ids, nil
}

// observeServerRequests records the server requests in an upstream response:
// all of them, or none when any part of the response is unreadable. When
// it fails, the client's later answers are refused; a warning header tells
// the client so.
func (s *Server) observeServerRequests(ctx context.Context, w http.ResponseWriter, p mcpPeer, contentType string, body []byte) {
	ids, err := serverRequestIDs(contentType, body)
	if err == nil && len(ids) > 0 {
		err = s.updateMCPRequests(ctx, p, func(open map[string]time.Time) error {
			for _, id := range ids {
				open[id] = s.now().Add(mcpServerRequestTTL)
			}
			if len(open) > maxMCPServerRequests {
				return errTooManyMCPRequests
			}
			return nil
		})
	}
	if err != nil {
		w.Header().Set(headerMCPWarning, "server requests not recorded; responses to them will be refused")
	}
}

// consumeServerRequest matches one client response to an outstanding server
// request and consumes it, atomically.
func (s *Server) consumeServerRequest(ctx context.Context, p mcpPeer, id json.RawMessage) error {
	return s.updateMCPRequests(ctx, p, func(open map[string]time.Time) error {
		k := protocol.MCPIDKey(id)
		if _, ok := open[k]; k == "" || !ok {
			return errUnsolicitedMCPResponse
		}
		delete(open, k)
		return nil
	})
}
