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

// observeServerRequests records the server requests in an upstream response.
// When it fails, the client's later answers are refused; a warning header
// tells the client so.
func (s *Server) observeServerRequests(ctx context.Context, w http.ResponseWriter, p mcpPeer, contentType string, body []byte) {
	msgs, _ := protocol.MCPMessages(contentType, body)
	var ids []string
	for _, m := range msgs {
		if m.IsServerRequest() && m.CheckUnambiguous() == nil {
			ids = append(ids, protocol.MCPIDKey(m.ID))
		}
	}
	if len(ids) == 0 {
		return
	}
	if err := s.updateMCPRequests(ctx, p, func(open map[string]time.Time) error {
		for _, id := range ids {
			open[id] = s.now().Add(mcpServerRequestTTL)
		}
		if len(open) > maxMCPServerRequests {
			return errTooManyMCPRequests
		}
		return nil
	}); err != nil {
		w.Header().Set("X-Seigo-MCP-Warning", "server requests not recorded; responses to them will be refused")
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
