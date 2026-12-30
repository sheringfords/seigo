package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
)

// forwardPassthrough sends a read with client, which is s.readClient only for a
// route that the target lists in keep_alive_reads.
func (s *Server) forwardPassthrough(w http.ResponseWriter, r *http.Request, upstreamURL string, target config.TargetConfig, body []byte, client *http.Client) {
	stripeAccount, err := callerStripeAccount(r.Header, target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reqCtx, cancel := context.WithTimeout(r.Context(), targetTimeout(target))
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	var injected *broker.Injected
	dispatchURL := upstreamURL
	var clearance broker.Clearance
	if len(target.SecretRefs) > 0 && s.broker != nil {
		if origin, pathPrefix, oErr := broker.ClearanceOriginFromBaseURL(target.BaseURL); oErr == nil {
			clearance = broker.Clearance{
				ReadOnly:           true,
				ExpectedOrigin:     origin,
				ExpectedPathPrefix: pathPrefix,
			}
			if expURL, urlInj, expErr := s.broker.ExpandURL(reqCtx, upstreamURL, target.SecretRefs, clearance); expErr == nil {
				dispatchURL = expURL
				injected = injected.Merge(urlInj)
			}
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, r.Method, dispatchURL, bodyReader)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	if body != nil {
		if ct := r.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
	}
	if stripeAccount != "" {
		req.Header.Set(headerStripeAccount, stripeAccount)
	}
	if inEarlyData(r) { // the target decides (RFC 8470, section 5.2)
		req.Header.Set(headerEarlyData, "1")
	}
	if target.TraceContext {
		traceOf(r).Headers(req.Header.Set)
	}
	cleanEgress(req.Header, target)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if len(target.SecretRefs) > 0 && s.broker != nil && clearance.ExpectedOrigin != "" {
		hdrInj, injErr := s.broker.Inject(reqCtx, req, target.SecretRefs, clearance)
		if injErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error"})
			return
		}
		injected = injected.Merge(hdrInj)
	}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maxResp := s.maxBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxBodyBytes
	}
	respBody, readErr := readCounted(r.Context(), resp.Body, maxResp, false)
	if errors.Is(readErr, errOverloaded) {
		writeOverloaded(w) // a read: it can be sent again
		return
	}
	if readErr != nil || int64(len(respBody)) > maxResp {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream response incomplete or too large"})
		return
	}
	respBody = injected.Scrub(respBody)
	// RFC-004 + Round 5 B2-C2/B2-H2: persist read-only response taint BEFORE writing response bytes.
	if err := s.recordPassthroughIFCTaint(r, target); err != nil {
		s.internalError(w, "record the taint of the answer", err, map[string]any{"error": "ifc_taint_persist_failed"})
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	copyUpstreamHeaders(w.Header(), resp.Header, false, injected)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// forwardRawPOST forwards an unadmitted MCP message and returns the response.
// accept, when set, sees a successful response before anything of it reaches
// the client; when it returns an error it has written the refusal itself and
// the response is withheld, with no trace of it left behind.
func (s *Server) forwardRawPOST(w http.ResponseWriter, r *http.Request, upstreamURL string, target config.TargetConfig, body []byte, idemKey string, accept func(contentType string, body []byte) error) {
	reqCtx, cancel := context.WithTimeout(r.Context(), targetTimeout(target))
	defer cancel()
	var injected *broker.Injected
	dispatchURL := upstreamURL
	var clearance broker.Clearance
	if len(target.SecretRefs) > 0 && s.broker != nil {
		if origin, pathPrefix, oErr := broker.ClearanceOriginFromBaseURL(target.BaseURL); oErr == nil {
			clearance = broker.Clearance{
				ReadOnly:           true,
				ExpectedOrigin:     origin,
				ExpectedPathPrefix: pathPrefix,
			}
			if expURL, urlInj, expErr := s.broker.ExpandURL(reqCtx, upstreamURL, target.SecretRefs, clearance); expErr == nil {
				dispatchURL = expURL
				injected = injected.Merge(urlInj)
			}
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, dispatchURL, bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	// RFC-006: preserve MCP Streamable-HTTP transport headers on outbound request.
	protocol.CopyMCPHeaders(req.Header, r.Header)
	if target.TraceContext {
		traceOf(r).Headers(req.Header.Set)
	}
	cleanEgress(req.Header, target)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if len(target.SecretRefs) > 0 && s.broker != nil && clearance.ExpectedOrigin != "" {
		hdrInj, injErr := s.broker.Inject(reqCtx, req, target.SecretRefs, clearance)
		if injErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error"})
			return
		}
		injected = injected.Merge(hdrInj)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maxResp := s.maxBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxBodyBytes
	}
	// A message that Seigo does not admit may still count at the target, such as the
	// answer to a request of its own.
	respBody, readErr := readCounted(r.Context(), resp.Body, maxResp, true)
	if readErr != nil || int64(len(respBody)) > maxResp {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream response incomplete or too large"})
		return
	}
	respBody = injected.Scrub(respBody)
	// RFC-004: persist read-only MCP response taint BEFORE returning bytes.
	if err := s.recordPassthroughIFCTaint(r, target); err != nil {
		s.internalError(w, "record the taint of the answer", err, map[string]any{"error": "ifc_taint_persist_failed"})
		return
	}
	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	if success && accept != nil && accept(resp.Header.Get("Content-Type"), respBody) != nil {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	copyUpstreamHeaders(w.Header(), resp.Header, true, injected)
	if success {
		// Last, when the response is certain to be written: a server request
		// the client never saw must not become answerable.
		p, _ := s.authenticate(r)
		targetName := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
		s.observeServerRequests(r.Context(), w, mcpPeer{s.boundTenant(p), p.actor(), targetName, mcpSession(resp.Header, r.Header.Get(protocol.HeaderMCPSessionID))},
			resp.Header.Get("Content-Type"), respBody)
	}
	writeTargetAnswer(w, resp.StatusCode, resp.Header.Get("Content-Type"), respBody, true)
}

// copyUpstreamHeaders copies the only upstream response headers Seigo
// forwards (Content-Type and Retry-After, plus the MCP transport headers for MCP
// targets).
// T11: an upstream can reflect an injected credential into a header, so a
// value that still contains any injected secret representation after
// scrubbing is dropped rather than forwarded.
func copyUpstreamHeaders(dst, src http.Header, mcp bool, inj *broker.Injected) {
	names := []string{"Content-Type", "Retry-After"}
	if mcp {
		names = append(names, protocol.MCPTransportHeaders...)
	}
	for _, h := range names {
		vs := src.Values(h)
		if len(vs) == 0 {
			continue
		}
		dst.Del(h)
		for _, v := range vs {
			if scrubbed := inj.ScrubString(v); scrubbed == v {
				dst.Add(h, v)
			}
		}
	}
}

// clientForRead returns the client for a read. Go's client sends a request again by
// itself when a connection that was used before turns out to be closed. A write must
// never go that way, and that a request is a GET does not show that it is no write:
// only a route that the target lists in keep_alive_reads does.
func (s *Server) clientForRead(target config.TargetConfig, method, cleanPath string) *http.Client {
	if target.ReusesConnection(method, cleanPath) {
		return s.readClient
	}
	return s.httpClient
}
