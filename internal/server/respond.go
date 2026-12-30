package server

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
)

type captureResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

// code returns the response status; a body without WriteHeader means 200.
func (c *captureResponseWriter) code() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}

func (c *captureResponseWriter) Header() http.Header         { return c.header }
func (c *captureResponseWriter) WriteHeader(statusCode int)  { c.status = statusCode }
func (c *captureResponseWriter) Write(b []byte) (int, error) { return c.body.Write(b) }

// writeJSON writes an answer of Seigo's own. An error, which has a status from 400 on
// and an "error" member, becomes a problem (RFC 9457). Not so in a captured response:
// what Seigo asks itself keeps the plain form.
func writeJSON(w http.ResponseWriter, status int, v any) {
	if body, ok := v.(map[string]string); ok {
		wide := make(map[string]any, len(body))
		for k, s := range body {
			wide[k] = s
		}
		v = wide
	}
	if body, ok := v.(map[string]any); ok {
		if a := agentReplyOf(w); a != nil {
			a.answer(status, "application/json", body, "")
			return
		}
		if c := controlReplyOf(w); c != nil && isProblem(status, body) {
			c.problem(status, body)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encodeJSON(w, v)
}

// isProblem tells an error from a report about something that is not well, which has a
// "status" of its own: that of /v1/health.
func isProblem(status int, body map[string]any) bool {
	if _, report := body["status"].(string); report || status < 400 {
		return false
	}
	_, ok := body["error"].(string)
	return ok
}

// controlReply is the response writer of every route that agentReply is not for.
type controlReply struct {
	http.ResponseWriter
	r *http.Request
}

func (c *controlReply) Unwrap() http.ResponseWriter { return c.ResponseWriter }

func controlReplyOf(w http.ResponseWriter) *controlReply {
	for {
		if c, ok := w.(*controlReply); ok {
			return c
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
}

func (c *controlReply) problem(status int, body map[string]any) {
	// A repeated request about an effect finds the effect by its key or its ID, and a
	// probe only reads at the target.
	again := c.r.Method == http.MethodGet || c.r.Method == http.MethodHead ||
		strings.HasPrefix(c.r.URL.Path, "/v1/effects/") || strings.HasSuffix(c.r.URL.Path, "/probe")
	feedback.ReadControl(status, again, body).Problem(status, body)
	c.Header().Set("Content-Type", protocol.ContentTypeProblem)
	c.WriteHeader(status)
	encodeJSON(c, body)
}
