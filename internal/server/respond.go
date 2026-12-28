package server

import (
	"bytes"
	"net/http"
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	if body, ok := v.(map[string]any); ok {
		if a := agentReplyOf(w); a != nil {
			a.answer(status, "application/json", body, "")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encodeJSON(w, v)
}
