package dst

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// TargetFailures are the ways in which TargetTransport spoils the answer to a write
// that the target has applied. A target that is not atomic does this: it writes, then
// something else breaks, and the caller gets an error or no answer that it can read.
var TargetFailures = []string{"bad_request", "not_found", "conflict", "unprocessable", "server_error", "unavailable", "redirect",
	"malformed_json", "binary", "empty", "cut_off"}

// TargetTransport passes requests on to Next. When Faults says so, the answer to a write
// that Next accepted is replaced by one of TargetFailures. The write stays.
type TargetTransport struct {
	Next   http.RoundTripper
	Faults *FaultInjector

	mu   sync.Mutex
	told map[string]int
}

// Told counts the failures by kind.
func (t *TargetTransport) Told() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]int, len(t.told))
	for k, n := range t.told {
		out[k] = n
	}
	return out
}

// RoundTrip implements http.RoundTripper.
func (t *TargetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.Next.RoundTrip(req)
	if err != nil || req.Method == http.MethodGet || resp.StatusCode != http.StatusOK {
		return resp, err // nothing was applied, or the caller does not know anyway
	}
	how := t.Faults.TargetFailure(req.Method, req.URL.Path)
	if how == "" {
		return resp, nil
	}
	t.mu.Lock()
	if t.told == nil {
		t.told = map[string]int{}
	}
	t.told[how]++
	t.mu.Unlock()
	_ = resp.Body.Close()
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1

	var body io.Reader = strings.NewReader(`{"error":"nothing was done"}`) // which is not true
	switch how {
	case "bad_request":
		resp.StatusCode = http.StatusBadRequest
	case "not_found":
		resp.StatusCode = http.StatusNotFound
	case "conflict":
		resp.StatusCode = http.StatusConflict
	case "unprocessable":
		resp.StatusCode = http.StatusUnprocessableEntity
	case "server_error":
		resp.StatusCode = http.StatusInternalServerError
	case "unavailable":
		resp.StatusCode = http.StatusServiceUnavailable
		resp.Header.Set("Retry-After", "0") // an invitation to send it again
	case "redirect":
		resp.StatusCode = http.StatusTemporaryRedirect
		resp.Header.Set("Location", req.URL.Path) // an invitation too
	case "malformed_json":
		body = strings.NewReader(`{"ok":tru`)
	case "binary":
		resp.Header.Set("Content-Type", "application/octet-stream")
		body = strings.NewReader("\x00\xff\xfe\x80{\"ok\":\x1b[2J\r\n\x00")
	case "empty":
		body = strings.NewReader("")
	case "cut_off":
		body = brokenBody{strings.NewReader(`{"ok":`)}
	}
	resp.Status = http.StatusText(resp.StatusCode)
	resp.Body = io.NopCloser(body)
	return resp, nil
}
