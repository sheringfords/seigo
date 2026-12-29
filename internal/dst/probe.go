package dst

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ProbeLies are the ways in which ProbeTransport spoils the answer to a probe.
// None of them says anything about the write any more. They are written here
// without the code of the gate of internal/reconcile, so that the two do not
// share a mistake.
var ProbeLies = []string{"redirect", "hidden_404", "server_error", "rate_limited", "empty_200", "has_more", "link_next", "near_miss", "pre_run",
	"malformed_json", "timeout", "oversized"}

// ProbeTransport passes the reads of a probe on to Next and, when Faults says so,
// answers with something else. It understands answers of the form
// {"data": [{"reference": text, "created_at": RFC 3339, ...}], "has_more": bool}.
type ProbeTransport struct {
	Next   http.RoundTripper
	Faults *FaultInjector
	// Oversize is how many bytes a client must not accept.
	Oversize int

	mu   sync.Mutex
	told map[string]int
}

// Told counts the lies that were told, by kind.
func (t *ProbeTransport) Told() map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]int, len(t.told))
	for k, n := range t.told {
		out[k] = n
	}
	return out
}

type brokenBody struct{ io.Reader }

func (b brokenBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		err = context.DeadlineExceeded
	}
	return n, err
}

// RoundTrip implements http.RoundTripper.
func (t *ProbeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.Next.RoundTrip(req)
	if err != nil || req.Method != http.MethodGet || resp.StatusCode != http.StatusOK {
		return resp, err
	}
	lie := t.Faults.ProbeLie(req.Method, req.URL.Path)
	if lie == "" {
		return resp, nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.told == nil {
		t.told = map[string]int{}
	}
	t.told[lie]++
	t.mu.Unlock()

	const none = `{"data":[],"has_more":false}`
	var doc struct {
		Data    []map[string]any `json:"data"`
		HasMore bool             `json:"has_more"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	records := func(change func(map[string]any)) []byte {
		if len(doc.Data) == 0 { // a record of somebody else
			doc.Data = []map[string]any{{"reference": req.URL.Query().Get("reference"), "created_at": t.now().Format(time.RFC3339Nano), "status": "succeeded"}}
		}
		for _, r := range doc.Data {
			change(r)
		}
		raw, _ := json.Marshal(doc)
		return raw
	}
	var out io.Reader
	switch lie {
	case "redirect":
		resp.StatusCode, out = http.StatusFound, strings.NewReader(none)
		resp.Header.Set("Location", "/nothing-here")
	case "hidden_404":
		resp.StatusCode, out = http.StatusNotFound, strings.NewReader(none)
	case "server_error":
		resp.StatusCode, out = http.StatusInternalServerError, strings.NewReader(none)
	case "rate_limited":
		resp.StatusCode, out = http.StatusTooManyRequests, strings.NewReader(none)
	case "empty_200":
		out = strings.NewReader("")
	case "has_more":
		out = strings.NewReader(`{"data":[],"has_more":true}`)
	case "link_next":
		resp.Header.Set("Link", `<https://dst-target.internal/v1/operations?page=2>; rel="next"`)
		out = strings.NewReader(none)
	case "near_miss":
		out = bytes.NewReader(records(func(r map[string]any) { r["reference"] = r["reference"].(string) + "0" }))
	case "pre_run":
		out = bytes.NewReader(records(func(r map[string]any) { r["created_at"] = t.now().AddDate(-1, 0, 0).Format(time.RFC3339Nano) }))
	case "malformed_json":
		out = strings.NewReader(none + "]")
	case "timeout":
		out = brokenBody{strings.NewReader(none)}
	case "oversized":
		out = strings.NewReader(none + strings.Repeat(" ", t.Oversize))
	}
	resp.ContentLength, resp.Body = -1, io.NopCloser(out)
	resp.Header.Del("Content-Length")
	return resp, nil
}

func (t *ProbeTransport) now() time.Time {
	return time.Unix(0, func() int64 {
		t.Faults.mu.Lock()
		defer t.Faults.mu.Unlock()
		return t.Faults.nowLocked()
	}()).UTC()
}
