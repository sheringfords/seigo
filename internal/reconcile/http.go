package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/config"
)

const maxProbeBodyBytes = 64 * 1024

// HTTPDriver probes an HTTP endpoint with a read-only GET request and optionally
// injects Idempotency-Key on outbound HTTP dispatches.
type HTTPDriver struct {
	URL              string
	Headers          map[string]string
	SecretRefs       []config.SecretRef
	Broker           *broker.Broker
	CommittedStatus  []int
	AbsentStatus     []int
	JSONField        string
	JSONEquals       string
	JSONAbsentEquals string
	Timeout          time.Duration
	Client           *http.Client
}

func (d *HTTPDriver) Name() string { return "http" }

// NewDispatchRequest builds an outbound HTTP request with the Idempotency-Key header injected.
func (d *HTTPDriver) NewDispatchRequest(ctx context.Context, method, rawURL string, body io.Reader, idempotencyKey string, extraHeaders map[string]string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	for k, v := range d.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	return req, nil
}

// Probe issues a read-only HTTP GET to verify whether the write landed.
func (d *HTTPDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	vars := templateVars(req)
	if hostIsTemplate(d.URL) {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     "the scheme and host of a probe URL must be literal: an input would choose who answers",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	renderedURL, err := renderURL(d.URL, vars)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("render probe URL: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	// RFC-003 + Round 5 B1-H4/B1-M5: resolve probe SecretRefs (URL + header)
	// via broker with origin-pinned Probe clearance and scrub all outputs.
	var injected *broker.Injected
	var probeClearance broker.Clearance
	dispatchURL := renderedURL
	if len(d.SecretRefs) > 0 {
		brk := d.Broker
		if brk == nil {
			brk = broker.New()
		}
		// T11: pin credentials to the operator's template origin. A templated
		// scheme or host (or a rendered URL whose origin differs from the
		// template's) would let run inputs choose where the secret goes.
		origin, oErr := staticTemplateOrigin(d.URL)
		if oErr != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("probe secret_refs require a static origin: %v", oErr),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		probeClearance = broker.Clearance{Probe: true, ExpectedOrigin: origin}
		expURL, urlInj, expErr := brk.ExpandURL(probeCtx, renderedURL, d.SecretRefs, probeClearance)
		if expErr != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("resolve probe secret URL: %v", expErr),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		dispatchURL = expURL
		injected = injected.Merge(urlInj)
	}

	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, dispatchURL, nil)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     injected.ScrubString(fmt.Sprintf("build GET request: %v", err)),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if strings.TrimSpace(req.IdempotencyKey) != "" {
		httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}
	for k, v := range d.Headers {
		rv, err := renderValue(v, vars)
		if err != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("render header %q: %v", k, err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		httpReq.Header.Set(k, rv)
	}
	if len(d.SecretRefs) > 0 {
		brk := d.Broker
		if brk == nil {
			brk = broker.New()
		}
		hdrInj, injErr := brk.Inject(probeCtx, httpReq, d.SecretRefs, probeClearance)
		if injErr != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     injected.ScrubString(fmt.Sprintf("inject probe secret_refs: %v", injErr)),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		injected = injected.Merge(hdrInj)
	}

	client := probeClient(d.Client, timeout)
	resp, err := client.Do(httpReq)
	if err != nil {
		return ProbeResult{
			Verdict: VerdictInconclusive,
			Driver:  d.Name(),
			Reason:  injected.ScrubString(fmt.Sprintf("HTTP probe request failed: %v", err)),
			Evidence: map[string]any{
				"url": injected.ScrubString(renderedURL),
			},
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes+1))
	tooLarge := len(body) > maxProbeBodyBytes
	body = injected.Scrub(body)
	durMS := time.Since(start).Milliseconds()
	evidence := map[string]any{
		"url":         injected.ScrubString(renderedURL),
		"http_status": resp.StatusCode,
	}

	if readErr != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("read HTTP probe body: %v", readErr),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	committedCodes := d.CommittedStatus
	if len(committedCodes) == 0 {
		committedCodes = []int{http.StatusOK}
	}
	// A 404 can come from a gateway, a wrong path or a target that is not ready, so
	// only a status that the operator named says that the write is absent.
	if slices.Contains(d.AbsentStatus, resp.StatusCode) {
		return ProbeResult{
			Verdict:    VerdictConfirmedAbsent,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned HTTP %d (confirmed absent)", renderedURL, resp.StatusCode),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	if !slices.Contains(committedCodes, resp.StatusCode) {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned unexpected HTTP %d", renderedURL, resp.StatusCode),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	// The status says that the page exists. That this write is on it, only the body can
	// say.
	if strings.TrimSpace(d.JSONField) == "" || strings.TrimSpace(d.JSONEquals) == "" {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned HTTP %d, which proves nothing without json_field and json_equals", renderedURL, resp.StatusCode),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	if tooLarge {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned more than %d bytes, so %q was not read", renderedURL, maxProbeBodyBytes, d.JSONField),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	val, found, parseErr := extractJSONPath(body, d.JSONField)
	if parseErr != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned HTTP %d but JSON parse failed: %v", renderedURL, resp.StatusCode, parseErr),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	evidence["json_field"] = d.JSONField
	if !found {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned HTTP %d but JSON field %q was missing", renderedURL, resp.StatusCode, d.JSONField),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	valStr := stringifyJSONValue(val)
	evidence["json_value"] = valStr

	expectedCommitted, err := renderValue(d.JSONEquals, vars)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("render json_equals: %v", err),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	if valStr == expectedCommitted {
		return ProbeResult{
			Verdict:    VerdictConfirmedCommitted,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("GET %s returned HTTP %d with %s=%q (confirmed committed)", renderedURL, resp.StatusCode, d.JSONField, valStr),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	if strings.TrimSpace(d.JSONAbsentEquals) != "" {
		expectedAbsent, err := renderValue(d.JSONAbsentEquals, vars)
		if err == nil && valStr == expectedAbsent {
			// The write can be on a page that this probe did not read.
			if more, ok, _ := extractJSONPath(body, "has_more"); linkHasNext(resp.Header.Values("Link")) != no || ok && more != any(false) {
				return ProbeResult{
					Verdict:    VerdictInconclusive,
					Driver:     d.Name(),
					Reason:     fmt.Sprintf("GET %s returned one page of several; absence needs all of them", renderedURL),
					Evidence:   evidence,
					DurationMS: durMS,
				}
			}
			return ProbeResult{
				Verdict:    VerdictConfirmedAbsent,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("GET %s returned HTTP %d with %s=%q (confirmed absent)", renderedURL, resp.StatusCode, d.JSONField, valStr),
				Evidence:   evidence,
				DurationMS: durMS,
			}
		}
	}

	return ProbeResult{
		Verdict:    VerdictInconclusive,
		Driver:     d.Name(),
		Reason:     fmt.Sprintf("GET %s returned HTTP %d with %s=%q (expected %q)", renderedURL, resp.StatusCode, d.JSONField, valStr, expectedCommitted),
		Evidence:   evidence,
		DurationMS: durMS,
	}
}

func extractJSONPath(body []byte, path string) (any, bool, error) {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, errors.New("trailing data")
	}
	curr := root
	for _, seg := range strings.Split(path, ".") {
		m, ok := curr.(map[string]any)
		if !ok {
			return nil, false, nil
		}
		next, exists := m[seg]
		if !exists {
			return nil, false, nil
		}
		curr = next
	}
	return curr, true, nil
}

func stringifyJSONValue(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case string:
		return val
	case json.Number:
		return val.String()
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		b, _ := json.Marshal(val)
		return string(b)
	}
}

// hostIsTemplate reports whether a placeholder stands before the path of a URL.
func hostIsTemplate(tmpl string) bool {
	head := tmpl
	if _, rest, ok := strings.Cut(tmpl, "://"); ok {
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			head = tmpl[:len(tmpl)-len(rest)+i]
		}
	}
	return strings.Contains(head, "{{")
}

// staticTemplateOrigin returns the lowercase scheme://host of a probe URL
// template, refusing templates whose scheme or authority contains a
// placeholder or userinfo.
func staticTemplateOrigin(tmpl string) (string, error) {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(tmpl), "://")
	if !ok {
		return "", fmt.Errorf("url %q has no scheme", tmpl)
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	if strings.Contains(scheme, "{{") || strings.Contains(authority, "{{") || strings.Contains(authority, "@") || authority == "" {
		return "", fmt.Errorf("scheme and host must be literal and carry no userinfo")
	}
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", scheme)
	}
	u, err := url.Parse(scheme + "://" + authority)
	if err != nil || u.Host == "" || u.Host != authority {
		return "", fmt.Errorf("invalid authority %q", authority)
	}
	return scheme + "://" + strings.ToLower(u.Host), nil
}
