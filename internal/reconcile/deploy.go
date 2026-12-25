package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
)

// DeployDriver checks a specific deployment/revision at an operator-trusted
// endpoint. Provider selects defaults; fields can override provider API paths.
// A rollout that is pending, missing, or mismatched is always INCONCLUSIVE.
type DeployDriver struct {
	URL           string
	Headers       map[string]string
	Provider      string // http (default), k8s, vercel, fly (Machine API)
	DeploymentID  string
	RevisionID    string
	IDField       string // dot path or RFC 6901 JSON pointer
	RevisionField string
	ReadyField    string
	ReadyValue    any // exact JSON type/value; default true for generic HTTP
	Client        *http.Client
	Timeout       time.Duration
}

func (*DeployDriver) Name() string { return "deploy" }

// ObjectDriver issues HEAD only. ETags are opaque validators, not content
// hashes; ContentLength must be nonnegative. Missing/mismatched state cannot
// authorize a retry. Metadata keys omit the x-amz-meta- prefix.
type ObjectDriver struct {
	URL           string
	Headers       map[string]string
	ExpectedETag  string // preferred; ETag is retained for source compatibility
	ETag          string
	ContentLength *int64
	Metadata      map[string]string
	Client        *http.Client
	Timeout       time.Duration
}

func (*ObjectDriver) Name() string { return "object" }

var metaKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func stateRequest(ctx context.Context, method, raw string, headers map[string]string, req ProbeRequest) (*http.Request, error) {
	rendered, err := renderURL(raw, templateVars(req))
	if err != nil {
		return nil, errors.New("invalid state probe URL")
	}
	u, err := url.Parse(rendered)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
		return nil, errors.New("invalid state probe URL")
	}
	r, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid state probe request")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r, nil
}

// stateField supports JSON pointers for annotation keys containing dots/slashes.
func stateField(root any, field string) (any, bool) {
	parts := strings.Split(field, ".")
	if strings.HasPrefix(field, "/") {
		parts = strings.Split(strings.TrimPrefix(field, "/"), "/")
		for i, p := range parts {
			parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
		}
	}
	v := root
	for _, p := range parts {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return v, true
}
func jsonID(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}
func numberAt(root any, p string) (int64, bool) {
	v, ok := stateField(root, p)
	n, typed := v.(json.Number)
	if !ok || !typed {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil && i >= 0
}

func (d *DeployDriver) Probe(ctx context.Context, req ProbeRequest) (res ProbeResult) {
	start := time.Now()
	res = ProbeResult{Driver: d.Name(), Verdict: VerdictInconclusive, Reason: "deployment not independently confirmed"}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()
	// A static identity can describe an earlier successful rollout. At least
	// one identity must be bound to this run, rather than merely its URL.
	if !simpleStateTemplate(d.DeploymentID) && !simpleStateTemplate(d.RevisionID) {
		res.Reason = "run-bound deployment or revision identity required"
		return
	}
	deploymentID, err := renderStateValue(d.DeploymentID, req)
	if err != nil {
		return
	}
	revisionID, err := renderStateValue(d.RevisionID, req)
	if err != nil {
		return
	}
	if deploymentID == "" && revisionID == "" {
		res.Reason = "deployment or revision identity required"
		return
	}
	idField, revisionField, readyField, readyValue := d.IDField, d.RevisionField, d.ReadyField, d.ReadyValue
	if idField == "" {
		idField = "id"
	}
	if revisionField == "" {
		revisionField = "revision"
	}
	if readyField == "" {
		readyField = "ready"
	}
	if readyValue == nil {
		readyValue = true
	}
	switch d.Provider {
	case "", "http":
	case "vercel":
		if d.ReadyField == "" {
			readyField = "readyState"
		}
		if d.ReadyValue == nil {
			readyValue = "READY"
		}
	case "fly":
		if d.RevisionField == "" {
			revisionField = "version"
		}
		if d.ReadyField == "" {
			readyField = "state"
		}
		if d.ReadyValue == nil {
			readyValue = "started"
		}
	case "k8s":
		if d.IDField == "" {
			idField = "metadata.uid"
		}
		if d.RevisionField == "" {
			revisionField = "/metadata/annotations/deployment.kubernetes.io~1revision"
		}
	default:
		res.Reason = "unsupported deployment provider"
		return
	}
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := stateRequest(ctx, http.MethodGet, d.URL, d.Headers, req)
	if err != nil {
		res.Reason = "invalid deployment probe configuration"
		return
	}
	resp, err := probeClient(d.Client, timeout).Do(r)
	if err != nil {
		res.Reason = "deployment status unavailable"
		return
	}
	defer resp.Body.Close()
	res.Evidence = map[string]any{"http_status": resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBodyBytes+1))
	if err != nil || len(raw) > maxProbeBodyBytes {
		return
	}
	// Reuse the strict wire parser to reject duplicate members and ambiguous JSON.
	canon, err := canonjson.JCS(raw)
	if err != nil {
		return
	}
	var root any
	decoder := json.NewDecoder(strings.NewReader(string(canon)))
	decoder.UseNumber()
	if decoder.Decode(&root) != nil {
		return
	}
	if deploymentID != "" {
		v, ok := stateField(root, idField)
		if !ok || jsonID(v) != deploymentID {
			return
		}
	}
	if revisionID != "" {
		v, ok := stateField(root, revisionField)
		if !ok || jsonID(v) != revisionID {
			return
		}
	}
	if d.Provider == "k8s" {
		generation, gok := numberAt(root, "metadata.generation")
		observed, ook := numberAt(root, "status.observedGeneration")
		desired, dok := numberAt(root, "spec.replicas")
		updated, uok := numberAt(root, "status.updatedReplicas")
		available, aok := numberAt(root, "status.availableReplicas")
		replicas, rok := numberAt(root, "status.replicas")
		if !gok || !ook || observed < generation || !dok || !uok || !aok || !rok || desired == 0 || updated != desired || available != desired || replicas != desired {
			return
		}
	} else {
		v, ok := stateField(root, readyField)
		actual, actualErr := canonjson.JCSValue(v)
		expected, expectedErr := canonjson.JCSValue(readyValue)
		if !ok || actualErr != nil || expectedErr != nil || string(actual) != string(expected) {
			return
		}
	}
	res.Verdict = VerdictConfirmedCommitted
	res.Reason = "expected deployment identity is ready"
	res.Evidence["identity_matched"] = true
	return
}
func (d *ObjectDriver) Probe(ctx context.Context, req ProbeRequest) (res ProbeResult) {
	start := time.Now()
	res = ProbeResult{Driver: d.Name(), Verdict: VerdictInconclusive, Reason: "object state not independently confirmed"}
	defer func() { res.DurationMS = time.Since(start).Milliseconds() }()
	rawExpectedETag := d.ExpectedETag
	if rawExpectedETag == "" {
		rawExpectedETag = d.ETag
	} else if d.ETag != "" && d.ETag != rawExpectedETag {
		return
	}
	runBound := simpleStateTemplate(rawExpectedETag)
	for k, v := range d.Metadata {
		if !metaKey.MatchString(k) {
			return
		}
		if simpleStateTemplate(v) {
			runBound = true
		}
	}
	if !runBound {
		res.Reason = "run-bound object expected_etag or metadata constraint required"
		return
	}
	expectedETag, err := renderStateValue(rawExpectedETag, req)
	if err != nil {
		return
	}
	metadata := make(map[string]string, len(d.Metadata))
	for k, v := range d.Metadata {
		metadata[k], err = renderStateValue(v, req)
		if err != nil {
			return
		}
	}
	if expectedETag == "" && len(metadata) == 0 {
		res.Reason = "at least one object state constraint required"
		return
	}
	if d.ContentLength != nil && *d.ContentLength < 0 {
		return
	}
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := stateRequest(ctx, http.MethodHead, d.URL, d.Headers, req)
	if err != nil {
		res.Reason = "invalid object probe configuration"
		return
	}
	resp, err := probeClient(d.Client, timeout).Do(r)
	if err != nil {
		res.Reason = "object status unavailable"
		return
	}
	defer resp.Body.Close()
	res.Evidence = map[string]any{"http_status": resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		return
	}
	singleHeader := func(key string) (string, bool) {
		v := resp.Header.Values(key)
		return resp.Header.Get(key), len(v) == 1
	}
	if expectedETag != "" {
		v, ok := singleHeader("ETag")
		if !ok || v != expectedETag {
			return
		}
	}
	if d.ContentLength != nil {
		v, ok := singleHeader("Content-Length")
		n, err := strconv.ParseInt(v, 10, 64)
		if !ok || err != nil || n != *d.ContentLength {
			return
		}
	}
	for k, want := range metadata {
		v, ok := singleHeader("x-amz-meta-" + k)
		if !ok || v != want {
			return
		}
	}
	res.Verdict = VerdictConfirmedCommitted
	res.Reason = "expected object state matched"
	res.Evidence["state_matched"] = true
	return
}

func simpleStateTemplate(value string) bool {
	for _, action := range anyAction.FindAllString(value, -1) {
		if field := simpleField.FindStringSubmatch(action); field != nil && field[1] != "action" {
			return true
		}
	}
	return false
}

func renderStateValue(value string, req ProbeRequest) (string, error) {
	vars := templateVars(req)
	for _, action := range anyAction.FindAllString(value, -1) {
		field := simpleField.FindStringSubmatch(action)
		if field == nil {
			return "", errors.New("state expectations only allow simple input fields")
		}
		v, ok := vars[field[1]]
		if !ok || SafeURLValue(v) != nil {
			return "", errors.New("missing or unsafe state identity input")
		}
	}
	if strings.Contains(anyAction.ReplaceAllString(value, ""), "{{") || strings.Contains(anyAction.ReplaceAllString(value, ""), "}}") {
		return "", errors.New("invalid state identity template")
	}
	return renderValue(value, vars)
}
