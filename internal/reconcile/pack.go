package reconcile

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/config"
)

// A probe pack (seigo.probe-pack.v0) describes a read-only probe as data: one
// pinned GET or HEAD, and what its answer must say. It has no code, loops or
// expressions, so ValidateProbePack can judge all of it and evaluate always ends.
//
// evaluate answers in Kleene's three-valued logic. PRESENT and ABSENT each need a
// positive statement in a complete answer. Everything else is INCONCLUSIVE.

// PackSchema names the format.
const PackSchema = "seigo.probe-pack.v0"

const (
	maxPackFile        = 64 << 10
	defaultPackBody    = 1 << 20
	minPackBody        = 1 << 10
	maxPackBody        = 8 << 20
	defaultPackTimeout = 10 * time.Second
	maxPackTimeout     = 30 * time.Second
	defaultClockSkew   = 5 * time.Minute
	maxClockSkew       = time.Hour
	// maxRecordAge bounds how much later than the run a record may claim to be. A
	// time in milliseconds that is read as seconds would pass every floor.
	maxRecordAge = 366 * 24 * time.Hour
)

// ProbePack is a parsed pack. Parsing says nothing about its soundness.
type ProbePack struct {
	Schema      string          `yaml:"schema"`
	Name        string          `yaml:"name"`
	Request     PackRequest     `yaml:"request"`
	Correlation PackCorrelation `yaml:"correlation"`
	// Items points to the list of records. Without it the answer is one record
	// about this run.
	Items      *string        `yaml:"items"`
	Pagination PackPagination `yaml:"pagination"`
	Created    PackCreated    `yaml:"created"`
	// PresentWhen is about the record that carries the token, AbsentWhen about the
	// whole answer. All matchers of a list must hold.
	PresentWhen  []PackMatcher `yaml:"present_when"`
	AbsentWhen   []PackMatcher `yaml:"absent_when"`
	MaxBodyBytes int64         `yaml:"max_body_bytes"`

	// Digest is "sha256:" and the SHA-256 of the file.
	Digest string `yaml:"-"`
}

// PackRequest is the one request that a probe sends. Path and the values of
// Query may use {{.run_id}} and {{.idempotency_key}}, and nothing else.
type PackRequest struct {
	Method    string            `yaml:"method"`
	Origin    string            `yaml:"origin"`
	Path      string            `yaml:"path"`
	Query     map[string]string `yaml:"query"`
	Headers   map[string]string `yaml:"headers"`
	Redirects string            `yaml:"redirects"` // refuse, which is also the default
	Timeout   string            `yaml:"timeout"`
}

// PackCorrelation ties a record to the run: the text at Pointer must be Token.
type PackCorrelation struct {
	Token   string `yaml:"token"`
	Pointer string `yaml:"pointer"`
}

// PackPagination says how the API tells that there are more records. HasMore
// points to a boolean. Link says that the API uses the Link header (RFC 8288).
// Whatever the pack says, a next link or a has_more that is not false always
// makes an answer incomplete.
type PackPagination struct {
	HasMore string `yaml:"has_more"`
	Link    bool   `yaml:"link"`
}

// PackCreated says when a record was made. One from before the run is not its
// effect.
type PackCreated struct {
	Pointer   string `yaml:"pointer"`
	Format    string `yaml:"format"`     // rfc3339, unix, unix_ms or http_date
	ClockSkew string `yaml:"clock_skew"` // how far the target's clock may be behind
}

// PackMatcher holds one predicate about the value at Pointer (RFC 6901).
type PackMatcher struct {
	Pointer string `yaml:"pointer"`
	Equals  any    `yaml:"equals"`
	In      []any  `yaml:"in"`
	Empty   *bool  `yaml:"empty"`
}

func (m PackMatcher) wanted() []any {
	if m.Equals != nil {
		return []any{m.Equals}
	}
	return m.In
}

// ParseProbePack reads one YAML document. Unknown fields, aliases and a second
// document are errors.
func ParseProbePack(raw []byte) (*ProbePack, error) {
	if len(raw) > maxPackFile {
		return nil, fmt.Errorf("probe pack: more than %d bytes", maxPackFile)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("probe pack: %w", err)
	}
	if hasAlias(&root) {
		return nil, errors.New("probe pack: YAML aliases and anchors are not allowed")
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var p ProbePack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("probe pack: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("probe pack: the file must hold one document")
	}
	p.Digest = packDigest(raw)
	return &p, nil
}

func packDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hasAlias(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return true
	}
	for _, c := range n.Content {
		if hasAlias(c) {
			return true
		}
	}
	return false
}

func durationOr(s string, fallback time.Duration) (time.Duration, error) {
	if s == "" {
		return fallback, nil
	}
	return time.ParseDuration(s)
}

func (p *ProbePack) bodyLimit() int64 {
	if p.MaxBodyBytes == 0 {
		return defaultPackBody
	}
	return p.MaxBodyBytes
}

// parsePointer splits an RFC 6901 JSON Pointer into its reference tokens.
func parsePointer(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	if s[0] != '/' {
		return nil, fmt.Errorf("JSON Pointer %q must be empty or start with /", s)
	}
	tokens := strings.Split(s[1:], "/")
	for i, t := range tokens {
		for j := 0; j < len(t); j++ {
			if t[j] == '~' && (j+1 == len(t) || t[j+1] != '0' && t[j+1] != '1') {
				return nil, fmt.Errorf("JSON Pointer %q: ~ must be followed by 0 or 1", s)
			}
		}
		tokens[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
	}
	return tokens, nil
}

// resolvePointer returns the value at pointer, and whether there is one.
func resolvePointer(doc any, pointer string) (any, bool) {
	tokens, err := parsePointer(pointer)
	if err != nil {
		return nil, false
	}
	for _, t := range tokens {
		switch at := doc.(type) {
		case map[string]any:
			v, ok := at[t]
			if !ok {
				return nil, false
			}
			doc = v
		case []any:
			i, err := strconv.Atoi(t)
			if err != nil || strconv.Itoa(i) != t || i < 0 || i >= len(at) {
				return nil, false
			}
			doc = at[i]
		default:
			return nil, false
		}
	}
	return doc, true
}

// truth is a value of Kleene's strong three-valued logic. The zero value is
// unknown, so that what nobody looked at proves nothing.
type truth int8

const (
	unknown truth = iota
	no
	yes
)

// all is the conjunction. Of nothing it is unknown and not yes: a list of
// matchers that is empty holds for every answer.
func all(ts ...truth) truth {
	out := yes
	if len(ts) == 0 {
		return unknown
	}
	for _, t := range ts {
		if t == no {
			return no
		}
		if t == unknown {
			out = unknown
		}
	}
	return out
}

// some is the disjunction. Of nothing it is no: an empty list holds no record.
func some(ts ...truth) truth {
	out := no
	for _, t := range ts {
		if t == yes {
			return yes
		}
		if t == unknown {
			out = unknown
		}
	}
	return out
}

// sameScalar compares a JSON value with one that the pack wants. Values of
// different types, and numbers in another spelling, are neither equal nor
// different.
func sameScalar(got, want any) truth {
	is := func(equal bool) truth {
		if equal {
			return yes
		}
		return no
	}
	switch w := want.(type) {
	case string:
		if g, ok := got.(string); ok {
			return is(g == w)
		}
	case bool:
		if g, ok := got.(bool); ok {
			return is(g == w)
		}
	case int:
		if g, ok := got.(json.Number); ok {
			if n, err := strconv.ParseInt(g.String(), 10, 64); err == nil {
				return is(n == int64(w))
			}
		}
	}
	return unknown
}

func (m PackMatcher) match(doc any) truth {
	v, ok := resolvePointer(doc, m.Pointer)
	if !ok {
		return unknown
	}
	if m.Empty != nil {
		list, ok := v.([]any)
		switch {
		case !ok || !*m.Empty:
			return unknown
		case len(list) == 0:
			return yes
		}
		return no
	}
	wanted := m.wanted()
	if len(wanted) == 0 {
		return unknown
	}
	each := make([]truth, len(wanted))
	for i, w := range wanted {
		each[i] = sameScalar(v, w)
	}
	return some(each...)
}

func matchAll(ms []PackMatcher, doc any) truth {
	each := make([]truth, len(ms))
	for i, m := range ms {
		each[i] = m.match(doc)
	}
	return all(each...)
}

// correlates says whether a record carries the token of the run, byte for byte.
func (p *ProbePack) correlates(record any, token string) truth {
	v, _ := resolvePointer(record, p.Correlation.Pointer)
	got, ok := v.(string)
	switch {
	case !ok || token == "":
		return unknown
	case got == token:
		return yes
	}
	return no
}

// fresh says whether a record was made at floor or later.
func (p *ProbePack) fresh(record any, floor time.Time) truth {
	v, _ := resolvePointer(record, p.Created.Pointer)
	at, err := readTime(v, p.Created.Format)
	switch {
	case err != nil || at.After(floor.Add(maxRecordAge)):
		return unknown
	case at.Before(floor):
		return no
	}
	return yes
}

var errNoTime = errors.New("not a time in the format of the pack")

func readTime(v any, format string) (time.Time, error) {
	switch v := v.(type) {
	case string:
		switch format {
		case "rfc3339":
			return time.Parse(time.RFC3339Nano, v)
		case "http_date":
			return http.ParseTime(v)
		}
	case json.Number:
		n, err := strconv.ParseInt(v.String(), 10, 64)
		switch {
		case err != nil:
		case format == "unix":
			return time.Unix(n, 0), nil
		case format == "unix_ms":
			return time.UnixMilli(n), nil
		}
	}
	return time.Time{}, errNoTime
}

// packAnswer is what came back. cut says that it did not fit the limit.
type packAnswer struct {
	status int
	header http.Header
	body   []byte
	cut    bool
}

// evaluate judges an answer. It reads no clock and asks nobody.
func (p *ProbePack) evaluate(a packAnswer, token string, floor time.Time) (Verdict, string) {
	unclear := func(format string, args ...any) (Verdict, string) {
		return VerdictInconclusive, fmt.Sprintf(format, args...)
	}
	if a.status != http.StatusOK {
		return unclear("HTTP %d proves nothing: only a 200 says what the target holds", a.status)
	}
	if a.cut {
		return unclear("the answer is larger than %d bytes", p.bodyLimit())
	}
	if age := a.header.Values("Age"); len(age) > 0 && (len(age) != 1 || strings.TrimSpace(age[0]) != "0") {
		return unclear("the answer comes from a cache (it has an Age)")
	}
	switch linkHasNext(a.header.Values("Link")) {
	case yes:
		return unclear("the answer is one page of several (Link: rel=\"next\")")
	case unknown:
		return unclear("the Link header is malformed, so nobody knows whether there are more pages")
	}
	var doc any
	if p.Request.Method == http.MethodHead {
		doc = headerDocument(a.header)
	} else {
		var err error
		if doc, err = canonjson.ParseStrict(a.body); err != nil {
			return unclear("the answer is not one unambiguous JSON value")
		}
	}
	if top, ok := doc.(map[string]any); ok {
		if more, ok := top["has_more"]; ok && more != any(false) {
			return unclear("the answer is one page of several (has_more is not false)")
		}
	}
	if at := p.Pagination.HasMore; at != "" {
		if more, _ := resolvePointer(doc, at); more != any(false) {
			return unclear("the answer does not say that it is complete (%s is not false)", at)
		}
	}

	record := func(r any) truth {
		return all(p.correlates(r, token), p.fresh(r, floor), matchAll(p.PresentWhen, r))
	}
	var present, absent truth
	if p.Items == nil {
		present = record(doc)
		absent = all(p.correlates(doc, token), matchAll(p.AbsentWhen, doc))
	} else {
		v, _ := resolvePointer(doc, *p.Items)
		list, ok := v.([]any)
		if !ok {
			return unclear("the answer has no list at %q", *p.Items)
		}
		each := make([]truth, len(list))
		for i, r := range list {
			each[i] = record(r)
		}
		present, absent = some(each...), matchAll(p.AbsentWhen, doc)
	}
	switch {
	case present == yes && absent == no:
		return VerdictConfirmedCommitted, "a record made since the run carries its token and satisfies present_when"
	case absent == yes && present == no:
		return VerdictConfirmedAbsent, "the complete answer satisfies absent_when and holds no record of the run"
	}
	return unclear("the answer proves neither that the write landed nor that it did not")
}

// headerDocument makes a JSON object of the headers of an answer to HEAD, with
// lower-case names. A header that is there twice is a list, which no matcher takes.
func headerDocument(h http.Header) map[string]any {
	doc := make(map[string]any, len(h))
	for name, values := range h {
		if len(values) == 1 {
			doc[strings.ToLower(name)] = values[0]
			continue
		}
		list := make([]any, len(values))
		for i, v := range values {
			list[i] = v
		}
		doc[strings.ToLower(name)] = list
	}
	return doc
}

// linkHasNext says whether Link headers (RFC 8288) name a next page. It is
// unknown when they cannot be read.
func linkHasNext(values []string) truth {
	out := no
	for _, v := range values {
		t := linkNext(v)
		if t == yes {
			return yes
		}
		if t == unknown {
			out = unknown
		}
	}
	return out
}

func linkNext(s string) truth {
	const space = " \t"
	next := false
	for s = strings.TrimLeft(s, space+","); s != ""; s = strings.TrimLeft(s, space+",") {
		if s[0] != '<' {
			return unknown
		}
		end := strings.IndexByte(s, '>')
		if end < 0 {
			return unknown
		}
		s = strings.TrimLeft(s[end+1:], space)
		for s != "" && s[0] == ';' {
			s = strings.TrimLeft(s[1:], space)
			i := strings.IndexAny(s, "=;,")
			name, value := s, ""
			if i < 0 {
				s = ""
			} else {
				name, s = s[:i], s[i:]
			}
			if s != "" && s[0] == '=' {
				var ok bool
				if value, s, ok = linkValue(strings.TrimLeft(s[1:], space)); !ok {
					return unknown
				}
				s = strings.TrimLeft(s, space)
			}
			if strings.EqualFold(strings.TrimRight(name, space), "rel") {
				for _, rel := range strings.Fields(value) {
					next = next || strings.EqualFold(rel, "next")
				}
			}
		}
		if s != "" && s[0] != ',' {
			return unknown
		}
	}
	if next {
		return yes
	}
	return no
}

// linkValue reads a token or a quoted string and returns what follows it.
func linkValue(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		i := strings.IndexAny(s, ";, \t")
		if i < 0 {
			i = len(s)
		}
		return s[:i], s[i:], !strings.Contains(s[:i], `"`)
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return b.String(), s[i+1:], true
		case '\\':
			if i++; i == len(s) {
				return "", "", false
			}
		}
		b.WriteByte(s[i])
	}
	return "", "", false
}

// PackDriver probes as a pack says. NewPackDriver makes it.
type PackDriver struct {
	pack       *ProbePack
	SecretRefs []config.SecretRef // from seigo.yaml: a pack names no secrets
	Broker     *broker.Broker
	Timeout    time.Duration // an upper bound besides that of the pack
	Client     *http.Client
}

// NewPackDriver refuses a pack that ValidateProbePack refuses.
func NewPackDriver(p *ProbePack) (*PackDriver, error) {
	if err := ValidateProbePack(p); err != nil {
		return nil, err
	}
	return &PackDriver{pack: p}, nil
}

func (d *PackDriver) Name() string { return "pack" }

// url renders the request and the token of a run.
func (p *ProbePack) url(req ProbeRequest) (target, token string, err error) {
	vars := map[string]string{"run_id": req.RunID, "idempotency_key": req.IdempotencyKey}
	if token, err = renderURL(p.Correlation.Token, vars); err != nil {
		return "", "", err
	}
	path, err := renderURL(p.Request.Path, vars)
	if err != nil {
		return "", "", err
	}
	query := url.Values{}
	for k, v := range p.Request.Query {
		if v, err = renderURL(v, vars); err != nil {
			return "", "", err
		}
		query.Set(k, v)
	}
	target = p.Request.Origin + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	return target, token, nil
}

// Probe sends the one request of the pack and judges the answer.
func (d *PackDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start, p := time.Now(), d.pack
	evidence := map[string]any{"pack": p.Name, "pack_digest": p.Digest}
	result := func(v Verdict, reason string) ProbeResult {
		return ProbeResult{Verdict: v, Driver: d.Name(), Reason: reason, Evidence: evidence, DurationMS: time.Since(start).Milliseconds()}
	}
	unclear := func(what string, err error) ProbeResult {
		return result(VerdictInconclusive, fmt.Sprintf("%s: %v", what, err))
	}
	created, err := time.Parse(time.RFC3339Nano, req.CreatedAt)
	if err != nil {
		return result(VerdictInconclusive, "the run has no creation time, so an older record could pass for its effect")
	}
	timeout, err1 := durationOr(p.Request.Timeout, defaultPackTimeout)
	skew, err2 := durationOr(p.Created.ClockSkew, defaultClockSkew)
	if err := errors.Join(err1, err2); err != nil {
		return unclear("read the pack", err)
	}
	for _, limit := range []time.Duration{d.Timeout, req.Timeout} {
		if limit > 0 {
			timeout = min(timeout, limit)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target, token, err := p.url(req)
	if err != nil {
		return unclear("render the request", err)
	}
	evidence["url"] = target
	httpReq, err := http.NewRequestWithContext(ctx, p.Request.Method, target, nil)
	if err != nil {
		return unclear("build the request", err)
	}
	for k, v := range p.Request.Headers {
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("Cache-Control", "no-cache")
	var secrets *broker.Injected
	if len(d.SecretRefs) > 0 {
		b := d.Broker
		if b == nil {
			b = broker.New()
		}
		if secrets, err = b.Inject(ctx, httpReq, d.SecretRefs, broker.Clearance{Probe: true, ExpectedOrigin: p.Request.Origin}); err != nil {
			return unclear("inject secret_refs", err)
		}
	}
	resp, err := probeClient(d.Client, timeout).Do(httpReq)
	if err != nil {
		return result(VerdictInconclusive, secrets.ScrubString(fmt.Sprintf("the request failed: %v", err)))
	}
	defer func() { _ = resp.Body.Close() }()
	evidence["http_status"] = resp.StatusCode
	answer := packAnswer{status: resp.StatusCode, header: resp.Header}
	limit := p.bodyLimit()
	answer.body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return result(VerdictInconclusive, secrets.ScrubString(fmt.Sprintf("the answer broke off: %v", err)))
	}
	size := int64(len(answer.body))
	if p.Request.Method == http.MethodHead {
		for k, vs := range resp.Header {
			for _, v := range vs {
				size += int64(len(k) + len(v))
			}
		}
	}
	answer.cut = size > limit
	return result(p.evaluate(answer, token, created.Add(-skew)))
}
