package shadow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// Replay sends an app's recorded read-only traffic to a candidate that Seigo
// itself starts, on the exact code and database copy under verification, and
// compares the answers with the recorded ones.

const (
	// MaxAnswer is the largest answer that is recorded or compared.
	MaxAnswer        = 256 << 10
	maxPinned        = 1000
	maxDiffs         = 20
	maxRegressions   = 50
	serveStartup     = 30 * time.Second
	replayTimeout    = 5 * time.Minute
	replayCallLimit  = 10 * time.Second
	redacted         = "[REDACTED]"
	ignored          = "[IGNORED]"
	embedded         = "$json" // holds JSON that was encoded in a string
	bodyText         = "$text" // holds a body that has no canonical form
	kindHTTP         = "http"
	kindMCP          = "mcp"
	mediaJSON        = "application/json"
	fixedWidthMicros = "2006-01-02T15:04:05.000000Z"
)

// replayHeaders are the only request headers that are recorded and replayed.
var replayHeaders = []string{"Accept", "Accept-Language", "Content-Type", "Mcp-Protocol-Version"}

// Exchange is a request and the answer that production gave, or must give.
type Exchange struct {
	Kind    string            `json:"kind"` // http or mcp
	Method  string            `json:"method"`
	Path    string            `json:"path"` // escaped
	Query   string            `json:"query,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Expect  Expect            `json:"expect"`
}

// Expect describes the answer. Only Status is required; ContentType and Body
// are compared when set. Body is normalized and holds no sensitive value.
type Expect struct {
	Status      int             `json:"status"`
	ContentType string          `json:"content_type,omitempty"` // without parameters
	Body        json.RawMessage `json:"body,omitempty"`
	// Required are JSON paths that must exist in the answer.
	Required []string `json:"required,omitempty"`
}

// bound returns x as digests cover it. JSON may hold what RFC 8785 has no form
// for, such as an integer beyond 2^53; an answer with such a body is covered as
// the text of the body.
func (x Exchange) bound() Exchange {
	body := x.Expect.Body
	if len(body) == 0 {
		return x
	}
	if _, err := canonjson.JCS(body); err != nil || bytes.Contains(body, []byte(bodyText)) {
		text, err := json.Marshal(body) // as it is after any transport
		if err == nil {
			text, err = json.Marshal(map[string]string{bodyText: string(text)})
		}
		if err == nil {
			x.Expect.Body = text
		}
	}
	return x
}

func (x Exchange) requestID() (string, error) {
	headers := x.Headers
	if len(headers) == 0 {
		headers = nil // stored without the field
	}
	return digest("seigo.shadow-request.v1", []any{x.Kind, x.Method, x.Path, x.Query, headers, canonicalBody(x.Body)})
}

func (x Exchange) String() string {
	s := x.Method + " " + x.Path
	if x.Query != "" {
		s += "?" + x.Query
	}
	return s
}

// TrafficItem is one exchange that replay sends.
type TrafficItem struct {
	ID string `json:"id"`
	Exchange
	// Pinned fixtures were registered by a steward and are never evicted.
	Pinned     bool   `json:"pinned"`
	RecordedBy string `json:"recorded_by"`
	RecordedAt string `json:"recorded_at"`
	// RuleID is set for the fixture of a disengagement rule.
	RuleID string `json:"rule_id,omitempty"`
}

// ReplayReport is the result of one replay. The same candidate and corpus give
// the same digest: it holds no times and no answer values.
type ReplayReport struct {
	Digest string `json:"replay_digest"`
	// Candidate covers the session, the code tree and the database changes.
	Candidate   string       `json:"candidate_digest"`
	Corpus      string       `json:"corpus_digest"`
	Total       int          `json:"total"`
	Passed      int          `json:"passed"`
	Regressions []Regression `json:"regressions"` // the first 50
}

// Regression is one request that the candidate answers differently.
type Regression struct {
	ID      string   `json:"id"`
	RuleID  string   `json:"rule_id,omitempty"`
	Request string   `json:"request"`
	Diffs   []string `json:"diffs"`
}

func (r ReplayReport) digest() (string, error) {
	r.Digest = ""
	return digest("seigo.shadow-replay.v1", r)
}

func (r ReplayReport) is(want string) bool {
	got, err := r.digest()
	return err == nil && got == want
}

// --- Scrubbing and normalization ---

// sensitive returns the test for field names whose values are never stored.
func sensitive(cfg *config.ShadowReplay) func(string) bool {
	return func(name string) bool {
		return proof.IsSecretKey(name) || cfg != nil && slices.ContainsFunc(cfg.SensitiveFields, func(f string) bool {
			return strings.EqualFold(strings.TrimSpace(f), name)
		})
	}
}

func decodeJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("more than one JSON value")
	}
	return v, nil
}

// embeddedJSON decodes a string that holds a JSON object or array, as the text
// of an MCP result does.
func embeddedJSON(s string) (any, bool) {
	t := strings.TrimSpace(s)
	if t == "" || t[0] != '{' && t[0] != '[' {
		return nil, false
	}
	v, err := decodeJSON([]byte(t))
	return v, err == nil
}

// scrub removes sensitive values and unfolds JSON held in strings. Scrubbing a
// scrubbed value changes nothing.
func scrub(v any, secret func(string) bool) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if secret(k) {
				out[k] = redacted
			} else {
				out[k] = scrub(item, secret)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = scrub(item, secret)
		}
		return out
	case string:
		if inner, ok := embeddedJSON(v); ok {
			return map[string]any{embedded: scrub(inner, secret)}
		}
		return proof.RedactTextSecrets(v)
	}
	return v
}

// holdsSensitive reports whether a request value would have to be changed
// before it is stored. A changed request would not be the recorded one.
func holdsSensitive(v any, secret func(string) bool) bool {
	switch v := v.(type) {
	case map[string]any:
		for k, item := range v {
			if secret(k) || holdsSensitive(item, secret) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, func(item any) bool { return holdsSensitive(item, secret) })
	case string:
		if inner, ok := embeddedJSON(v); ok {
			return holdsSensitive(inner, secret)
		}
		return proof.RedactTextSecrets(v) != v
	}
	return false
}

// redactBody scrubs a request body that is stored as evidence.
func redactBody(body string, secret func(string) bool) string {
	v, err := decodeJSON([]byte(body))
	if err != nil {
		return proof.RedactTextSecrets(body)
	}
	if !holdsSensitive(v, secret) {
		return body
	}
	raw, err := json.Marshal(scrub(v, secret))
	if err != nil {
		return redacted
	}
	return string(raw)
}

// mark replaces the values at a path, so that they may differ but must exist.
func mark(v any, path []string) any {
	if len(path) == 0 {
		return ignored
	}
	name, rest := path[0], path[1:]
	deep := name == ".."
	if deep {
		name, rest = path[1], path[2:]
	}
	each := func(key string, item any) any {
		if deep {
			item = mark(item, path)
		}
		if name == "*" || name == key {
			item = mark(item, rest)
		}
		return item
	}
	switch v := v.(type) {
	case map[string]any:
		for k, item := range v {
			v[k] = each(k, item)
		}
	case []any:
		for i, item := range v {
			v[i] = each(strconv.Itoa(i), item)
		}
	}
	return v
}

func markAll(v any, paths []string) (any, error) {
	for _, p := range paths {
		path, err := config.ParseJSONPath(p)
		if err != nil {
			return nil, err
		}
		v = mark(v, path)
	}
	return v, nil
}

// exists reports whether the path leads to a value: under every element for a
// "*", at some depth for "..".
func exists(v any, path []string) bool {
	if len(path) == 0 {
		return true
	}
	var items map[string]any
	switch v := v.(type) {
	case map[string]any:
		items = v
	case []any:
		items = map[string]any{}
		for i, item := range v {
			items[strconv.Itoa(i)] = item
		}
	default:
		return false
	}
	if path[0] == ".." {
		if exists(v, path[1:]) {
			return true
		}
		for _, item := range items {
			if exists(item, path) {
				return true
			}
		}
		return false
	}
	if path[0] == "*" {
		for _, item := range items {
			if !exists(item, path[1:]) {
				return false
			}
		}
		return true
	}
	item, ok := items[path[0]]
	return ok && exists(item, path[1:])
}

// compare lists where got differs from want. It names paths, never values.
func compare(want, got any, at string, allowNew bool, diff func(string)) {
	switch want := want.(type) {
	case map[string]any:
		got, ok := got.(map[string]any)
		if !ok {
			diff(at + " is no longer an object")
			return
		}
		for _, k := range slices.Sorted(maps.Keys(want)) {
			if item, ok := got[k]; ok {
				compare(want[k], item, at+"."+k, allowNew, diff)
			} else {
				diff("missing field " + at + "." + k)
			}
		}
		if !allowNew {
			for _, k := range slices.Sorted(maps.Keys(got)) {
				if _, ok := want[k]; !ok {
					diff("new field " + at + "." + k)
				}
			}
		}
	case []any:
		got, ok := got.([]any)
		if !ok {
			diff(at + " is no longer an array")
			return
		}
		if len(got) != len(want) {
			diff(fmt.Sprintf("%s has %d items instead of %d", at, len(got), len(want)))
			return
		}
		for i := range want {
			compare(want[i], got[i], fmt.Sprintf("%s[%d]", at, i), allowNew, diff)
		}
	case json.Number:
		if n, ok := got.(json.Number); !ok || !sameNumber(want.String(), n.String()) {
			diff(at + " differs")
		}
	default: // string, bool or null
		switch got.(type) {
		case map[string]any, []any: // not comparable with !=
			diff(at + " differs")
		default:
			if want != got {
				diff(at + " differs")
			}
		}
	}
}

func sameNumber(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.ContainsAny(a+b, ".eE") {
		return false // two integers: a float would lose digits
	}
	x, err1 := strconv.ParseFloat(a, 64)
	y, err2 := strconv.ParseFloat(b, 64)
	return err1 == nil && err2 == nil && x == y
}

// describe turns an answer into what is stored and compared.
func describe(kind string, status int, contentType string, raw []byte, secret func(string) bool) (Expect, error) {
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		media = ""
	}
	x := Expect{Status: status, ContentType: media}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return x, nil
	}
	if kind == kindMCP {
		msgs, ok := canonjson.MCPMessages(contentType, raw)
		if !ok || len(msgs) == 0 {
			return x, errors.New("the answer is not valid JSON-RPC")
		}
		list := []any{}
		for _, msg := range msgs {
			v, err := decodeJSON(msg.Raw)
			if err != nil {
				return x, err
			}
			list = append(list, fixRPCID(v))
		}
		x.ContentType = mediaJSON // a server may choose JSON or an event stream
		var v any = list
		if len(list) == 1 {
			v = list[0]
		}
		x.Body, err = json.Marshal(scrub(v, secret))
		return x, err
	}
	if media != mediaJSON && !strings.HasSuffix(media, "+json") {
		return x, nil // only the status and the type are compared
	}
	v, err := decodeJSON(raw)
	if err != nil {
		return x, errors.New("the answer is not valid JSON")
	}
	x.Body, err = json.Marshal(scrub(v, secret))
	return x, err
}

// fixRPCID gives every JSON-RPC message the same ID: clients count upwards,
// which would make every call look new.
func fixRPCID(v any) any {
	if m, ok := v.(map[string]any); ok && m["id"] != nil {
		m["id"] = json.Number("1")
	}
	return v
}

var errNotReplayable = fmt.Errorf("%w: this request cannot be recorded", ErrInvalid)

// prepare checks and normalizes the request part of an exchange. It refuses a
// request that holds a sensitive value.
func (x *Exchange) prepare(secret func(string) bool) error {
	if x.Kind == "" {
		x.Kind = kindHTTP
	}
	if x.Kind != kindHTTP && x.Kind != kindMCP || x.Kind == kindMCP && x.Method != http.MethodPost {
		return fmt.Errorf("%w: kind must be http, or mcp with POST", errNotReplayable)
	}
	if !slices.Contains([]string{http.MethodGet, http.MethodHead, http.MethodPost}, x.Method) {
		return fmt.Errorf("%w: only GET, HEAD and read-only POST requests are replayed", errNotReplayable)
	}
	u, err := url.Parse("http://candidate" + x.Path)
	if err != nil || !strings.HasPrefix(x.Path, "/") || u.Host != "candidate" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(x.Path, "?") {
		return fmt.Errorf("%w: path must be an escaped absolute path without a query", errNotReplayable)
	}
	query, err := url.ParseQuery(x.Query)
	if err != nil {
		return fmt.Errorf("%w: invalid query", errNotReplayable)
	}
	for k := range query {
		if secret(k) {
			return fmt.Errorf("%w: the query holds a sensitive field", errNotReplayable)
		}
	}
	if s := x.Path + "?" + x.Query; proof.RedactTextSecrets(s) != s {
		return fmt.Errorf("%w: the URL holds a secret", errNotReplayable)
	}
	kept := map[string]string{}
	for k, v := range x.Headers {
		if k = http.CanonicalHeaderKey(k); slices.Contains(replayHeaders, k) && v != "" {
			kept[k] = v
		}
	}
	x.Headers = kept
	if strings.TrimSpace(x.Body) == "" {
		x.Body = ""
		return nil
	}
	body, err := decodeJSON([]byte(x.Body))
	if err != nil {
		return fmt.Errorf("%w: the body is not JSON", errNotReplayable)
	}
	checked := body
	if x.Kind == kindMCP {
		call, _ := body.(map[string]any)
		params, _ := call["params"].(map[string]any)
		if call["method"] != "tools/call" || params == nil {
			return fmt.Errorf("%w: the body is not an MCP tools/call", errNotReplayable)
		}
		checked = params["arguments"]
		kept := map[string]any{"name": params["name"]} // not _meta: it is new on every call
		if checked != nil {
			kept["arguments"] = checked
		}
		raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": kept})
		if err != nil {
			return errNotReplayable
		}
		x.Body = string(raw)
	}
	if holdsSensitive(checked, secret) {
		return fmt.Errorf("%w: the body holds a sensitive field", errNotReplayable)
	}
	return nil
}

// prepareFixture also checks the expectation that a steward wrote.
func (x *Exchange) prepareFixture(cfg *config.ShadowReplay) error {
	secret := sensitive(cfg)
	if err := x.prepare(secret); err != nil {
		return err
	}
	if x.Expect.Status < 200 || x.Expect.Status > 599 {
		return fmt.Errorf("%w: expect.status must be a final HTTP status", ErrInvalid)
	}
	for _, p := range x.Expect.Required {
		if _, err := config.ParseJSONPath(p); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	if len(x.Expect.Body) > 0 {
		v, err := decodeJSON(x.Expect.Body)
		if err == nil {
			x.Expect.Body, err = json.Marshal(scrub(v, secret))
		}
		if err != nil {
			return fmt.Errorf("%w: expect.body is not JSON", ErrInvalid)
		}
	}
	return nil
}

// --- The corpus ---

// Captures reports whether some app of the tenant records reads of the target.
func (m *Manager) Captures(tenant, target string) bool { return len(m.capturing(tenant, target)) > 0 }

func (m *Manager) capturing(tenant, target string) map[string]config.ShadowApp {
	out := map[string]config.ShadowApp{}
	if m.Config != nil {
		for name, app := range m.Config.Apps {
			if app.Replay != nil && app.TenantID() == tenant && slices.Contains(app.Replay.Capture, target) {
				out[name] = app
			}
		}
	}
	return out
}

// Capture records a read that production answered, for every app of the
// caller's tenant that captures the target. It skips what cannot be replayed:
// failures, answers that depend on the caller's credentials, and requests that
// hold sensitive values.
func (m *Manager) Capture(ctx context.Context, tenant, principal, target string, x Exchange, contentType string, answer []byte) error {
	if status := x.Expect.Status; status/100 != 2 && status != http.StatusNotFound {
		return nil
	}
	var errs []error
	for name, app := range m.capturing(tenant, target) {
		x, secret := x, sensitive(app.Replay)
		if x.prepare(secret) != nil {
			continue
		}
		var err error
		if x.Expect, err = describe(x.Kind, x.Expect.Status, contentType, answer, secret); err != nil || x.Kind == kindMCP && rpcFailed(x.Expect.Body) {
			continue
		}
		if len(x.Expect.Body) > 0 {
			// Values that may differ are not stored: they would make every answer new.
			if v, err := decodeJSON(x.Expect.Body); err != nil {
				continue
			} else if v, err = markAll(v, app.Replay.IgnoreJSONPaths); err != nil {
				return err
			} else if x.Expect.Body, err = json.Marshal(v); err != nil {
				return err
			}
		}
		errs = append(errs, m.putTraffic(ctx, tenant, name, principal, x, false, app.Replay))
	}
	return errors.Join(errs...)
}

// rpcFailed reports whether a JSON-RPC answer is an error, or a tool's.
func rpcFailed(answer json.RawMessage) bool {
	var a struct {
		Error  any `json:"error"`
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	return json.Unmarshal(answer, &a) != nil || a.Error != nil || a.Result.IsError
}

func (m *Manager) putTraffic(ctx context.Context, tenant, app, by string, x Exchange, pinned bool, cfg *config.ShadowReplay) error {
	if m.Guards == nil {
		return errNoGuardStore
	}
	raw, err := json.Marshal(x)
	if err != nil {
		return err
	}
	id, err := x.requestID()
	if err != nil {
		return err
	}
	err = m.Guards.PutShadowTraffic(ctx, store.ShadowTraffic{Tenant: tenant, App: app, ID: id, Pinned: pinned,
		RecordedBy: by, RecordedAt: m.Now().UTC().Format(fixedWidthMicros), JSON: string(raw)}, cfg.Samples(), maxPinned)
	if errors.Is(err, store.ErrShadowPinnedFull) {
		return fmt.Errorf("%w: the app already has %d registered fixtures", ErrInvalid, maxPinned)
	}
	return err
}

func (m *Manager) traffic(ctx context.Context, tenant, app string) ([]TrafficItem, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	if m.Settle != nil {
		m.Settle(ctx)
	}
	rows, err := m.Guards.ListShadowTraffic(ctx, tenant, app)
	if err != nil {
		return nil, err
	}
	out := []TrafficItem{}
	for _, row := range rows {
		it := TrafficItem{ID: row.ID, Pinned: row.Pinned, RecordedBy: row.RecordedBy, RecordedAt: row.RecordedAt}
		if err := json.Unmarshal([]byte(row.JSON), &it.Exchange); err != nil {
			return nil, fmt.Errorf("shadow: recorded traffic %s is unreadable", row.ID)
		}
		out = append(out, it)
	}
	return out, nil
}

// corpus is the recorded traffic plus the fixtures of the active rules. A
// fixture that says what the answer must be replaces a captured sample of the
// same request: production may have been wrong when it was captured.
func corpus(items []TrafficItem, rules []Rule) ([]TrafficItem, error) {
	var out []TrafficItem
	decided := map[string]bool{}
	for _, r := range rules {
		if r.Fixture != nil {
			id, err := r.Fixture.requestID()
			if err != nil {
				return nil, err
			}
			it := TrafficItem{ID: id, Exchange: *r.Fixture, Pinned: true, RecordedBy: r.Steward, RecordedAt: r.CreatedAt, RuleID: r.ID}
			out = append(out, it)
			decided[it.ID] = decided[it.ID] || len(it.Expect.Body) > 0
			for _, x := range items {
				if x.ID == it.ID && x.Expect.Status != it.Expect.Status {
					decided[it.ID] = true
				}
			}
		}
	}
	for _, it := range items {
		if it.Pinned || !decided[it.ID] {
			out = append(out, it)
		}
	}
	return out, nil
}

// Traffic lists what a replay of the app sends.
func (m *Manager) Traffic(ctx context.Context, c Caller, app string) ([]TrafficItem, error) {
	if _, err := m.app(app, c.Tenant); err != nil {
		return nil, err
	}
	items, err := m.traffic(ctx, c.Tenant, app)
	if err != nil {
		return nil, err
	}
	rules, err := m.rules(ctx, c.Tenant, app)
	if err != nil {
		return nil, err
	}
	return corpus(items, rules)
}

// RegisterTraffic pins a fixture that a steward wrote.
func (m *Manager) RegisterTraffic(ctx context.Context, c Caller, name string, x Exchange) (*TrafficItem, error) {
	app, err := m.stewardApp(ctx, c, name)
	if err != nil {
		return nil, err
	}
	if app.Replay == nil {
		return nil, errNoReplay
	}
	if err := x.prepareFixture(app.Replay); err != nil {
		return nil, err
	}
	if err := m.putTraffic(ctx, c.Tenant, name, c.Principal, x, true, app.Replay); err != nil {
		return nil, err
	}
	id, err := x.requestID()
	if err != nil {
		return nil, err
	}
	return &TrafficItem{ID: id, Exchange: x, Pinned: true, RecordedBy: c.Principal, RecordedAt: m.timestamp()}, nil
}

// DeleteTraffic removes a sample or a registered fixture, for example one that
// recorded a wrong answer. A rule's fixture goes only with its rule.
func (m *Manager) DeleteTraffic(ctx context.Context, c Caller, name, id string) error {
	if _, err := m.stewardApp(ctx, c, name); err != nil {
		return err
	}
	if m.Guards == nil {
		return errNoGuardStore
	}
	ok, err := m.Guards.DeleteShadowTraffic(ctx, c.Tenant, name, id)
	if err == nil && !ok {
		err = ErrNotFound
	}
	return err
}

// --- Running it ---

// replayApplies reports whether the session can change what the app answers.
func replayApplies(s *Session) bool { return s.Surfaces.Code || s.Surfaces.Database }

// replayJob is what a replay needs besides the files and the database copy. An
// external verifier receives it as it is.
type replayJob struct {
	Candidate string              `json:"candidate_digest"`
	Items     []TrafficItem       `json:"items"`
	Config    config.ShadowReplay `json:"config"`
}

// replayJob prepares the replay, or returns nil when there is nothing to run,
// which can be a failure in the report.
func (m *Manager) replayJob(ctx context.Context, app config.ShadowApp, s *Session, rules []Rule, changes []Change, r *Report, w *Witness) (*replayJob, error) {
	if !replayApplies(s) {
		return nil, nil
	}
	if app.Replay == nil {
		if slices.ContainsFunc(rules, func(r Rule) bool { return r.Fixture != nil }) {
			r.fail("the app has replay rules, but replay is no longer configured")
		}
		return nil, nil
	}
	recorded, err := m.traffic(ctx, s.Tenant, s.App)
	if err != nil {
		return nil, err
	}
	items, err := corpus(recorded, rules)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		r.fail("replay is required, but no traffic is recorded for this app; send reads through Seigo or register a fixture")
		return nil, nil
	}
	candidate, err := candidateDigest(s.ID, w.CombinedTree, changes)
	if err != nil {
		return nil, err
	}
	return &replayJob{Candidate: candidate, Items: items, Config: *app.Replay}, nil
}

// candidateDigest names what is under test: the session, the files (the
// combined tree, or the target's current tree in a session without code) and
// the database changes.
func candidateDigest(session, tree string, changes []Change) (string, error) {
	d, err := changesDigest(changes)
	if err != nil {
		return "", err
	}
	return digest("seigo.shadow-candidate.v1", []string{session, tree, d})
}

func (j replayJob) corpus() (string, error) {
	type entry struct {
		Rule string   `json:"rule"`
		X    Exchange `json:"x"`
	}
	var sent []entry
	for _, it := range j.Items {
		sent = append(sent, entry{it.RuleID, it.Exchange.bound()})
	}
	return digest("seigo.shadow-corpus.v1", sent)
}

// errNotServing and errStopped are the candidate's failures, not ours.
var (
	errNotServing = errors.New("replay: the serve command did not start serving: it must listen on SEIGO_SHADOW_ADDR (port 0 means any free port) and write the address it got to the file SEIGO_SHADOW_ADDR_FILE")
	errStopped    = errors.New("replay: the serve command stopped before the replay ended")
)

func candidateFailed(err error) bool {
	return errors.Is(err, errNotServing) || errors.Is(err, errStopped) || errors.Is(err, reconcile.ErrLeftRunning)
}

// candidateServer is a candidate that serves, and the way to it.
type candidateServer struct {
	base   string
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	exited <-chan struct{}
	stop   func() error // ends all of it, and waits
}

// run starts the candidate and sends it the corpus.
func (j replayJob) run(ctx context.Context, start func(context.Context) (*candidateServer, error)) (rep *ReplayReport, err error) {
	sent, err := j.corpus()
	if err != nil {
		return nil, err
	}
	served, err := start(ctx)
	if ctx.Err() != nil && err != nil {
		err = ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	defer func() { // and wait until the output is complete
		if left := served.stop(); left != nil && (err == nil || errors.Is(left, errSandbox)) {
			rep, err = nil, left
		}
	}()
	rep = &ReplayReport{Total: len(j.Items), Regressions: []Regression{}, Candidate: j.Candidate, Corpus: sent}
	client := &http.Client{Timeout: replayCallLimit, Transport: &http.Transport{DialContext: served.dial}, // no proxy from the environment
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for _, it := range j.Items {
		diffs := check(ctx, client, served.base, it.Exchange, &j.Config)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(diffs) == 0 {
			rep.Passed++
		} else if len(rep.Regressions) < maxRegressions {
			for i, d := range diffs { // they name fields of the candidate's answer
				diffs[i] = strings.ToValidUTF8(d, "\ufffd")
			}
			rep.Regressions = append(rep.Regressions, Regression{it.ID, it.RuleID, it.Exchange.String(), diffs})
		}
	}
	select {
	case <-served.exited: // whoever answered last was not the candidate
		return nil, errStopped
	default:
	}
	if rep.Digest, err = rep.digest(); err != nil {
		return nil, err
	}
	return rep, nil
}

// local runs the job on this host and judges it.
func (j replayJob) local(ctx context.Context, app config.ShadowApp, env []string, r *Report, w *Witness) error {
	dir, err := os.MkdirTemp("", "seigo-replay-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	work, err := materialize(ctx, app, w.CombinedTree, dir)
	if err != nil {
		return err
	}
	out := &tail{}
	rep, err := j.run(ctx, func(ctx context.Context) (*candidateServer, error) {
		return serve(ctx, app.Replay.ServeCommand, work, dir, env, out)
	})
	if candidateFailed(err) {
		r.fail(err.Error())
	} else if err != nil {
		return err
	} else {
		judge(rep, r, w)
	}
	if len(r.Failures) > 0 {
		r.ServeOutput = out.text()
	}
	return nil
}

// materialize writes the files of a tree into dir/tree, or makes it empty.
func materialize(ctx context.Context, app config.ShadowApp, tree, dir string) (string, error) {
	work := filepath.Join(dir, "tree")
	if err := os.Mkdir(work, 0o700); err != nil || tree == "" {
		return work, err
	}
	return work, reconcile.MaterializeTree(ctx, app.Repository, tree, work, filepath.Join(dir, "index"))
}

// judge puts the replay into the report and the witness. Everything but a
// complete match is a failure.
func judge(rep *ReplayReport, r *Report, w *Witness) {
	r.Replay, w.ReplayDigest = rep, rep.Digest
	if rep.Passed == rep.Total {
		return
	}
	r.fail(fmt.Sprintf("replay: %d of %d recorded requests are answered differently", rep.Total-rep.Passed, rep.Total))
	for _, reg := range rep.Regressions[:min(maxDiffs, len(rep.Regressions))] {
		why := ""
		if reg.RuleID != "" {
			why = " (disengagement rule " + reg.RuleID + ")"
		}
		r.fail("replay: " + reg.Request + why + ": " + strings.Join(reg.Diffs[:min(3, len(reg.Diffs))], "; "))
	}
}

// serve starts the candidate from the files in work. scratch is an empty
// directory of ours. It lets the system choose the port when the
// candidate binds it: a port that Seigo chose and released could be taken by
// another process first, whose answers would then be judged.
func serve(ctx context.Context, command []string, work, scratch string, env []string, out io.Writer) (*candidateServer, error) {
	file := filepath.Join(scratch, "addr")
	served, err := reconcile.Serve(ctx, command, work, append(slices.Clone(env), "SEIGO_SHADOW_ADDR=127.0.0.1:0", "SEIGO_SHADOW_ADDR_FILE="+file), out)
	if err != nil {
		return nil, errNotServing
	}
	for i, deadline := 1, time.Now().Add(serveStartup); ; i++ {
		addr := reportedAddr(file)
		if addr == "" && i%10 == 0 { // a program that does not report: every 0.5 s
			addr = listeningAddr(ctx, served.Group)
		}
		if addr != "" {
			if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
				_ = conn.Close()
				return &candidateServer{base: "http://" + addr, exited: served.Exited, stop: served.Stop}, nil
			}
		}
		select {
		case <-served.Exited:
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
			if time.Now().Before(deadline) {
				continue
			}
		}
		_ = served.Stop()
		return nil, errNotServing
	}
}

// reportedAddr reads the address that the candidate wrote: one line, such as
// 127.0.0.1:49152. Only this host's own addresses count.
func reportedAddr(file string) string {
	raw, err := os.ReadFile(file)
	line, _, complete := strings.Cut(string(raw), "\n")
	if err != nil || !complete {
		return ""
	}
	a, err := netip.ParseAddrPort(strings.TrimSpace(line))
	if err != nil || !a.Addr().IsLoopback() || a.Port() == 0 {
		return ""
	}
	return a.String()
}

// listeningAddr asks lsof which port the process group listens on, for
// programs that only know SEIGO_SHADOW_ADDR. Without lsof, or when there are
// several ports, it knows nothing.
func listeningAddr(ctx context.Context, group int) string {
	lsof, err := exec.LookPath("lsof")
	if err != nil {
		lsof = "/usr/sbin/lsof"
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, lsof, "-nP", "-a", "-g", strconv.Itoa(group), "-iTCP", "-sTCP:LISTEN", "-Fn").Output()
	return lsofPort(string(out))
}

func lsofPort(out string) string {
	found := ""
	for _, line := range strings.Split(out, "\n") {
		name, ok := strings.CutPrefix(line, "n")
		if !ok {
			continue
		}
		host, port, err := net.SplitHostPort(name)
		if err != nil || host != "127.0.0.1" && host != "*" && host != "0.0.0.0" {
			continue
		}
		if addr := net.JoinHostPort("127.0.0.1", port); found == "" || found == addr {
			found = addr
		} else {
			return ""
		}
	}
	return found
}

// check sends one request and lists how the answer differs.
func check(ctx context.Context, client *http.Client, base string, x Exchange, cfg *config.ShadowReplay) []string {
	target := base + x.Path
	if x.Query != "" {
		target += "?" + x.Query
	}
	req, err := http.NewRequestWithContext(ctx, x.Method, target, strings.NewReader(x.Body))
	if err != nil {
		return []string{"the request cannot be sent"}
	}
	for k, v := range x.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return []string{"no answer"}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxAnswer+1))
	if err != nil || len(raw) > MaxAnswer {
		return []string{"the answer is incomplete or too large"}
	}
	return differences(x, resp.StatusCode, resp.Header.Get("Content-Type"), raw, cfg)
}

func differences(x Exchange, status int, contentType string, raw []byte, cfg *config.ShadowReplay) []string {
	var diffs []string
	diff := func(d string) {
		if len(diffs) < maxDiffs {
			diffs = append(diffs, d)
		}
	}
	want := x.Expect
	if status != want.Status {
		diff(fmt.Sprintf("status %d instead of %d", status, want.Status))
	}
	secret := sensitive(cfg)
	got, err := describe(x.Kind, status, contentType, raw, secret)
	if err != nil {
		diff(err.Error())
		return diffs
	}
	if want.ContentType != "" && got.ContentType != want.ContentType {
		diff("another content type than " + want.ContentType)
	}
	if len(want.Body) == 0 && len(want.Required) == 0 {
		return diffs
	}
	if len(got.Body) == 0 {
		diff("the answer has no JSON body")
		return diffs
	}
	actual, err := decodeJSON(got.Body)
	if err != nil {
		diff("the answer is not valid JSON")
		return diffs
	}
	for _, p := range want.Required {
		if path, err := config.ParseJSONPath(p); err != nil || !exists(actual, path) {
			diff("missing required field " + p)
		}
	}
	if len(want.Body) == 0 {
		return diffs
	}
	expected, err := decodeJSON(want.Body)
	if err != nil {
		diff("the recorded answer is unreadable")
		return diffs
	}
	expected = scrub(expected, secret) // the sensitive fields may be configured since
	expected, err1 := markAll(expected, cfg.IgnoreJSONPaths)
	actual, err2 := markAll(actual, cfg.IgnoreJSONPaths)
	if err := errors.Join(err1, err2); err != nil {
		diff(err.Error())
		return diffs
	}
	compare(expected, actual, "$", cfg.AllowNewFields, diff)
	return diffs
}
