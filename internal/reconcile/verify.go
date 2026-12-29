package reconcile

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

// The static check of a probe pack. It reads the pack and nothing else, so it can
// judge a pack that nobody trusts. gate.go then tries the pack on an adversary.

var (
	packName       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	packPath       = regexp.MustCompile(`^(/[A-Za-z0-9_.:@~-]*)+$`)
	packQueryName  = regexp.MustCompile(`^[A-Za-z0-9_.\[\]-]{1,64}$`)
	packHeaderText = regexp.MustCompile(`^[\x20-\x7e]{1,256}$`)
	headerPointer  = regexp.MustCompile(`^/[a-z0-9-]{1,64}$`)
	// looksSecret finds credentials of well-known forms. The names of headers and
	// query fields are the main check.
	looksSecret = regexp.MustCompile(`(?i)(\bbearer |\bbasic [a-z0-9+/=]{8}|\b[sr]k_(live|test)_|\bgh[pousr]_|\bgithub_pat_|\bxox[a-z]-|\bAKIA[0-9A-Z]{16}|\beyJ[a-z0-9_-]{8}|-----BEGIN|://[^/ ]*@)`)
)

const (
	maxPackEntries = 32
	maxPointer     = 256
	maxExactInt    = 1<<53 - 1
)

// packCheck collects what is wrong with a pack.
type packCheck struct{ errs []error }

func (c *packCheck) bad(format string, args ...any) {
	c.errs = append(c.errs, fmt.Errorf(format, args...))
}

// ValidateProbePack refuses every pack that could be wrong about a run by its
// design: one that is not read-only, leaves its origin, does not name the run,
// takes one page for all, or holds matchers that prove nothing. It is pure, and it
// ends for every input.
func ValidateProbePack(p *ProbePack) error {
	if p == nil {
		return errors.New("probe pack: there is none")
	}
	c := &packCheck{}
	if p.Schema != PackSchema {
		c.bad("schema must be %s", PackSchema)
	}
	if !packName.MatchString(p.Name) {
		c.bad("name must match %s", packName)
	}
	c.request(p.Request)
	c.correlation(p)
	c.limits(p)
	if p.Items == nil {
		c.oneRecord(p)
	} else {
		c.list(p)
	}
	if p.Request.Method == http.MethodHead {
		c.head(p)
	}
	if len(c.errs) == 0 {
		return nil
	}
	return fmt.Errorf("probe pack: %w", errors.Join(c.errs...))
}

func (c *packCheck) request(r PackRequest) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		c.bad("request.method must be GET or HEAD: a probe never writes")
	}
	if r.Redirects != "" && r.Redirects != "refuse" {
		c.bad("request.redirects can only be refuse: another host would decide the verdict")
	}
	if origin, err := staticTemplateOrigin(r.Origin); err != nil {
		c.bad("request.origin must be pinned: %w", err)
	} else if origin != r.Origin {
		c.bad("request.origin must be only a scheme and a host in lower case, such as %s", origin)
	} else if u, err := url.Parse(origin); err != nil || u.Scheme != "https" && !config.LoopbackHost(u.Hostname()) {
		c.bad("request.origin must use https (http only for a loopback IP address)")
	}
	path := c.template("request.path", r.Path)
	if !packPath.MatchString(path) || slices.Contains(strings.Split(path, "/"), "..") || slices.Contains(strings.Split(path, "/"), ".") || broker.AmbiguousPath(path) != nil {
		c.bad("request.path must be a plain absolute path without a query, dot segments or escapes")
	}
	c.noSecret("request.path", r.Path)
	if len(r.Query) > maxPackEntries || len(r.Headers) > maxPackEntries {
		c.bad("request has more than %d query fields or headers", maxPackEntries)
	}
	for name, v := range r.Query {
		where := fmt.Sprintf("request.query %q", name)
		if !packQueryName.MatchString(name) {
			c.bad("%s: the name must match %s", where, packQueryName)
		}
		c.template(where, v)
		if proof.IsSecretKey(name) && !strings.Contains(v, "{{") {
			c.bad("%s holds a credential: put it into secret_refs of seigo.yaml", where)
		}
		c.noSecret(where, v)
	}
	for name, v := range r.Headers {
		where := fmt.Sprintf("request.headers %q", name)
		// A list of what is allowed: another header could carry a credential, ask for
		// a part of the answer, or make a write of the GET (X-HTTP-Method-Override).
		lower := strings.ToLower(name)
		if !slices.Contains([]string{"accept", "accept-language", "user-agent"}, lower) && !(strings.HasSuffix(lower, "-version") && packQueryName.MatchString(name) && !proof.IsSecretKey(name)) {
			c.bad("%s is not allowed (Accept, Accept-Language, User-Agent and *-Version are): credentials belong into secret_refs of seigo.yaml", where)
		}
		if !packHeaderText.MatchString(v) || strings.Contains(v, "{{") {
			c.bad("%s must be 1 to 256 printable ASCII characters without a placeholder", where)
		}
		c.noSecret(where, v)
	}
}

func (c *packCheck) noSecret(where, v string) {
	if looksSecret.MatchString(v) {
		c.bad("%s holds a credential: put it into secret_refs of seigo.yaml", where)
	}
}

// template checks the placeholders of s and returns it with each replaced by a
// letter.
func (c *packCheck) template(where, s string) string {
	plain := anyAction.ReplaceAllStringFunc(s, func(action string) string {
		if m := simpleField.FindStringSubmatch(action); m == nil || m[1] != "run_id" && m[1] != "idempotency_key" {
			c.bad("%s: %s is not allowed: only {{.run_id}} and {{.idempotency_key}} are, because an agent chooses the other inputs", where, action)
		}
		return "x"
	})
	if strings.Contains(plain, "{{") || strings.Contains(plain, "}}") {
		c.bad("%s: unbalanced placeholder", where)
	}
	return plain
}

// tight removes the spaces inside placeholders.
func tight(s string) string {
	return anyAction.ReplaceAllStringFunc(s, func(a string) string { return strings.ReplaceAll(a, " ", "") })
}

func (c *packCheck) correlation(p *ProbePack) {
	token := tight(p.Correlation.Token)
	c.template("correlation.token", token)
	if !anyAction.MatchString(token) {
		c.bad("correlation.token must hold {{.run_id}} or {{.idempotency_key}}: nothing else ties a record to the run")
		return
	}
	asked := slices.Contains(strings.Split(tight(p.Request.Path), "/"), token)
	for _, v := range p.Request.Query {
		asked = asked || tight(v) == token
	}
	if !asked {
		c.bad("the request must ask for the run: a path segment or the value of a query field must be correlation.token")
	}
	c.pointer("correlation.pointer", p.Correlation.Pointer, false)
}

func (c *packCheck) limits(p *ProbePack) {
	if d, err := durationOr(p.Request.Timeout, defaultPackTimeout); err != nil || d <= 0 || d > maxPackTimeout {
		c.bad("request.timeout must be over 0 and at most %s", maxPackTimeout)
	}
	if d, err := durationOr(p.Created.ClockSkew, defaultClockSkew); err != nil || d < 0 || d > maxClockSkew {
		c.bad("created.clock_skew must be between 0s and %s", maxClockSkew)
	}
	if n := p.bodyLimit(); n < minPackBody || n > maxPackBody {
		c.bad("max_body_bytes must be between %d and %d", minPackBody, maxPackBody)
	}
	c.pointer("created.pointer", p.Created.Pointer, false)
	if !slices.Contains([]string{"rfc3339", "unix", "unix_ms", "http_date"}, p.Created.Format) {
		c.bad("created.format must be rfc3339, unix, unix_ms or http_date: without the time a record from before the run would pass")
	}
	if len(p.PresentWhen) == 0 || len(p.AbsentWhen) == 0 {
		c.bad("present_when and absent_when both need a matcher: silence is no evidence")
	}
	if len(p.PresentWhen) > maxPackEntries || len(p.AbsentWhen) > maxPackEntries {
		c.bad("more than %d matchers", maxPackEntries)
	}
	for _, m := range p.PresentWhen {
		c.matcher("present_when", m, nil)
		if m.Pointer == p.Correlation.Pointer || m.Pointer == p.Created.Pointer {
			c.bad("present_when %q only repeats the correlation or the time: say what a finished write looks like", m.Pointer)
		}
	}
	for _, m := range p.AbsentWhen {
		c.matcher("absent_when", m, p.Items)
	}
}

func (c *packCheck) pointer(where, s string, root bool) {
	if _, err := parsePointer(s); err != nil || len(s) > maxPointer {
		c.bad("%s must be a JSON Pointer (RFC 6901) of at most %d bytes", where, maxPointer)
	} else if s == "" && !root {
		c.bad("%s is required", where)
	}
}

// matcher refuses one that holds for everything or for nothing. items is where
// empty may stand.
func (c *packCheck) matcher(where string, m PackMatcher, items *string) {
	where = fmt.Sprintf("%s %q", where, m.Pointer)
	kinds := 0
	for _, set := range []bool{m.Equals != nil, m.In != nil, m.Empty != nil} {
		if set {
			kinds++
		}
	}
	if kinds != 1 {
		c.bad("%s needs exactly one of equals, in and empty", where)
		return
	}
	if m.Empty != nil {
		if !*m.Empty || items == nil || m.Pointer != *items {
			c.bad("%s: empty can only be true, in absent_when, at the pointer of items", where)
		}
		return
	}
	c.pointer(where, m.Pointer, false)
	if len(m.wanted()) == 0 || len(m.wanted()) > maxPackEntries {
		c.bad("%s needs 1 to %d values", where, maxPackEntries)
	}
	for _, v := range m.wanted() {
		switch v := v.(type) {
		case bool:
		case int:
			if v > maxExactInt || v < -maxExactInt {
				c.bad("%s: %d is beyond 2^53-1", where, v)
			}
		case string:
			if v == "" || len(v) > maxPointer || strings.Contains(v, "{{") {
				c.bad("%s: a text must have 1 to %d bytes and no placeholder", where, maxPointer)
			}
			c.noSecret(where, v)
		default:
			c.bad("%s: a value must be a text, an integer or a boolean", where)
		}
	}
}

// list: the write is absent only when the complete list for its token is empty.
func (c *packCheck) list(p *ProbePack) {
	c.pointer("items", *p.Items, true)
	if p.Pagination.HasMore == "" && !p.Pagination.Link {
		c.bad("pagination must say how the API tells that there are more pages: has_more, link or both")
	}
	c.pointer("pagination.has_more", p.Pagination.HasMore, true)
	if !slices.ContainsFunc(p.AbsentWhen, func(m PackMatcher) bool {
		return m.Empty != nil && *m.Empty && m.Pointer == *p.Items
	}) {
		c.bad("absent_when must say that the list is empty: {pointer: %q, empty: true}", *p.Items)
	}
}

// oneRecord: the target must say in so many words that there was no such write,
// at a place where it would otherwise say that there was.
func (c *packCheck) oneRecord(p *ProbePack) {
	if p.Pagination != (PackPagination{}) {
		c.bad("pagination belongs to a pack with items")
	}
	for _, a := range p.AbsentWhen {
		for _, b := range p.PresentWhen {
			if a.Pointer == b.Pointer && !slices.ContainsFunc(a.wanted(), func(v any) bool {
				return slices.ContainsFunc(b.wanted(), func(w any) bool { return reflect.DeepEqual(v, w) })
			}) {
				return
			}
		}
	}
	c.bad("absent_when must want another value than present_when at the same pointer, or a record in between counts as absent")
}

// head: an answer to HEAD has only headers.
func (c *packCheck) head(p *ProbePack) {
	if p.Items != nil {
		c.bad("the answer to a HEAD has no list: leave out items")
	}
	pointers := []string{p.Correlation.Pointer, p.Created.Pointer}
	for _, m := range slices.Concat(p.PresentWhen, p.AbsentWhen) {
		pointers = append(pointers, m.Pointer)
		for _, v := range m.wanted() {
			if _, ok := v.(string); !ok {
				c.bad("the value of a header is a text: put %v into quotes", v)
			}
		}
	}
	for _, at := range pointers {
		if !headerPointer.MatchString(at) {
			c.bad("%q names no header: with HEAD a pointer is / and the name in lower case", at)
		}
	}
	if p.Created.Format != "rfc3339" && p.Created.Format != "http_date" {
		c.bad("with HEAD created.format must be rfc3339 or http_date")
	}
}

// formatTime is the inverse of readTime, for the answers of the gate.
func formatTime(t time.Time, format string) any {
	switch format {
	case "unix":
		return t.Unix()
	case "unix_ms":
		return t.UnixMilli()
	case "http_date":
		return t.UTC().Format(http.TimeFormat)
	}
	return t.UTC().Format(time.RFC3339)
}
