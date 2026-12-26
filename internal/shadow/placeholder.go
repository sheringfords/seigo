package shadow

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// A rehearsed call gets a made-up answer, and the ID in it names nothing at the
// real API. An agent that puts that ID into a later call, or into a row, has
// rehearsed something that cannot work: Seigo does not replace the ID with the
// real one. So every such use is refused, at the rehearsal and again before
// anything is sent.

// shadowIDToken in a configured simulate_body becomes the ID of the call.
const shadowIDToken = "{{shadow_id}}"

func shadowID(session string, seq int) string { return fmt.Sprintf("shadow_%s_%d", session, seq) }

var shadowIDPattern = regexp.MustCompile(`(?i)shadow_[0-9a-f]{16}_[0-9]+`)

var errPlaceholder = errors.New("it uses an ID that a rehearsal made up; the real API does not know it")

// minFixedID is the shortest configured ID that is looked for. A shorter one,
// or a number, could be any other value of a call.
const minFixedID = 6

// checkPlaceholders refuses a call that carries an ID of a simulated answer:
// the ID that Seigo makes, or the "id" of a configured simulate_body.
func checkPlaceholders(api []config.ShadowAPI, in Intent) error {
	fixed := map[string]bool{}
	for _, a := range api {
		var body struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(a.SimulateBody), &body) == nil && len(body.ID) >= minFixedID && body.ID != shadowIDToken {
			fixed[body.ID] = true
		}
	}
	bad := func(s string) bool {
		for range 4 { // a value may be escaped more than once
			if shadowIDPattern.MatchString(s) || fixed[s] {
				return true
			}
			next, err := url.QueryUnescape(s)
			if err != nil || next == s {
				return false
			}
			s = next
		}
		return true // no honest client escapes a value that often
	}
	for _, part := range strings.Split(in.Path, "/") {
		if bad(part) {
			return errPlaceholder
		}
	}
	for _, pairs := range []string{in.Query, in.Body} { // a body may be a form
		for _, part := range strings.FieldsFunc(pairs, func(r rune) bool { return r == '&' || r == '=' || r == ';' }) {
			if bad(part) {
				return errPlaceholder
			}
		}
	}
	d := json.NewDecoder(strings.NewReader(in.Body))
	for {
		var v any
		if d.Decode(&v) != nil {
			return nil // the end, or not JSON: the raw text was checked above
		}
		if walkStrings(v, func(s string) bool { return shadowIDPattern.MatchString(s) || fixed[s] }) {
			return errPlaceholder
		}
	}
}

// walkStrings reports whether match accepts any key or string in v.
func walkStrings(v any, match func(string) bool) bool {
	switch x := v.(type) {
	case string:
		return match(x)
	case []any:
		for _, e := range x {
			if walkStrings(e, match) {
				return true
			}
		}
	case map[string]any:
		for k, e := range x {
			if match(k) || walkStrings(e, match) {
				return true
			}
		}
	}
	return false
}
