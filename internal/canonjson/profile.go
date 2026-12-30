package canonjson

import (
	"bytes"
	"fmt"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// The witness profile of JSON: RFC 8785 with a smaller number domain. This
// parser and the one in tools/execution-witness-verify.mjs follow the same
// steps in the same order, so that both refuse the same input for the same
// reason.

const maxProfileInt = maxExactInt - 1

// ProfileError is why the profile refuses an input. Code is one of the codes of
// docs/witness-v1.md, the same in every verifier.
type ProfileError struct{ Code, Detail string }

func (e *ProfileError) Error() string { return e.Code + ": " + e.Detail }

func fail(code, format string, args ...any) error {
	return &ProfileError{code, fmt.Sprintf(format, args...)}
}

// Profile returns the RFC 8785 form of v. It refuses what the profile has no form
// for: it never rounds, replaces or drops anything.
func Profile(v any) ([]byte, error) { return profileForm.encode(v) }

type parser struct {
	in  []byte
	pos int
}

// ParseProfile returns data as nil, bool, int64, string, []any and map[string]any.
// It refuses more than maxBytes.
func ParseProfile(data []byte, maxBytes int) (any, error) {
	if len(data) > maxBytes {
		return nil, fail("too_large", "more than %d bytes", maxBytes)
	}
	if !utf8.Valid(data) {
		return nil, fail("invalid_utf8", "the file is not UTF-8")
	}
	p := &parser{in: data}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if p.space(); p.pos != len(data) {
		return nil, p.malformed()
	}
	return v, nil
}

func (p *parser) malformed() error { return fail("malformed_json", "at byte %d", p.pos) }

func (p *parser) space() {
	for p.pos < len(p.in) && bytes.IndexByte([]byte(" \t\r\n"), p.in[p.pos]) >= 0 {
		p.pos++
	}
}

func (p *parser) peek() byte {
	if p.pos < len(p.in) {
		return p.in[p.pos]
	}
	return 0
}

func (p *parser) take(c byte) bool {
	if p.space(); p.peek() != c {
		return false
	}
	p.pos++
	return true
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxJCSDepth {
		return nil, fail("too_deep", "more than %d levels", maxJCSDepth)
	}
	p.space()
	switch c := p.peek(); {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.text()
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	}
	for _, w := range []struct {
		word string
		v    any
	}{{"true", true}, {"false", false}, {"null", nil}} {
		if bytes.HasPrefix(p.in[p.pos:], []byte(w.word)) {
			p.pos += len(w.word)
			return w.v, nil
		}
	}
	return nil, p.malformed()
}

func (p *parser) object(depth int) (any, error) {
	p.pos++
	out := map[string]any{}
	if p.take('}') {
		return out, nil
	}
	for {
		if p.space(); p.peek() != '"' {
			return nil, p.malformed()
		}
		k, err := p.text()
		if err != nil {
			return nil, err
		}
		if _, dup := out[k]; dup {
			return nil, fail("duplicate_key", "%q", k)
		}
		if !p.take(':') {
			return nil, p.malformed()
		}
		if out[k], err = p.value(depth + 1); err != nil {
			return nil, err
		}
		if p.take('}') {
			return out, nil
		}
		if !p.take(',') {
			return nil, p.malformed()
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	p.pos++
	out := []any{}
	if p.take(']') {
		return out, nil
	}
	for {
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		if p.take(']') {
			return out, nil
		}
		if !p.take(',') {
			return nil, p.malformed()
		}
	}
}

// number takes the longest run of number characters and accepts it only in the
// one spelling that a canonical integer has.
func (p *parser) number() (any, error) {
	start := p.pos
	for p.pos < len(p.in) && (p.in[p.pos] >= '0' && p.in[p.pos] <= '9' || bytes.IndexByte([]byte("+-.eE"), p.in[p.pos]) >= 0) {
		p.pos++
	}
	lit := string(p.in[start:p.pos])
	n, err := strconv.ParseInt(lit, 10, 64)
	if err != nil || strconv.FormatInt(n, 10) != lit || n > maxProfileInt || n < -maxProfileInt {
		return nil, fail("bad_number", "%.40q is not a canonical integer within 2^53-1", lit)
	}
	return n, nil
}

func (p *parser) text() (string, error) {
	p.pos++
	var out []byte
	for {
		if p.pos >= len(p.in) || p.in[p.pos] < 0x20 {
			return "", p.malformed()
		}
		c := p.in[p.pos]
		p.pos++
		if c == '"' {
			return string(out), nil
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		e := p.peek()
		if i := bytes.IndexByte([]byte(`"\/bfnrt`), e); i >= 0 && e != 0 {
			p.pos++
			out = append(out, "\"\\/\b\f\n\r\t"[i])
			continue
		}
		r, ok := p.escape("u")
		if !ok {
			return "", p.malformed()
		}
		if utf16.IsSurrogate(r) {
			low, ok := p.escape(`\u`)
			if r = utf16.DecodeRune(r, low); !ok || r == utf8.RuneError {
				return "", fail("lone_surrogate", "before byte %d", p.pos)
			}
		}
		out = utf8.AppendRune(out, r)
	}
}

// escape reads prefix and four hex digits. Without them it does not move.
func (p *parser) escape(prefix string) (rune, bool) {
	hex, ok := bytes.CutPrefix(p.in[p.pos:], []byte(prefix))
	if !ok || len(hex) < 4 {
		return 0, false
	}
	var r rune
	for _, c := range hex[:4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	p.pos += len(prefix) + 4
	return r, true
}
