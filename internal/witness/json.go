package witness

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// The witness profile of JSON: RFC 8785 with a smaller number domain. This
// parser and the one in tools/execution-witness-verify.mjs follow the same
// steps in the same order, so that both refuse the same input for the same
// reason.

const (
	// MaxBytes bounds a witness file.
	MaxBytes = 16 << 20
	maxDepth = 128
	maxInt   = 1<<53 - 1
)

// Error is why a witness is refused. Code is one of the codes of
// docs/witness-v1.md, the same in every verifier.
type Error struct{ Code, Detail string }

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func fail(code, format string, args ...any) error {
	return &Error{code, fmt.Sprintf(format, args...)}
}

type parser struct {
	in  []byte
	pos int
}

// parse returns data as nil, bool, int64, string, []any and map[string]any.
func parse(data []byte) (any, error) {
	if len(data) > MaxBytes {
		return nil, fail("too_large", "more than %d bytes", MaxBytes)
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
	if depth > maxDepth {
		return nil, fail("too_deep", "more than %d levels", maxDepth)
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
	if err != nil || strconv.FormatInt(n, 10) != lit || n > maxInt || n < -maxInt {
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

// canonical returns the RFC 8785 form of v. It refuses what the profile has no
// form for: it never rounds, replaces or drops anything.
func canonical(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := write(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func write(b *bytes.Buffer, v any, depth int) error {
	if depth > maxDepth {
		return fail("too_deep", "more than %d levels", maxDepth)
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		return write(b, int64(x), depth)
	case int64:
		if x > maxInt || x < -maxInt {
			return fail("bad_number", "%d is beyond 2^53-1", x)
		}
		b.WriteString(strconv.FormatInt(x, 10))
	case float64:
		return fail("bad_number", "%v is a float", x)
	case string:
		return writeText(b, x)
	case []string:
		list := make([]any, len(x))
		for i, s := range x {
			list[i] = s
		}
		return write(b, list, depth)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := write(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b string) int {
			return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
		})
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeText(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := write(b, x[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fail("malformed_json", "%T has no canonical form", v)
	}
	return nil
}

func writeText(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return fail("invalid_utf8", "%.40q", s)
	}
	b.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		switch j := bytes.IndexByte([]byte("\"\\\b\f\n\r\t"), c); {
		case j >= 0:
			b.WriteByte('\\')
			b.WriteByte(`"\bfnrt`[j])
		case c < 0x20:
			fmt.Fprintf(b, `\u%04x`, c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return nil
}
