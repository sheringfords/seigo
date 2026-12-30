package canonjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// form is what two canonical forms of JSON differ in. The writer below is shared:
// no other code of Seigo may put a value into a canonical form.
type form struct {
	compare func(a, b string) int // the order of the members of an object
	text    func(b *bytes.Buffer, s string) error
	scalar  func(v any) (string, error) // what is no text, list, object, bool or null
	tooDeep func() error                // nil: any depth
}

var (
	strictForm = form{compareUTF16, writeText, func(v any) (string, error) {
		if n, ok := v.(json.Number); ok {
			return formatNumber(n)
		}
		return "", fmt.Errorf("%w: unsupported type %T", ErrNonCanonicalJSON, v)
	}, func() error {
		return fmt.Errorf("%w: nesting deeper than %d", ErrNonCanonicalJSON, maxJCSDepth)
	}}

	profileForm = form{compareUTF16, writeText, func(v any) (string, error) {
		var n int64
		switch x := v.(type) {
		case int:
			n = int64(x)
		case int64:
			n = x
		case float64:
			return "", fail("bad_number", "%v is a float", x)
		default:
			return "", fail("malformed_json", "%T has no canonical form", v)
		}
		if n > maxProfileInt || n < -maxProfileInt {
			return "", fail("bad_number", "%d is beyond 2^53-1", n)
		}
		return strconv.FormatInt(n, 10), nil
	}, func() error { return fail("too_deep", "more than %d levels", maxJCSDepth) }}

	legacyForm = form{strings.Compare, writeLegacyText, func(v any) (string, error) {
		if n, ok := v.(json.Number); ok {
			return n.String(), nil
		}
		return "", fmt.Errorf("unsupported canonical JSON type %T", v)
	}, nil}
)

func (f form) encode(v any) ([]byte, error) {
	var b bytes.Buffer
	if err := f.write(&b, v, 0); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func (f form) write(b *bytes.Buffer, v any, depth int) error {
	if depth > maxJCSDepth && f.tooDeep != nil {
		return f.tooDeep()
	}
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		return f.text(b, x)
	case []string:
		list := make([]any, len(x))
		for i, s := range x {
			list[i] = s
		}
		return f.write(b, list, depth)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := f.write(b, e, depth+1); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, f.compare)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := f.text(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := f.write(b, x[k], depth+1); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		s, err := f.scalar(v)
		if err != nil {
			return err
		}
		b.WriteString(s)
	}
	return nil
}

// compareUTF16 is the order of RFC 8785, section 3.2.3.
func compareUTF16(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

// writeText writes s with the escapes of RFC 8785, section 3.2.2.2, and no others.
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
