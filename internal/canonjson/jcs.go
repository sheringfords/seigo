// Package canonjson holds the strict JSON reading and the RFC 8785 canonical
// form that Seigo hashes, and the reading of JSON-RPC (MCP) messages. It
// imports nothing else of Seigo, so that a package which only needs a canonical
// digest does not also link the wire protocol, IFC and Airlock.
package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ErrNonCanonicalJSON is returned for JSON that cannot be canonicalized
// unambiguously: duplicate object keys, invalid UTF-8, lone surrogates,
// non-finite numbers, numbers from 2^53 on that a double does not hold as written,
// or nesting deeper than maxJCSDepth.
var ErrNonCanonicalJSON = errors.New("protocol: JSON cannot be canonicalized")

const maxJCSDepth = 128

// JCS returns the RFC 8785 JSON Canonicalization Scheme form of data:
// object members sorted by UTF-16 code units, numbers in ECMAScript
// shortest round-trip form (1, 1.0 and 1e0 all become 1; 1e2 becomes 100),
// minimal string escaping, no insignificant whitespace. Input is parsed
// strictly (see ErrNonCanonicalJSON).
func JCS(data []byte) ([]byte, error) {
	v, err := ParseStrict(data)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeJCS(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// JCSValue marshals v with encoding/json and returns its JCS form.
func JCSValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonCanonicalJSON, err)
	}
	return JCS(raw)
}

// ParseStrict decodes one JSON value and refuses whatever two parsers could
// read differently (see ErrNonCanonicalJSON). Numbers are json.Number.
func ParseStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrNonCanonicalJSON)
	}
	if err := checkSurrogates(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrNonCanonicalJSON)
	}
	return v, nil
}

// checkSurrogates rejects \u escapes that encode lone UTF-16 surrogates,
// which encoding/json would otherwise silently turn into U+FFFD (making two
// different inputs canonicalize identically).
func checkSurrogates(data []byte) error {
	hex4 := func(b []byte) (rune, bool) {
		if len(b) < 4 {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[:4]), 16, 32)
		return rune(v), err == nil
	}
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(data) {
				return nil // decoder reports the syntax error
			}
			if data[i+1] != 'u' {
				i++
				continue
			}
			r, ok := hex4(data[i+2:])
			if !ok {
				return nil
			}
			switch {
			case r >= 0xD800 && r <= 0xDBFF:
				if i+11 < len(data) && data[i+6] == '\\' && data[i+7] == 'u' {
					if lo, ok := hex4(data[i+8:]); ok && lo >= 0xDC00 && lo <= 0xDFFF {
						i += 11
						continue
					}
				}
				return fmt.Errorf("%w: lone high surrogate escape", ErrNonCanonicalJSON)
			case r >= 0xDC00 && r <= 0xDFFF:
				return fmt.Errorf("%w: lone low surrogate escape", ErrNonCanonicalJSON)
			}
			i += 5
		}
	}
	return nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJCSDepth {
		return nil, fmt.Errorf("%w: nesting deeper than %d", ErrNonCanonicalJSON, maxJCSDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonCanonicalJSON, err)
	}
	d, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch d {
	case '{':
		obj := make(map[string]any)
		folded := make(map[string]string)
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrNonCanonicalJSON, err)
			}
			k, ok := kt.(string)
			if !ok {
				return nil, fmt.Errorf("%w: non-string key", ErrNonCanonicalJSON)
			}
			if _, dup := obj[k]; dup {
				return nil, fmt.Errorf("%w: duplicate object key %q", ErrNonCanonicalJSON, k)
			}
			if prev, dup := folded[FoldKey(k)]; dup {
				return nil, fmt.Errorf("%w: object keys %q and %q differ only in case", ErrNonCanonicalJSON, prev, k)
			}
			folded[FoldKey(k)] = k
			v, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[k] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNonCanonicalJSON, err)
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			v, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNonCanonicalJSON, err)
		}
		return arr, nil
	}
	return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrNonCanonicalJSON, d)
}

const maxExactInt = 1 << 53

// formatNumber renders a JSON number literal in ECMAScript
// Number.prototype.toString form, as RFC 8785 requires.
func formatNumber(lit json.Number) (string, error) {
	s := string(lit)
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: number %q is not a finite IEEE-754 double", ErrNonCanonicalJSON, s)
	}
	if math.Abs(f) >= maxExactInt && decimalOf(s) != decimalOf(strconv.FormatFloat(f, 'e', -1, 64)) {
		// From 2^53 on, doubles are further apart than integers. A literal that
		// is not the number written back below would silently collide with a
		// neighbour, whether it is spelled 9007199254740993, 9007199254740993.0
		// or 9007199254740993e0.
		return "", fmt.Errorf("%w: number %s exceeds exact double range", ErrNonCanonicalJSON, s)
	}
	if f == 0 {
		return "0", nil // also normalizes -0
	}
	if a := math.Abs(f); a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // e.g. 1.5e-07, 1e+21
	mant, exp, _ := strings.Cut(e, "e")
	sign := exp[:1]
	digits := strings.TrimLeft(exp[1:], "0")
	return mant + "e" + sign + digits, nil
}

// decimal is the value of a JSON number literal: 0.digits * 10^exp, without
// zeros at either end of digits. Equal values are equal structs.
type decimal struct {
	negative bool
	digits   string
	exp      int
}

func decimalOf(lit string) decimal {
	var d decimal
	lit, d.negative = strings.CutPrefix(lit, "-")
	mant := lit
	if i := strings.IndexAny(lit, "eE"); i >= 0 {
		mant = lit[:i]
		// The literal is a finite double of at least 2^53, so its exponent is
		// not larger than its length and a double's range together.
		d.exp, _ = strconv.Atoi(lit[i+1:])
	}
	whole, frac, _ := strings.Cut(mant, ".")
	digits := strings.TrimLeft(whole+frac, "0")
	d.exp += len(digits) - len(frac)
	d.digits = strings.TrimRight(digits, "0")
	return d
}

func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, c)
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

func utf16Less(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func writeJCS(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		s, err := formatNumber(x)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case string:
		writeJCSString(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCS(buf, e); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, utf16Less)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, k)
			buf.WriteByte(':')
			if err := writeJCS(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported type %T", ErrNonCanonicalJSON, v)
	}
	return nil
}

// FoldKey is the seigo.profile.v1 key fold: ASCII A-Z to a-z, and the two
// non-ASCII code points that Unicode simple case folding maps into ASCII
// (U+212A KELVIN SIGN to k, U+017F LATIN SMALL LETTER LONG S to s). Sibling
// keys equal under FoldKey are ambiguous for case-insensitive decoders such
// as Go's encoding/json struct mapping, so the profile rejects them. Other
// code points compare exactly, which every language can reproduce.
func FoldKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		case r == '\u212a':
			return 'k'
		case r == '\u017f':
			return 's'
		}
		return r
	}, k)
}
