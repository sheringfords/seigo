package ifc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrMalformedArguments is returned for argument JSON or argument-label maps
// that are not strictly well-formed (duplicate keys, invalid UTF-8, trailing
// data, bad JSON Pointers, pointers that do not resolve).
var ErrMalformedArguments = errors.New("ifc: malformed arguments or argument labels")

const maxJSONDepth = 64

// parseStrictJSON decodes one JSON value, rejecting duplicate object keys,
// invalid UTF-8, nesting deeper than maxJSONDepth and trailing data. Numbers
// are kept as json.Number.
func parseStrictJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrMalformedArguments)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeStrict(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data", ErrMalformedArguments)
	}
	return v, nil
}

func decodeStrict(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("%w: nesting deeper than %d", ErrMalformedArguments, maxJSONDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedArguments, err)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := make(map[string]any)
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrMalformedArguments, err)
				}
				k, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("%w: non-string object key", ErrMalformedArguments)
				}
				if _, dup := obj[k]; dup {
					return nil, fmt.Errorf("%w: duplicate object key %q", ErrMalformedArguments, k)
				}
				v, err := decodeStrict(dec, depth+1)
				if err != nil {
					return nil, err
				}
				obj[k] = v
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrMalformedArguments, err)
			}
			return obj, nil
		case '[':
			arr := []any{}
			for dec.More() {
				v, err := decodeStrict(dec, depth+1)
				if err != nil {
					return nil, err
				}
				arr = append(arr, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrMalformedArguments, err)
			}
			return arr, nil
		}
		return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrMalformedArguments, t)
	default:
		return t, nil
	}
}

// ParsePointer splits an RFC 6901 JSON Pointer into unescaped reference
// tokens. "" is the whole document. '~' must be followed by '0' or '1'.
func ParsePointer(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("%w: JSON pointer %q must be empty or start with '/'", ErrMalformedArguments, p)
	}
	if !utf8.ValidString(p) {
		return nil, fmt.Errorf("%w: JSON pointer is not valid UTF-8", ErrMalformedArguments)
	}
	parts := strings.Split(p[1:], "/")
	for i, s := range parts {
		for j := 0; j < len(s); j++ {
			if s[j] == '~' && (j+1 >= len(s) || (s[j+1] != '0' && s[j+1] != '1')) {
				return nil, fmt.Errorf("%w: JSON pointer %q has an invalid '~' escape", ErrMalformedArguments, p)
			}
		}
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(s, "~1", "/"), "~0", "~")
	}
	return parts, nil
}

// ParseArgumentLabels strictly decodes a per-argument label map of the form
// {"<json-pointer>": ["label", ...], ...}. Duplicate pointers, invalid
// pointers, invalid labels and malformed JSON are rejected.
func ParseArgumentLabels(data []byte) (map[string]LabelSet, error) {
	v, err := parseStrictJSON(data)
	if err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: argument labels must be a JSON object", ErrMalformedArguments)
	}
	out := make(map[string]LabelSet, len(obj))
	for ptr, raw := range obj {
		if _, err := ParsePointer(ptr); err != nil {
			return nil, err
		}
		arr, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: labels for %q must be an array", ErrMalformedArguments, ptr)
		}
		labels := make([]Label, 0, len(arr))
		for _, x := range arr {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("%w: label for %q is not a string", ErrMalformedArguments, ptr)
			}
			labels = append(labels, Label(s))
		}
		ls, err := NewLabelSet(labels...)
		if err != nil {
			return nil, err
		}
		out[ptr] = ls
	}
	return out, nil
}

func resolve(doc any, tokens []string) bool {
	cur := doc
	for _, tok := range tokens {
		switch c := cur.(type) {
		case map[string]any:
			next, ok := c[tok]
			if !ok {
				return false
			}
			cur = next
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) || (len(tok) > 1 && tok[0] == '0') {
				return false
			}
			cur = c[i]
		default:
			return false
		}
	}
	return true
}

func hasPrefix(path, prefix []string) bool {
	if len(prefix) > len(path) {
		return false
	}
	for i := range prefix {
		if path[i] != prefix[i] {
			return false
		}
	}
	return true
}

// ArgumentLabels computes the labels of a tool call's arguments in
// fine-grained mode. Every leaf of args (scalars and empty containers) takes
// the join of the labels of every pointer in labels that covers it; a leaf no
// pointer covers takes fallback (normally the full context taint). The result
// is the join over all leaves. Every pointer must resolve inside args;
// malformed args or pointers fail closed with ErrMalformedArguments.
func ArgumentLabels(args json.RawMessage, labels map[string]LabelSet, fallback LabelSet) (LabelSet, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 {
		trimmed = []byte("null")
	}
	doc, err := parseStrictJSON(trimmed)
	if err != nil {
		return LabelSet{}, err
	}
	type labeled struct {
		tokens []string
		labels LabelSet
	}
	ptrs := make([]labeled, 0, len(labels))
	for p, ls := range labels {
		toks, err := ParsePointer(p)
		if err != nil {
			return LabelSet{}, err
		}
		if !resolve(doc, toks) {
			return LabelSet{}, fmt.Errorf("%w: pointer %q does not resolve in the arguments", ErrMalformedArguments, p)
		}
		ptrs = append(ptrs, labeled{toks, ls})
	}
	var out LabelSet
	var walk func(v any, path []string)
	walk = func(v any, path []string) {
		leaf := true
		switch c := v.(type) {
		case map[string]any:
			for k, x := range c {
				leaf = false
				walk(x, append(path[:len(path):len(path)], k))
			}
		case []any:
			for i, x := range c {
				leaf = false
				walk(x, append(path[:len(path):len(path)], strconv.Itoa(i)))
			}
		}
		if !leaf {
			return
		}
		covered := false
		for _, p := range ptrs {
			if hasPrefix(path, p.tokens) {
				covered = true
				out = out.Join(p.labels)
			}
		}
		if !covered {
			out = out.Join(fallback)
		}
	}
	walk(doc, nil)
	return out, nil
}
