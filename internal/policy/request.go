package policy

import (
	"errors"
	"fmt"
	"mime"
	"net/url"
	"sort"
	"strings"
)

// ErrAmbiguousParameters refuses a request whose parameters a target could read
// differently from the policy.
var ErrAmbiguousParameters = errors.New("ambiguous parameters")

// Repeated is the value of a parameter that a form or a query string names more
// than once, or as a list ("tag[]"). Targets disagree on which value counts, so
// no rule can be decided on it: EvalRuleDetailed calls it indeterminate.
type Repeated []string

const (
	formMediaType   = "application/x-www-form-urlencoded"
	maxFormNames    = 2000
	maxFormNesting  = 32
	paramWhereQuery = "query string"
	paramWhereForm  = "form body"
)

// Request is a REST request as policy and operation identity see it.
type Request struct {
	// Params are the parameters of the body and of the query string together.
	Params map[string]any
	// Form is the canonical encoding of a form body; it is empty for any other.
	Form string
}

// ReadRequest reads the parameters of a REST write. The body is a JSON object
// or, if contentType says so, a form. A parameter that is both in the body and
// in the query string must have the same value in both.
func ReadRequest(contentType, rawQuery string, body []byte) (Request, error) {
	var out Request
	isForm, err := isFormBody(contentType, body)
	if err != nil {
		return out, err
	}
	if isForm {
		values, perr := url.ParseQuery(strings.TrimSpace(string(body)))
		if perr != nil {
			return out, fmt.Errorf("malformed form body: %w", perr)
		}
		if out.Params, err = nestedParams(values, paramWhereForm); err != nil {
			return out, err
		}
		out.Form = values.Encode()
	} else if out.Params, err = ParamsFromJSONStrict(body); err != nil {
		return out, err
	}
	if rawQuery == "" {
		return out, nil
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return out, fmt.Errorf("malformed query string: %w", err)
	}
	query, err := nestedParams(values, paramWhereQuery)
	if err != nil {
		return out, err
	}
	return out, mergeParams(out.Params, query, "")
}

// isFormBody reports whether a target would read body as a form. Command line
// clients label JSON as a form by default, so an object is still read as JSON,
// unless a form parser would find a parameter in it.
func isFormBody(contentType string, body []byte) (bool, error) {
	mt, attrs, err := mime.ParseMediaType(contentType)
	trimmed := strings.TrimSpace(string(body))
	if err != nil || mt != formMediaType || trimmed == "" {
		return false, nil
	}
	if cs := strings.ToLower(attrs["charset"]); cs != "" && cs != "utf-8" && cs != "us-ascii" {
		return false, fmt.Errorf("%w: form charset %q", ErrAmbiguousParameters, cs)
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return true, nil
	}
	if strings.ContainsAny(trimmed, "&;") {
		return false, fmt.Errorf("%w: a JSON body needs Content-Type application/json", ErrAmbiguousParameters)
	}
	return false, nil
}

// nestedParams turns names like "metadata[order]" into nested objects, so that
// a rule reads "metadata.order" from a form exactly as from JSON.
func nestedParams(values url.Values, where string) (map[string]any, error) {
	if len(values) > maxFormNames {
		return nil, fmt.Errorf("%w: more than %d names in the %s", ErrAmbiguousParameters, maxFormNames, where)
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names) // the same error for the same request
	root := map[string]any{}
	for _, name := range names {
		segs, list, err := splitFormName(name)
		if err != nil {
			return nil, fmt.Errorf("%w in the %s", err, where)
		}
		var leaf any = Repeated(values[name])
		if vs := values[name]; len(vs) == 1 && !list {
			leaf = vs[0]
		}
		at := root
		for i, seg := range segs {
			if other, clash := foldSibling(at, seg); clash {
				return nil, fmt.Errorf("%w: names %q and %q differ only in case in the %s", ErrAmbiguousParameters, other, seg, where)
			}
			prev, exists := at[seg]
			if i == len(segs)-1 {
				if exists {
					return nil, fmt.Errorf("%w: %q has two shapes in the %s", ErrAmbiguousParameters, name, where)
				}
				at[seg] = leaf
				break
			}
			next, ok := prev.(map[string]any)
			if exists && !ok {
				return nil, fmt.Errorf("%w: %q has two shapes in the %s", ErrAmbiguousParameters, name, where)
			}
			if !exists {
				next = map[string]any{}
				at[seg] = next
			}
			at = next
		}
	}
	return root, nil
}

// splitFormName reads "a[b][c]" as a, b, c. "a[]" is a list. It refuses names
// that frameworks repair in different ways.
func splitFormName(name string) (segs []string, list bool, err error) {
	bad := fmt.Errorf("%w: unusual parameter name %q", ErrAmbiguousParameters, name)
	if strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f || r == ' ' || r == '�' }) {
		return nil, false, bad
	}
	head, rest, nested := strings.Cut(name, "[")
	if head == "" || strings.Contains(head, "]") {
		return nil, false, bad
	}
	segs = []string{head}
	for nested {
		var seg string
		seg, rest, nested = strings.Cut(rest, "]")
		if !nested || strings.Contains(seg, "[") || len(segs) > maxFormNesting {
			return nil, false, bad
		}
		if rest == "" {
			if seg == "" {
				return segs, true, nil
			}
			return append(segs, seg), false, nil
		}
		// "a[][b]" groups values by their order, which policy cannot follow.
		if seg == "" || rest[0] != '[' {
			return nil, false, bad
		}
		segs, rest = append(segs, seg), rest[1:]
	}
	return segs, false, nil
}

// foldSibling finds another key of m that a case-insensitive reader would take
// for k.
func foldSibling(m map[string]any, k string) (string, bool) {
	if _, ok := m[k]; ok {
		return "", false
	}
	for other := range m {
		if foldKey(other) == foldKey(k) {
			return other, true
		}
	}
	return "", false
}

// mergeParams adds the query string's parameters to those of the body.
func mergeParams(body, query map[string]any, path string) error {
	for k, qv := range query {
		name := strings.TrimPrefix(path+"."+k, ".")
		if other, clash := foldSibling(body, k); clash {
			return fmt.Errorf("%w: %q in the query string and %q in the body differ only in case", ErrAmbiguousParameters, name, other)
		}
		bv, both := body[k]
		if !both {
			body[k] = qv
			continue
		}
		bm, ok1 := bv.(map[string]any)
		qm, ok2 := qv.(map[string]any)
		if ok1 && ok2 {
			if err := mergeParams(bm, qm, name); err != nil {
				return err
			}
			continue
		}
		qs, single := qv.(string)
		if !single || !scalar(bv) || toString(bv) != qs {
			return fmt.Errorf("%w: %q has one value in the query string and another in the body", ErrAmbiguousParameters, name)
		}
	}
	return nil
}

func scalar(v any) bool {
	switch v.(type) {
	case nil, map[string]any, []any, Repeated:
		return false
	}
	return true
}
