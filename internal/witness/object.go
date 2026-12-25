package witness

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// object reads the fields of a JSON object and keeps the first error.
type object struct {
	m    map[string]any
	name string
	err  error
}

func asObject(name string, v any) *object {
	m, ok := v.(map[string]any)
	o := &object{m: m, name: name}
	if !ok {
		o.err = fail("bad_field", "%s is not an object", name)
	}
	return o
}

func (o *object) bad(k, what string) {
	if o.err == nil {
		o.err = fail("bad_field", "%s.%s is not %s", o.name, k, what)
	}
}

func (o *object) get(k string) any {
	v, ok := o.m[k]
	if !ok && o.err == nil {
		o.err = fail("missing_field", "%s.%s", o.name, k)
	}
	return v
}

// only refuses fields other than names.
func (o *object) only(names ...string) {
	for k := range o.m {
		if !slices.Contains(names, k) && o.err == nil {
			o.err = fail("unknown_field", "%s.%.80s", o.name, k)
		}
	}
}

func (o *object) maybeEmpty(k string) string {
	s, ok := o.get(k).(string)
	if !ok {
		o.bad(k, "a string")
	}
	return s
}

func (o *object) str(k string) string {
	s := o.maybeEmpty(k)
	if s == "" {
		o.bad(k, "a non-empty string")
	}
	return s
}

func (o *object) object(k string) *object {
	m, ok := o.get(k).(map[string]any)
	if !ok {
		o.bad(k, "an object")
	}
	// The error of o comes first; a child without a value adds nothing to it.
	return &object{m: m, name: o.name + "." + k, err: o.err}
}

func (o *object) list(k string) []any {
	l, ok := o.get(k).([]any)
	if !ok {
		o.bad(k, "a list")
	}
	return l
}

func (o *object) texts(k string) []any {
	l := o.list(k)
	for _, v := range l {
		if s, ok := v.(string); !ok || s == "" {
			o.bad(k, "a list of non-empty strings")
		}
	}
	return l
}

func (o *object) match(k string, re *regexp.Regexp, what string) string {
	s := o.str(k)
	if !re.MatchString(s) {
		o.bad(k, what)
	}
	return s
}

func (o *object) digest(k string) string { return o.match(k, digestRe, "a sha256 digest") }

func (o *object) time(k string) {
	s := o.match(k, timeRe, "a UTC time")
	if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
		o.bad(k, "a UTC time")
	}
}

func (o *object) oneOf(k string, values ...string) string {
	s := o.str(k)
	if !slices.Contains(values, s) {
		o.bad(k, "a known value")
	}
	return s
}

// base64 decodes the one standard, padded spelling of n bytes.
func (o *object) base64(k string, n int) []byte {
	s := o.str(k)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != n || base64.StdEncoding.EncodeToString(b) != s {
		o.bad(k, "base64 of "+itoa(n)+" bytes")
		return make([]byte, n)
	}
	return b
}
