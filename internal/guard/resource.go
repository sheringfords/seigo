package guard

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
)

// resourceValue is what a parameter may add to a resource name. A separator, a
// space or an escape could make one value look like a name beneath another.
var resourceValue = regexp.MustCompile(`^[A-Za-z0-9_.@+=~-]{1,256}$`)

// DeriveResource fills a lease_resource template from the parameters of the
// call. A parameter that is missing, that is not plain text or a whole number,
// or that the query string also states, is an error: the lease then has nothing
// that it could be checked against.
func DeriveResource(template, action string, params map[string]any) (string, error) {
	if err := config.CheckLeaseResource(template); err != nil {
		return "", err
	}
	var out strings.Builder
	for rest := template; ; {
		text, after, found := strings.Cut(rest, "{")
		out.WriteString(text)
		if !found {
			return out.String(), nil
		}
		field, tail, _ := strings.Cut(after, "}")
		rest = tail
		if queryNames(action, field) {
			return "", fmt.Errorf("the query string also states %q, which names the resource of the lease", field)
		}
		v, ok, err := policy.LookupFieldStrict(params, field)
		if err != nil {
			return "", err
		}
		if twice(params, field) {
			return "", fmt.Errorf("the call states %q in two spellings, and it names the resource of the lease", field)
		}
		if !ok {
			return "", fmt.Errorf("the call does not state %q, which names the resource of the lease", field)
		}
		text, ok = resourceText(v)
		if !ok {
			return "", fmt.Errorf("%q cannot name the resource of the lease: want plain text or a whole number", field)
		}
		out.WriteString(text)
	}
}

// twice reports whether another key differs from a part of field in case only.
// Many targets do not tell the two apart.
func twice(params map[string]any, field string) bool {
	var cur any = params
	for _, seg := range strings.Split(field, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return false
		}
		for k := range m {
			if k != seg && strings.EqualFold(k, seg) {
				return true
			}
		}
		cur = m[seg]
	}
	return false
}

func resourceText(v any) (string, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil {
			return "", false
		}
		s = strconv.FormatInt(n, 10)
	case float64:
		if x != math.Trunc(x) || math.Abs(x) > 1<<53 {
			return "", false
		}
		s = strconv.FormatInt(int64(x), 10)
	case int:
		s = strconv.Itoa(x)
	case int64:
		s = strconv.FormatInt(x, 10)
	default:
		return "", false
	}
	return s, resourceValue.MatchString(s) && strings.Trim(s, ".") != ""
}
