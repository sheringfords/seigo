package reconcile

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Probe steering (Round 5 B1-C2): an agent controls run inputs. If a probe URL
// is rendered from raw inputs, an input such as id="x/../101" makes the probe
// read a different resource than the effect wrote (the effect's client
// normalised the path, the probe did not), the probe answers 404, the verdict
// becomes CONFIRMED_ABSENT and the kernel authorises a duplicate dispatch.
//
// Two layers close this:
//  1. RestrictInputs: a probe sees only run_id, idempotency_key, action and the
//     inputs the operator listed in probe_inputs.
//  2. renderURL: URL templates may only use simple {{.field}} substitutions;
//     every substituted value must match a strict charset with no path
//     separators, dot segments, percent-escapes, query or fragment
//     delimiters, and is then path-escaped. Anything else is INCONCLUSIVE,
//     never CONFIRMED_ABSENT.

// RestrictInputs wraps d so that it only receives the allowed inputs.
func RestrictInputs(d Driver, allowed []string) Driver {
	if d == nil {
		return nil
	}
	set := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		if a = strings.TrimSpace(a); a != "" {
			set[a] = struct{}{}
		}
	}
	return &restrictedDriver{inner: d, allowed: set}
}

type restrictedDriver struct {
	inner   Driver
	allowed map[string]struct{}
}

func (r *restrictedDriver) Name() string { return r.inner.Name() }

func (r *restrictedDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	req.Facts = FactsOf(req.Inputs) // before the inputs are filtered
	filtered := make(map[string]string, len(r.allowed))
	for k := range r.allowed {
		if v, ok := req.Inputs[k]; ok {
			filtered[k] = v
		}
	}
	req.Inputs = filtered
	return r.inner.Probe(ctx, req)
}

// AllowedProbeInputs reports the input allowlist of a driver built by
// FromConfig (nil for drivers that are not restricted).
func AllowedProbeInputs(d Driver) []string {
	rd, ok := d.(*restrictedDriver)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(rd.allowed))
	for k := range rd.allowed {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	anyAction       = regexp.MustCompile(`\{\{.*?\}\}`)
	simpleField     = regexp.MustCompile(`^\{\{\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$`)
	secretURLAction = regexp.MustCompile(`^\{\{\s*secret\.([A-Za-z0-9_.-]+)\s*\}\}$`)
	safeURLValue    = regexp.MustCompile(`^[A-Za-z0-9_.:@~-]{1,256}$`)
	errUnsafeProbe  = fmt.Errorf("unsafe probe URL")
)

// SafeURLValue reports whether v may be substituted into a probe URL.
func SafeURLValue(v string) error {
	if !safeURLValue.MatchString(v) {
		return fmt.Errorf("%w: value %q must match [A-Za-z0-9_.:@~-]{1,256}", errUnsafeProbe, v)
	}
	if v == "." || strings.Contains(v, "..") {
		return fmt.Errorf("%w: value %q contains a dot segment", errUnsafeProbe, v)
	}
	return nil
}

// renderURL renders a probe URL template. Only {{.field}} substitutions are
// allowed; each value must pass SafeURLValue and is path-escaped.
func renderURL(tmpl string, vars map[string]string) (string, error) {
	var firstErr error
	out := anyAction.ReplaceAllStringFunc(tmpl, func(action string) string {
		if firstErr != nil {
			return ""
		}
		// RFC-003 + Round 5 B1-M5: preserve validated {{secret.<name>}} placeholders
		// verbatim so broker.ExpandURL resolves them right before outbound dispatch.
		if sm := secretURLAction.FindStringSubmatch(action); sm != nil {
			return "{{secret." + sm[1] + "}}"
		}
		m := simpleField.FindStringSubmatch(action)
		if m == nil {
			firstErr = fmt.Errorf("%w: only {{.field}} or {{secret.<name>}} substitutions are allowed in probe URLs, got %s", errUnsafeProbe, action)
			return ""
		}
		v, ok := vars[m[1]]
		if !ok {
			firstErr = fmt.Errorf("%w: %q is not available to the probe (declare it in probe_inputs)", errUnsafeProbe, m[1])
			return ""
		}
		if err := SafeURLValue(v); err != nil {
			firstErr = fmt.Errorf("field %q: %w", m[1], err)
			return ""
		}
		return url.PathEscape(v)
	})
	if firstErr != nil {
		return "", firstErr
	}
	if hasUnresolvedNonSecretBraces(out) {
		return "", fmt.Errorf("%w: unbalanced template delimiters", errUnsafeProbe)
	}
	return out, nil
}

func hasUnresolvedNonSecretBraces(s string) bool {
	stripped := anyAction.ReplaceAllStringFunc(s, func(action string) string {
		if secretURLAction.MatchString(action) {
			return ""
		}
		return action
	})
	return strings.Contains(stripped, "{{") || strings.Contains(stripped, "}}")
}

// probeClient returns the HTTP client a probe uses. Probes NEVER follow
// redirects (Round 5 B1-H4): a redirect would forward the probe's credential
// headers to another host and let that host decide CONFIRMED_ABSENT. A 3xx is
// reported to the classifier as-is (and is INCONCLUSIVE unless an operator
// explicitly lists it). A caller-supplied client is copied, never mutated.
func probeClient(c *http.Client, timeout time.Duration) *http.Client {
	var cp http.Client
	if c != nil {
		cp = *c
	} else {
		cp = http.Client{Timeout: timeout}
	}
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &cp
}
