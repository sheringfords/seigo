package reconcile

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"text/template"
	"time"
)

// Verdict is the honest outcome of an authoritative target probe.
type Verdict string

const (
	// VerdictConfirmedCommitted means the target independently confirmed the write landed.
	VerdictConfirmedCommitted Verdict = "CONFIRMED_COMMITTED"
	// VerdictConfirmedAbsent means the target independently confirmed the write did NOT land.
	VerdictConfirmedAbsent Verdict = "CONFIRMED_ABSENT"
	// VerdictInconclusive means the target was unreachable, ambiguous, or lacked authoritative proof.
	VerdictInconclusive Verdict = "INCONCLUSIVE"
	// VerdictConflicting means that one authority confirmed the write and
	// another its absence. Only Witnesses returns it. It authorizes nothing, and
	// no further evidence turns it into another verdict.
	VerdictConflicting Verdict = "CONFLICTING_EVIDENCE"
)

// DefaultProbeTimeout is used when a driver or request does not specify one.
const DefaultProbeTimeout = 10 * time.Second

// ProbeRequest carries the immutable context of an uncertain Run for probing.
type ProbeRequest struct {
	RunID          string
	ActionName     string
	IdempotencyKey string
	Inputs         map[string]string
	WorkDir        string
	Timeout        time.Duration
	// CreatedAt is when the run was created (RFC 3339). Its effect cannot be
	// older.
	CreatedAt string

	// Set from the server-owned inputs of the run (see dispatchFacts).
	MetadataStamp string // the metadata key that the dispatch wrote, if any
	StripeAccount string // the connected account that the dispatch named
}

// The inputs in which the REST proxy records what else it sent to Stripe.
const (
	InputStripeStamp   = "_http_stripe_stamp"
	InputStripeProbeOn = "_http_stripe_probe_account"
)

// dispatchFacts copies them into the request. Probe templates never see them.
func (r *ProbeRequest) dispatchFacts() {
	r.MetadataStamp, r.StripeAccount = r.Inputs[InputStripeStamp], r.Inputs[InputStripeProbeOn]
}

// notBefore is the creation time less an allowance for clock differences.
func (r ProbeRequest) notBefore() (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, r.CreatedAt)
	return t.Add(-time.Hour), err == nil
}

// ProbeResult is the structured, auditable result of a Driver.Probe call.
type ProbeResult struct {
	Verdict    Verdict        `json:"verdict"`
	Driver     string         `json:"driver"`
	Reason     string         `json:"reason"`
	Evidence   map[string]any `json:"evidence,omitempty"`
	DurationMS int64          `json:"duration_ms"`

	// said is what the drivers behind a combined result said. It is nil for the
	// result of a single driver, whose Verdict says it all.
	said *testimony
}

// Driver performs a read-only authoritative target probe for an uncertain Run.
type Driver interface {
	Name() string
	Probe(ctx context.Context, req ProbeRequest) ProbeResult
}

// templateVars builds the standard template variable map for probe URLs, headers, and SQL args.
func templateVars(req ProbeRequest) map[string]string {
	vars := make(map[string]string, len(req.Inputs)+3)
	for k, v := range req.Inputs {
		vars[k] = v
	}
	vars["run_id"] = req.RunID
	vars["action"] = req.ActionName
	vars["idempotency_key"] = req.IdempotencyKey
	return vars
}

// renderValue renders a Go text/template string with missingkey=error.
func renderValue(tmplStr string, vars map[string]string) (string, error) {
	if !strings.Contains(tmplStr, "{{") {
		return tmplStr, nil
	}
	t, err := template.New("probe").Option("missingkey=error").Parse(tmplStr)
	if err != nil {
		return "", fmt.Errorf("parse template %q: %w", tmplStr, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, vars); err != nil {
		return "", fmt.Errorf("render template %q: %w", tmplStr, err)
	}
	return buf.String(), nil
}

func effectiveTimeout(driverTimeout, reqTimeout time.Duration) time.Duration {
	if reqTimeout > 0 {
		return reqTimeout
	}
	if driverTimeout > 0 {
		return driverTimeout
	}
	return DefaultProbeTimeout
}
