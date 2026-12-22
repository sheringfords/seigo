package reconcile

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ReasonConflictingEvidence prefixes the Reason of a witness probe whose
// witnesses disagree (one confirmed the write, another confirmed its
// absence).
const ReasonConflictingEvidence = "CONFLICTING_EVIDENCE"

// Witnesses returns a Driver that probes every driver (the primary first,
// then each witness) and combines their verdicts fail-safe:
//
//   - CONFIRMED_COMMITTED and CONFIRMED_ABSENT both present: INCONCLUSIVE,
//     Reason "CONFLICTING_EVIDENCE: ...". The run stays UNCERTAIN for an
//     operator; neither verdict is acted on.
//   - CONFIRMED_ABSENT only when every driver answers CONFIRMED_ABSENT: an
//     absence verdict authorizes a retry, so an unreachable or ambiguous
//     witness cannot be outvoted.
//   - CONFIRMED_COMMITTED when at least one driver confirms the write and
//     none confirms its absence (a committed verdict never re-dispatches).
//   - otherwise INCONCLUSIVE.
//
// Evidence lists each driver's verdict, reason and evidence.
func Witnesses(drivers ...Driver) Driver {
	ds := make([]Driver, 0, len(drivers))
	for _, d := range drivers {
		if d != nil {
			ds = append(ds, d)
		}
	}
	if len(ds) == 1 {
		return ds[0]
	}
	return &witnessDriver{drivers: ds}
}

type witnessDriver struct{ drivers []Driver }

func (w *witnessDriver) Name() string {
	names := make([]string, len(w.drivers))
	for i, d := range w.drivers {
		names[i] = d.Name()
	}
	return "witnesses(" + strings.Join(names, ",") + ")"
}

func (w *witnessDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	results := make([]ProbeResult, len(w.drivers))
	for i, d := range w.drivers {
		results[i] = d.Probe(ctx, req)
	}
	return combineWitnesses(w.Name(), results, time.Since(start))
}

func combineWitnesses(name string, results []ProbeResult, took time.Duration) ProbeResult {
	var committed, absent []string
	per := make([]map[string]any, len(results))
	for i, r := range results {
		per[i] = map[string]any{"driver": r.Driver, "verdict": string(r.Verdict), "reason": r.Reason}
		if len(r.Evidence) > 0 {
			per[i]["evidence"] = r.Evidence
		}
		label := fmt.Sprintf("%s#%d", r.Driver, i)
		switch r.Verdict {
		case VerdictConfirmedCommitted:
			committed = append(committed, label)
		case VerdictConfirmedAbsent:
			absent = append(absent, label)
		}
	}
	out := ProbeResult{Driver: name, DurationMS: took.Milliseconds(), Evidence: map[string]any{"witnesses": per}}
	switch {
	case len(committed) > 0 && len(absent) > 0:
		out.Verdict = VerdictInconclusive
		out.Reason = fmt.Sprintf("%s: committed per %s, absent per %s", ReasonConflictingEvidence, strings.Join(committed, ","), strings.Join(absent, ","))
		out.Evidence["conflict"] = true
	case len(absent) == len(results):
		out.Verdict = VerdictConfirmedAbsent
		out.Reason = fmt.Sprintf("all %d witnesses confirm absence", len(results))
	case len(committed) > 0:
		out.Verdict = VerdictConfirmedCommitted
		out.Reason = fmt.Sprintf("committed per %s; no witness confirms absence", strings.Join(committed, ","))
	case len(absent) > 0:
		out.Verdict = VerdictInconclusive
		out.Reason = fmt.Sprintf("absence confirmed by %d of %d witnesses only; absence requires all", len(absent), len(results))
	default:
		out.Verdict = VerdictInconclusive
		out.Reason = "no witness reached a definitive verdict"
	}
	return out
}
