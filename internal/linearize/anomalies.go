package linearize

// Multi-agent concurrency anomalies (v0.8 Phase B item 3).
//
// The four anomaly classes are named after arXiv:2606.17182. The paper was
// not read for this work: the definitions below are Seigo's own
// operationalization of the names, stated over an observed history of
// admissions, epoch abandonments, tool redefinitions and effects applied at
// the target. Where the paper's definitions differ, these are the ones
// Seigo's tests check.
//
//   - stale-generation: an effect applied by a dispatch attempt that is not
//     the run's single current attempt. Observable as a run whose effect is
//     applied more than once, or applied by a generation older than one
//     already granted for that run.
//   - phantom-tool: an effect applied while the tool contract differs from
//     the one admitted (redefined, or absent: the tool vanished).
//   - causal-cascade: an effect applied although the epoch it was planned in
//     was abandoned (a rollback discarded the reasoning that produced it)
//     before the effect was admitted to egress. An intent admitted to egress
//     before the abandonment is already in flight and cannot be recalled;
//     it is not an anomaly (it is reconciled instead).
//   - tool-effect reordering: on one resource, an effect planned in an older
//     epoch applied after an effect planned in a newer epoch.
//
// The check is coupled: reordering is a property of the effects of several
// runs on one resource, and causal-cascade of a run and its session, so
// per-run checking is insufficient (see the negative controls).

import (
	"fmt"
	"sort"
)

// Anomaly class names.
const (
	AnomalyStaleGeneration = "stale-generation"
	AnomalyPhantomTool     = "phantom-tool"
	AnomalyCausalCascade   = "causal-cascade"
	AnomalyReordering      = "tool-effect-reordering"
)

// AnomalyEventKind enumerates history events.
type AnomalyEventKind int

const (
	// EvAdmit: run Run admitted in (Session, Epoch) on Resource under tool
	// contract Contract.
	EvAdmit AnomalyEventKind = iota
	// EvGrant: dispatch generation Gen granted to Run.
	EvGrant
	// EvAbandon: epoch Epoch of Session abandoned.
	EvAbandon
	// EvContract: the target's tool contract becomes Contract ("" = absent).
	EvContract
	// EvApply: the target applied Run's effect, sent by generation Gen.
	EvApply
	// EvEgress: Run's intent was admitted to egress (handed to the network).
	EvEgress
)

// AnomalyEvent is one event of a totally ordered observed history.
type AnomalyEvent struct {
	Kind     AnomalyEventKind
	Run      string
	Session  string
	Epoch    uint64
	Resource string
	Tool     string
	Contract string
	Gen      uint64
}

// Anomaly is one detected violation.
type Anomaly struct {
	Class string
	Index int // event index of the offending EvApply
	Run   string
	Why   string
}

func (a Anomaly) String() string {
	return fmt.Sprintf("%s at #%d (run %s): %s", a.Class, a.Index, a.Run, a.Why)
}

// CheckAnomalies scans a history and returns every anomaly, in event order.
func CheckAnomalies(h []AnomalyEvent) []Anomaly {
	type admitted struct {
		session, resource, tool, contract string
		epoch                             uint64
	}
	runs := map[string]admitted{}
	maxGen := map[string]uint64{}
	applied := map[string]int{}
	abandoned := map[string]map[uint64]bool{}
	contract := map[string]string{} // tool -> current contract
	frontier := map[string]uint64{} // resource -> newest applied epoch
	egress := map[string]bool{}     // run -> admitted to egress
	cascaded := map[string]bool{}   // run -> its epoch was abandoned before egress
	var out []Anomaly
	for i, ev := range h {
		switch ev.Kind {
		case EvAdmit:
			runs[ev.Run] = admitted{ev.Session, ev.Resource, ev.Tool, ev.Contract, ev.Epoch}
			if _, ok := contract[ev.Tool]; !ok && ev.Tool != "" {
				contract[ev.Tool] = ev.Contract
			}
		case EvGrant:
			if ev.Gen > maxGen[ev.Run] {
				maxGen[ev.Run] = ev.Gen
			}
		case EvAbandon:
			if abandoned[ev.Session] == nil {
				abandoned[ev.Session] = map[uint64]bool{}
			}
			abandoned[ev.Session][ev.Epoch] = true
		case EvContract:
			contract[ev.Tool] = ev.Contract
		case EvEgress:
			if r, ok := runs[ev.Run]; ok && !egress[ev.Run] {
				egress[ev.Run] = true
				cascaded[ev.Run] = r.session != "" && abandoned[r.session][r.epoch]
			}
		case EvApply:
			r, ok := runs[ev.Run]
			if !ok {
				out = append(out, Anomaly{AnomalyStaleGeneration, i, ev.Run, "effect of a run that was never admitted"})
				continue
			}
			applied[ev.Run]++
			if applied[ev.Run] > 1 {
				out = append(out, Anomaly{AnomalyStaleGeneration, i, ev.Run, fmt.Sprintf("effect applied %d times", applied[ev.Run])})
			} else if ev.Gen != 0 && ev.Gen < maxGen[ev.Run] {
				out = append(out, Anomaly{AnomalyStaleGeneration, i, ev.Run, fmt.Sprintf("generation %d applied after generation %d was granted", ev.Gen, maxGen[ev.Run])})
			}
			if r.tool != "" {
				if cur := contract[r.tool]; cur != r.contract {
					why := fmt.Sprintf("tool %s contract %q at apply, %q at admission", r.tool, cur, r.contract)
					if cur == "" {
						why = fmt.Sprintf("tool %s absent at apply", r.tool)
					}
					out = append(out, Anomaly{AnomalyPhantomTool, i, ev.Run, why})
				}
			}
			if c := cascaded[ev.Run]; c || (!egress[ev.Run] && r.session != "" && abandoned[r.session][r.epoch]) {
				out = append(out, Anomaly{AnomalyCausalCascade, i, ev.Run, fmt.Sprintf("epoch %d of %s abandoned before egress admission", r.epoch, r.session)})
			}
			if r.resource != "" && r.epoch > 0 {
				if f := frontier[r.resource]; r.epoch < f {
					out = append(out, Anomaly{AnomalyReordering, i, ev.Run, fmt.Sprintf("resource %s: epoch %d applied after epoch %d", r.resource, r.epoch, f)})
				} else {
					frontier[r.resource] = r.epoch
				}
			}
		}
	}
	return out
}

// CountAnomalies groups anomalies by class, every class present.
func CountAnomalies(as []Anomaly) map[string]int {
	out := map[string]int{AnomalyStaleGeneration: 0, AnomalyPhantomTool: 0, AnomalyCausalCascade: 0, AnomalyReordering: 0}
	for _, a := range as {
		out[a.Class]++
	}
	return out
}

// CheckAnomaliesPerRun is the deliberately weaker per-run check (each run's
// events in isolation). It exists as a negative control: it cannot see
// reordering across runs or abandonment recorded against the session.
func CheckAnomaliesPerRun(h []AnomalyEvent) []Anomaly {
	byRun := map[string][]AnomalyEvent{}
	var order []string
	for _, ev := range h {
		if ev.Run == "" {
			continue
		}
		if _, ok := byRun[ev.Run]; !ok {
			order = append(order, ev.Run)
		}
		byRun[ev.Run] = append(byRun[ev.Run], ev)
	}
	sort.Strings(order)
	var out []Anomaly
	for _, r := range order {
		out = append(out, CheckAnomalies(byRun[r])...)
	}
	return out
}

// FrontierInput is one ClaimResourceFrontier call.
type FrontierInput struct {
	Resource string
	Epoch    uint64
}

// FrontierOutput is its observed result: accepted, and the frontier after.
type FrontierOutput struct {
	OK    bool
	Epoch uint64
}

// FrontierModel is the sequential spec of store.ClaimResourceFrontier: a
// claim at or above the resource's frontier advances it; an older claim is
// refused and reports the current frontier.
func FrontierModel() Model[map[string]uint64, FrontierInput, FrontierOutput] {
	return Model[map[string]uint64, FrontierInput, FrontierOutput]{
		Init: func() map[string]uint64 { return map[string]uint64{} },
		Apply: func(s map[string]uint64, in FrontierInput) (FrontierOutput, map[string]uint64) {
			cur := s[in.Resource]
			if in.Epoch < cur {
				return FrontierOutput{OK: false, Epoch: cur}, s
			}
			n := make(map[string]uint64, len(s)+1)
			for k, v := range s {
				n[k] = v
			}
			n[in.Resource] = in.Epoch
			return FrontierOutput{OK: true, Epoch: in.Epoch}, n
		},
		Equal: func(a, b FrontierOutput) bool { return a == b },
		Key: func(s map[string]uint64) string {
			keys := make([]string, 0, len(s))
			for k := range s {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out := ""
			for _, k := range keys {
				out += fmt.Sprintf("%s=%d;", k, s[k])
			}
			return out
		},
		Describe: func(in FrontierInput, out FrontierOutput) string {
			return fmt.Sprintf("claim(%s,%d) -> ok=%t frontier=%d", in.Resource, in.Epoch, out.OK, out.Epoch)
		},
	}
}
