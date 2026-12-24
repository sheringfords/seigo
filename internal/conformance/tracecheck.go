// Package conformance validates runtime traces of the real kernel against the
// TLA+ specifications in spec/ (v0.8 C3, trace validation).
//
// Two checks, one per spec:
//
//   - Kernel: a trace of committed run-state changes (internal/sim
//     TransitionRecorder) must start every run in the state Init assigns,
//     use only pairs in LegalTransitions and never leave a TerminalStates
//     state (OnlyLegalTransitions and TerminalStutters). Both sets are parsed
//     from spec/SeigoKernel.tla, not copied. This validates the projection of
//     the trace onto the spec's `state` variable only.
//   - Multi-agent: a trace of SeigoMultiAgent.tla actions observed in the
//     multi-agent DST is replayed, per resource, by an interpreter of the
//     spec's actions: every step must be enabled in the spec state reached so
//     far, and the four anomaly invariants must hold in every state.
//
// The same traces are written as TLA+ modules (KernelTrace_*.tla,
// MultiAgentTrace_*.tla) for TLC in CI (scripts/check_tlc.sh). The Go
// interpreter is a hand mirror of the TLA+ actions; TLC is the independent
// check of that mirror.
package conformance

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/sim"
)

// KernelSpec is what kernel trace validation reads from SeigoKernel.tla.
type KernelSpec struct {
	Initial  string
	Legal    map[[2]string]bool
	Terminal map[string]bool
}

var (
	pairRE    = regexp.MustCompile(`<<"([A-Z_]+)",\s*"([A-Z_]+)">>`)
	initRE    = regexp.MustCompile(`state\s*=\s*\[r \\in Runs \|->\s*"([A-Z_]+)"\]`)
	terminalR = regexp.MustCompile(`(?s)TerminalStates\s*==\s*\{([^}]*)\}`)
	quotedRE  = regexp.MustCompile(`"([A-Z_]+)"`)
)

// ParseKernelSpec reads Init's run state, LegalTransitions and
// TerminalStates from the TLA+ source.
func ParseKernelSpec(path string) (KernelSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return KernelSpec{}, err
	}
	src := string(raw)
	begin := strings.Index(src, `\* BEGIN-LEGAL-TRANSITIONS`)
	end := strings.Index(src, `\* END-LEGAL-TRANSITIONS`)
	if begin < 0 || end < begin {
		return KernelSpec{}, fmt.Errorf("conformance: LegalTransitions markers not found in %s", path)
	}
	ks := KernelSpec{Legal: map[[2]string]bool{}, Terminal: map[string]bool{}}
	for _, m := range pairRE.FindAllStringSubmatch(src[begin:end], -1) {
		ks.Legal[[2]string{m[1], m[2]}] = true
	}
	if m := initRE.FindStringSubmatch(src); m != nil {
		ks.Initial = m[1]
	}
	if m := terminalR.FindStringSubmatch(src); m != nil {
		for _, q := range quotedRE.FindAllStringSubmatch(m[1], -1) {
			ks.Terminal[q[1]] = true
		}
	}
	if len(ks.Legal) == 0 || ks.Initial == "" || len(ks.Terminal) == 0 {
		return KernelSpec{}, fmt.Errorf("conformance: incomplete kernel spec parse (legal=%d initial=%q terminal=%d)", len(ks.Legal), ks.Initial, len(ks.Terminal))
	}
	return ks, nil
}

// ValidateKernelTrace returns one message per violation (empty = valid).
func ValidateKernelTrace(ks KernelSpec, tr sim.KernelTrace) []string {
	var bad []string
	cur := map[string]string{}
	for i, t := range tr.Transitions {
		prev, seen := cur[t.Run]
		switch {
		case t.From != prev || (!seen && t.From != ""):
			bad = append(bad, fmt.Sprintf("step %d %s: recorded from %q but run is in %q", i, t.Run, t.From, prev))
		case !seen && t.To != ks.Initial:
			bad = append(bad, fmt.Sprintf("step %d %s: created in %s, Init requires %s", i, t.Run, t.To, ks.Initial))
		case seen && ks.Terminal[prev]:
			bad = append(bad, fmt.Sprintf("step %d %s: left terminal state %s for %s (TerminalStutters)", i, t.Run, prev, t.To))
		case seen && !ks.Legal[[2]string{prev, t.To}]:
			bad = append(bad, fmt.Sprintf("step %d %s: %s -> %s is not in LegalTransitions (via %s)", i, t.Run, prev, t.To, t.Op))
		}
		cur[t.Run] = t.To
	}
	return bad
}

// maSpecState is the state of SeigoMultiAgent.tla for one resource.
type maSpecState struct {
	epoch, contract, policy, frontier, lastEpoch int
	maxEpoch                                     int
	abandoned                                    map[int]bool
	phase                                        map[string]string
	runEpoch, runContract, runPolicy, applied    map[string]int
	tool                                         map[string]bool
	fence                                        string
	strict                                       bool
	staleGen, phantom, cascade, reordered        bool
}

func newMASpecState(maxEpoch int, strict bool) *maSpecState {
	return &maSpecState{epoch: 1, strict: strict, contract: 1, maxEpoch: maxEpoch, abandoned: map[int]bool{}, phase: map[string]string{},
		runEpoch: map[string]int{}, runContract: map[string]int{}, runPolicy: map[string]int{}, applied: map[string]int{}, tool: map[string]bool{}, fence: "none"}
}

func (s *maSpecState) gateOK(r string) bool {
	return (!s.tool[r] || s.runContract[r] == s.contract) && s.runPolicy[r] == s.policy && !s.abandoned[s.runEpoch[r]] && s.runEpoch[r] >= s.frontier &&
		(!s.strict || s.runEpoch[r] == s.epoch)
}

func (s *maSpecState) ph(r string) string {
	if p, ok := s.phase[r]; ok {
		return p
	}
	return "idle"
}

// step applies one action if the spec enables it.
func (s *maSpecState) step(a sim.MAAction) error {
	r := a.Run
	switch a.Act {
	case "Admit":
		if s.ph(r) != "idle" || s.abandoned[s.epoch] {
			return fmt.Errorf("Admit(%s) not enabled (phase %s)", r, s.ph(r))
		}
		if int(a.Epoch) != s.epoch {
			return fmt.Errorf("Admit(%s) observed epoch %d, spec epoch is %d", r, a.Epoch, s.epoch)
		}
		if a.Tool && a.Contract != s.contract {
			return fmt.Errorf("Admit(%s) pinned contract %d, spec contract is %d", r, a.Contract, s.contract)
		}
		if a.Policy != s.policy {
			return fmt.Errorf("Admit(%s) pinned policy %d, spec policy is %d", r, a.Policy, s.policy)
		}
		s.phase[r], s.runEpoch[r], s.runContract[r], s.runPolicy[r], s.tool[r] = "admitted", s.epoch, s.contract, s.policy, a.Tool
	case "Advance":
		if s.epoch >= s.maxEpoch {
			return fmt.Errorf("Advance not enabled at MaxEpoch")
		}
		s.epoch++
	case "Rollback":
		f := int(a.From)
		if s.epoch >= s.maxEpoch || f < 1 || f > s.epoch {
			return fmt.Errorf("Rollback(%d) not enabled at epoch %d", f, s.epoch)
		}
		for e := f; e <= s.epoch; e++ {
			s.abandoned[e] = true
		}
		s.epoch++
	case "Redefine":
		if a.Contract == s.contract || a.Contract < 0 {
			return fmt.Errorf("Redefine(%d) not enabled (contract is %d)", a.Contract, s.contract)
		}
		s.contract = a.Contract
	case "Repolicy":
		if a.Policy == s.policy || a.Policy < 0 {
			return fmt.Errorf("Repolicy(%d) not enabled (policy is %d)", a.Policy, s.policy)
		}
		s.policy = a.Policy
	case "Dispatch":
		if s.ph(r) != "admitted" || s.fence != "none" || !s.gateOK(r) {
			return fmt.Errorf("Dispatch(%s) not enabled (phase %s, fence %s, gate %v)", r, s.ph(r), s.fence, s.gateOK(r))
		}
		s.phantom = s.phantom || (s.tool[r] && s.runContract[r] != s.contract) || s.runPolicy[r] != s.policy
		s.cascade = s.cascade || s.abandoned[s.runEpoch[r]]
		s.phase[r], s.fence, s.frontier = "inflight", r, s.runEpoch[r]
	case "Refuse":
		if s.ph(r) != "admitted" || s.fence != "none" || s.gateOK(r) {
			return fmt.Errorf("Refuse(%s) not enabled (phase %s, gate %v): the implementation refused a run the spec would dispatch", r, s.ph(r), s.gateOK(r))
		}
		s.phase[r] = "refused"
	case "RefuseRetain":
		if s.ph(r) != "admitted" || s.fence != "none" || s.gateOK(r) {
			return fmt.Errorf("RefuseRetain(%s) not enabled (phase %s, gate %v): the implementation refused a run the spec would dispatch", r, s.ph(r), s.gateOK(r))
		}
	case "Apply":
		if s.ph(r) != "inflight" || s.fence != r {
			return fmt.Errorf("Apply(%s) not enabled", r)
		}
		s.staleGen = s.staleGen || s.applied[r] >= 1
		s.reordered = s.reordered || s.runEpoch[r] < s.lastEpoch
		s.applied[r]++
		s.phase[r], s.lastEpoch, s.fence = "applied", s.runEpoch[r], "none"
	case "TargetFail":
		if s.ph(r) != "inflight" || s.fence != r {
			return fmt.Errorf("TargetFail(%s) not enabled", r)
		}
		s.phase[r], s.fence = "refused", "none"
	case "FailCancelled":
		if s.ph(r) != "admitted" || !s.abandoned[s.runEpoch[r]] {
			return fmt.Errorf("FailCancelled(%s) not enabled (phase %s, epoch %d abandoned=%v)", r, s.ph(r), s.runEpoch[r], s.abandoned[s.runEpoch[r]])
		}
		s.phase[r] = "refused"
	default:
		return fmt.Errorf("unknown action %q", a.Act)
	}
	return nil
}

func (s *maSpecState) invariants() error {
	switch {
	case s.staleGen:
		return fmt.Errorf("NoStaleGeneration violated")
	case s.phantom:
		return fmt.Errorf("NoPhantomTool violated")
	case s.cascade:
		return fmt.Errorf("NoCausalCascade violated")
	case s.reordered:
		return fmt.Errorf("NoReordering violated")
	}
	for r, n := range s.applied {
		if n > 1 {
			return fmt.Errorf("NoStaleGeneration violated: %s applied %d times", r, n)
		}
	}
	return nil
}

// MaxEpochOf is the MaxEpoch a trace needs: 1 + Advance and Rollback steps.
func MaxEpochOf(actions []sim.MAAction) int {
	m := 1
	for _, a := range actions {
		if a.Act == "Advance" || a.Act == "Rollback" {
			m++
		}
	}
	return m
}

// ProjectByResource splits a multi-agent trace into one trace per resource:
// global actions (Advance, Rollback, Redefine) go to every projection, run
// actions only to their run's resource. The spec models one resource; the
// gate is per resource, so the projections are independent.
func ProjectByResource(actions []sim.MAAction) map[string][]sim.MAAction {
	resources := map[string]bool{}
	for _, a := range actions {
		if a.Resource != "" {
			resources[a.Resource] = true
		}
	}
	out := map[string][]sim.MAAction{}
	for res := range resources {
		for _, a := range actions {
			if a.Run == "" || a.Resource == res {
				out[res] = append(out[res], a)
			}
		}
	}
	return out
}

// ValidateMultiAgentTrace replays each resource projection against the spec
// actions. It returns the first divergence per projection.
func ValidateMultiAgentTrace(tr sim.MultiAgentTrace) []string {
	var bad []string
	proj := ProjectByResource(tr.Actions)
	keys := make([]string, 0, len(proj))
	for k := range proj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, res := range keys {
		acts := proj[res]
		s := newMASpecState(MaxEpochOf(acts), tr.StrictEpochGuard)
		for i, a := range acts {
			if err := s.step(a); err != nil {
				bad = append(bad, fmt.Sprintf("%s step %d: %v", res, i, err))
				break
			}
			if err := s.invariants(); err != nil {
				bad = append(bad, fmt.Sprintf("%s step %d (%s %s): %v", res, i, a.Act, a.Run, err))
				break
			}
		}
	}
	return bad
}

// tlaString quotes s as a TLA+ string.
func tlaString(s string) string { return strconv.Quote(s) }

// KernelTraceModule renders tr as a TLA+ module that extends SeigoKernel and
// asserts (ASSUME) that every step is a creation in the Init state or a
// LegalTransitions pair out of a non-terminal state. TLC evaluates it with
// cfg INIT Init NEXT Frozen.
func KernelTraceModule(name string, tr sim.KernelTrace) (tla, cfg string) {
	var b strings.Builder
	fmt.Fprintf(&b, "---- MODULE %s ----\n", name)
	fmt.Fprintf(&b, "\\* Generated by internal/conformance from a real-kernel DST trace (%s, seed %d). Do not edit.\n", tr.Source, tr.Seed)
	b.WriteString("EXTENDS SeigoKernel, Sequences\n\n")
	b.WriteString("Trace == <<\n")
	for i, t := range tr.Transitions {
		sep := ","
		if i == len(tr.Transitions)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "    <<%s, %s, %s>>%s\n", tlaString(t.Run), tlaString(t.From), tlaString(t.To), sep)
	}
	b.WriteString(">>\n\n")
	b.WriteString(`\* Init assigns "PENDING" to every run (SeigoKernel Init).
StepOK(t) ==
    IF t[2] = "" THEN t[3] = "PENDING"
    ELSE /\ t[2] \notin TerminalStates
         /\ <<t[2], t[3]>> \in LegalTransitions

Prev(i) == LET earlier == {j \in 1..(i-1) : Trace[j][1] = Trace[i][1]}
           IN IF earlier = {} THEN "" ELSE Trace[CHOOSE j \in earlier : \A k \in earlier : k <= j][3]

ASSUME \A i \in 1..Len(Trace) : Trace[i][2] = Prev(i) /\ StepOK(Trace[i])

Frozen == UNCHANGED vars
====
`)
	cfg = `\* Generated. Constants as in spec/SeigoKernel.cfg; TLC only evaluates the ASSUME.
INIT Init
NEXT Frozen
CHECK_DEADLOCK FALSE
CONSTANTS
    Runs = {r1, r2}
    Workers = {w1, w2}
    Steps = {s1, s2}
    MaxRetries = 1
    RateLimit = 2
    MaxGen = 3
    DedupeRuns = {r2}
    None = None
`
	return b.String(), cfg
}

// MultiAgentTraceModule renders one resource projection as a TLA+ trace
// specification over SeigoMultiAgent: step i must be the named spec action
// (with the observed epoch and pinned contract), the anomaly invariants are
// checked in every state, and a step the spec does not enable deadlocks TLC.
func MultiAgentTraceModule(name string, actions []sim.MAAction, strict bool) (tla, cfg string) {
	runs, tools := map[string]bool{}, map[string]bool{}
	maxPolicy := 1
	for _, a := range actions {
		maxPolicy = max(maxPolicy, a.Policy)
		if a.Run != "" {
			runs[a.Run] = true
			if a.Tool {
				tools[a.Run] = true
			}
		}
	}
	set := func(m map[string]bool) string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, tlaString(k))
		}
		sort.Strings(ks)
		return "{" + strings.Join(ks, ", ") + "}"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "---- MODULE %s ----\n", name)
	b.WriteString("\\* Generated by internal/conformance from a real multi-agent DST trace. Do not edit.\n")
	b.WriteString("EXTENDS SeigoMultiAgent, Sequences\n\nVARIABLE i\n\n")
	fmt.Fprintf(&b, "TraceRuns == %s\nTraceToolRuns == %s\nTraceMaxEpoch == %d\nTraceMaxPolicy == %d\n\n", set(runs), set(tools), MaxEpochOf(actions), maxPolicy)
	b.WriteString("Trace == <<\n")
	for j, a := range actions {
		sep := ","
		if j == len(actions)-1 {
			sep = ""
		}
		fmt.Fprintf(&b, "    [a |-> %s, r |-> %s, epoch |-> %d, from |-> %d, c |-> %d, p |-> %d, tool |-> %v]%s\n",
			tlaString(a.Act), tlaString(a.Run), a.Epoch, a.From, a.Contract, a.Policy, strings.ToUpper(strconv.FormatBool(a.Tool)), sep)
	}
	b.WriteString(">>\n\n")
	b.WriteString(`Step(t) ==
    CASE t.a = "Admit"         -> /\ Admit(t.r)
                                  /\ runEpoch'[t.r] = t.epoch
                                  /\ runPolicy'[t.r] = t.p
                                  /\ (t.tool => runContract'[t.r] = t.c)
      [] t.a = "Dispatch"      -> Dispatch(t.r)
      [] t.a = "Refuse"        -> Refuse(t.r)
      [] t.a = "RefuseRetain"  -> RefuseRetain(t.r)
      [] t.a = "Apply"         -> Apply(t.r)
      [] t.a = "TargetFail"    -> TargetFail(t.r)
      [] t.a = "FailCancelled" -> FailCancelled(t.r)
      [] t.a = "Advance"       -> Advance
      [] t.a = "Rollback"      -> Rollback(t.from)
      [] t.a = "Redefine"      -> Redefine /\ contract' = t.c
      [] t.a = "Repolicy"      -> Repolicy /\ policy' = t.p

TraceInit == Init /\ i = 1
TraceNext ==
    \/ /\ i <= Len(Trace)
       /\ Step(Trace[i])
       /\ i' = i + 1
    \/ /\ i > Len(Trace)
       /\ UNCHANGED <<vars, i>>
====
`)
	cfg = `\* Generated. A step the spec does not enable leaves TLC without a successor (deadlock).
INIT TraceInit
NEXT TraceNext
CHECK_DEADLOCK TRUE
CONSTANTS
    Runs <- TraceRuns
    ToolRuns <- TraceToolRuns
    MaxEpoch <- TraceMaxEpoch
    MaxContract = 3
    MaxPolicy <- TraceMaxPolicy
    StrictEpochGuard = ` + strings.ToUpper(strconv.FormatBool(strict)) + `
INVARIANTS
    TypeOK
    NoStaleGeneration
    NoPhantomTool
    NoCausalCascade
    NoReordering
`
	return b.String(), cfg
}
