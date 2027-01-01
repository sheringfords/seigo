package dst

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ScriptedFault is a fault with its place in one step of a run: it strikes the nth
// decision of its domain since the step began. The place does not depend on the steps
// before it, so a step can be taken out of a run and the others keep their faults.
type ScriptedFault struct {
	Domain string
	Nth    int
	Kind   FaultKind
	// Detail of the kind: a status, a phase, or a time.
	Status int
	Phase  string
	Delay  time.Duration
	Skew   time.Duration
}

// ErrScript refuses the text of a scripted fault.
var ErrScript = errors.New("dst: this is no scripted fault")

var domainOf = map[FaultKind]string{
	FaultNetDrop: DomainNetwork, FaultNetTimeout: DomainNetwork, FaultNet5xx: DomainNetwork, FaultNetDelay: DomainNetwork,
	FaultStorageBusy: DomainStorage, FaultStorageCrash: DomainStorage, FaultProcessKill: DomainStorage,
	FaultClockSkew: DomainClock, FaultStaleRead: DomainProbe, FaultProbeLie: DomainProbe, FaultFalseProbe: DomainProbe,
	FaultDedupeExpiry: DomainDedupe, FaultTargetFailure: DomainTarget, FaultExecCrash: DomainExec,
}

// String writes the fault as kind@nth, with its detail after a colon.
func (s ScriptedFault) String() string {
	text := fmt.Sprintf("%s@%d", s.Kind, s.Nth)
	switch {
	case s.Status != 0:
		text += ":" + strconv.Itoa(s.Status)
	case s.Phase != "":
		text += ":" + s.Phase
	case s.Delay != 0:
		text += ":" + s.Delay.String()
	case s.Skew != 0:
		text += ":" + s.Skew.String()
	}
	return text
}

// ParseScriptedFault reads what String writes.
func ParseScriptedFault(text string) (ScriptedFault, error) {
	wrong := func() (ScriptedFault, error) { return ScriptedFault{}, fmt.Errorf("%w: %q", ErrScript, text) }
	place, detail, _ := strings.Cut(text, ":")
	kind, nth, _ := strings.Cut(place, "@")
	s := ScriptedFault{Kind: FaultKind(kind), Domain: domainOf[FaultKind(kind)]}
	var err error
	if s.Nth, err = strconv.Atoi(nth); err != nil || s.Nth < 1 || s.Domain == "" {
		return wrong()
	}
	switch s.Kind {
	case FaultNet5xx:
		s.Status, err = strconv.Atoi(detail)
		if s.Status < 500 || s.Status > 599 {
			return wrong()
		}
	case FaultNetTimeout, FaultNetDelay:
		s.Delay, err = time.ParseDuration(detail)
		if s.Delay <= 0 {
			return wrong()
		}
	case FaultClockSkew:
		s.Skew, err = time.ParseDuration(detail)
		if s.Skew == 0 {
			return wrong()
		}
	case FaultProcessKill, FaultExecCrash:
		if s.Phase = detail; detail != PhaseBefore && detail != PhaseAfter {
			return wrong()
		}
	case FaultProbeLie:
		if s.Phase = detail; !slices.Contains(ProbeLies, detail) {
			return wrong()
		}
	case FaultTargetFailure:
		if s.Phase = detail; !slices.Contains(TargetFailures, detail) {
			return wrong()
		}
	default:
		if detail != "" {
			return wrong()
		}
	}
	if err != nil {
		return wrong()
	}
	return s, nil
}

// ScriptOf returns the faults of one step, given the events of that step alone.
func ScriptOf(step []FaultEvent) []ScriptedFault {
	var out []ScriptedFault
	seen := map[string]int{}
	for _, e := range step {
		seen[e.Domain]++
		if e.Injected() {
			out = append(out, ScriptedFault{Domain: e.Domain, Nth: seen[e.Domain], Kind: e.Kind, Status: e.Status, Phase: e.Phase, Delay: e.Delay, Skew: e.Skew})
		}
	}
	return out
}

// Script begins a step in which exactly these faults strike. From the first call on the
// injector makes no decision by chance.
func (f *FaultInjector) Script(faults []ScriptedFault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script, f.inStep = make(map[string]ScriptedFault, len(faults)), map[string]int{}
	for _, s := range faults {
		f.script[s.Domain+"@"+strconv.Itoa(s.Nth)] = s
	}
}

// scripted is the decision of the script. The caller holds the lock.
func (f *FaultInjector) scripted(domain string) FaultEvent {
	f.inStep[domain]++
	s, ok := f.script[domain+"@"+strconv.Itoa(f.inStep[domain])]
	if !ok || f.quiesced {
		return FaultEvent{Kind: FaultNone}
	}
	return FaultEvent{Kind: s.Kind, Status: s.Status, Phase: s.Phase, Delay: s.Delay, Skew: s.Skew}
}

// Minimize returns a part of items for which fails still holds, and from which no single
// item can be taken out. It drops large parts first, so that a long run needs few trials.
// The same items and the same fails give the same answer. If fails does not hold for
// items, they are returned as they are.
func Minimize[T any](items []T, fails func([]T) bool) []T {
	kept := slices.Clone(items)
	if !fails(kept) {
		return kept
	}
	for size := len(kept) / 2; size > 1; size /= 2 {
		for i := 0; i < len(kept); {
			trial := slices.Delete(slices.Clone(kept), i, min(i+size, len(kept)))
			if fails(trial) {
				kept = trial
			} else {
				i += size
			}
		}
	}
	// An item that was needed can stop being needed when a later one is gone, so this is
	// done only after a whole pass that removed nothing.
	for tried, i := 0, 0; tried < len(kept); {
		i %= len(kept)
		trial := slices.Delete(slices.Clone(kept), i, i+1)
		if fails(trial) {
			kept, tried = trial, 0
			continue
		}
		tried, i = tried+1, i+1
	}
	return kept
}

// LowestThat returns the lowest n from 1 to most for which fails holds, given that it holds
// for most and for every number above the lowest.
func LowestThat(most int, fails func(int) bool) int {
	low, high := 1, cmp.Or(most, 1)
	for low < high {
		if mid := (low + high) / 2; fails(mid) {
			high = mid
		} else {
			low = mid + 1
		}
	}
	return high
}
