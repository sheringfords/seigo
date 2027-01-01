package sim

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/dst"
)

// Mutants are the rules that each simulation can break deliberately, by the flag of
// seigo-sim that names the simulation.
var Mutants = map[string][]string{
	"":            {mutantBlindRetry},
	"dst":         {"probe_always_absent", "trusts_errors", "status_probe"},
	"multi-agent": {mutantHidesPolicy},
}

// The operations of a schedule of RunDST, as the text of a schedule names them.
const (
	opPay     = "pay"     // a new call; a number after it names its key
	opWire    = "wire"    // the same for a target whose writes cannot be undone
	opAgain   = "again"   // the call with this key is sent once more
	opApprove = "approve" // the first call that is held is approved
	opProbe   = "probe"   // the first run whose outcome is unknown is probed
	opClock   = "clock"   // time passes
	opKill    = "kill"    // the process is killed, and another one starts
	opReopen  = "reopen"  // the database is closed and opened again
)

// traceNames are the names that the hash of a trace has always had.
var traceNames = map[string]string{opPay: "submit_pay", opWire: "submit_pivot", opAgain: "dup_submit", opApprove: "approve",
	opProbe: "probe", opClock: "clock_advance", opKill: "sigkill_restart", opReopen: "db_reopen"}

// Step is one operation of a schedule and the faults that strike while it runs.
type Step struct {
	Op     string
	Key    int // of pay, wire and again
	Wait   time.Duration
	Faults []dst.ScriptedFault
}

// Schedule is a run of RunDST that depends on nothing else: no step moves another one
// when it is taken out.
type Schedule []Step

// String writes a schedule without a character that a shell would change, such as
// "pay1+net_timeout@1:30s,clock45s,again1".
func (s Schedule) String() string {
	var steps []string
	for _, step := range s {
		text := step.Op
		switch {
		case step.Key > 0:
			text += strconv.Itoa(step.Key)
		case step.Wait > 0:
			text += strconv.Itoa(int(step.Wait/time.Second)) + "s"
		}
		for _, f := range step.Faults {
			text += "+" + f.String()
		}
		steps = append(steps, text)
	}
	return strings.Join(steps, ",")
}

var stepText = regexp.MustCompile(`^([a-z]+)([1-9][0-9]{0,5})?(s)?$`)

// ParseSchedule reads what String writes.
func ParseSchedule(text string) (Schedule, error) {
	var out Schedule
	for _, part := range strings.Split(text, ",") {
		parts := strings.Split(strings.TrimSpace(part), "+")
		m := stepText.FindStringSubmatch(parts[0])
		if m == nil || traceNames[m[1]] == "" {
			return nil, fmt.Errorf("the schedule has no step %q", part)
		}
		step := Step{Op: m[1]}
		n, _ := strconv.Atoi(m[2])
		needsKey := slices.Contains([]string{opPay, opWire, opAgain}, step.Op)
		if needsKey != (n > 0 && m[3] == "") && (needsKey || step.Op != opClock) || (step.Op == opClock) != (n > 0 && m[3] == "s") {
			return nil, fmt.Errorf("the step %q of the schedule is not complete", part)
		}
		if step.Op == opClock {
			step.Wait = time.Duration(n) * time.Second
		} else {
			step.Key = n
		}
		for _, f := range parts[1:] {
			fault, err := dst.ParseScriptedFault(f)
			if err != nil {
				return nil, err
			}
			step.Faults = append(step.Faults, fault)
		}
		out = append(out, step)
	}
	return out, nil
}

// faults counts the faults of a schedule.
func (s Schedule) faults() (n int) {
	for _, step := range s {
		n += len(step.Faults)
	}
	return n
}

// replayCommand runs schedule s again under opts.
func replayCommand(opts DSTOptions, s Schedule) string {
	command := fmt.Sprintf("go run ./cmd/seigo-sim --dst --seed %d", opts.Seed)
	if opts.Mutant != "" {
		command += " --mutant " + opts.Mutant
	}
	for _, f := range []struct {
		on   bool
		flag string
	}{{opts.ProbePack, " --probe-pack"}, {opts.TargetKnowsKeys, " --target-knows-keys"}, {opts.HoldAbsent, " --hold-absent"}} {
		if f.on {
			command += f.flag
		}
	}
	if opts.HealRounds > 0 {
		command += fmt.Sprintf(" --heal %d", opts.HealRounds)
	}
	return command + " --replay " + s.String()
}

var violationKinds = regexp.MustCompile(`^(?:(?:step|heal round) \d+: )?((?:effect_oracle: )?[A-Za-z_ -]+?)(?: ?[:(]| run=| key| for |$)`)

// violationKind is what kind of violation v is, without the run and the step. A smaller
// schedule has to fail in the same way: another failure would be another bug.
func violationKind(v string) string {
	if m := violationKinds.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return v
}

// ErrNotReproduced says that the recorded schedule of a failing run does not fail.
var ErrNotReproduced = errors.New("the recorded schedule does not fail again")

// ShrinkDST looks for the smallest schedule that fails like failing, a report of
// RunDST(opts). No step, no fault and no heal round can be taken out of it. The same
// report gives the same schedule.
func ShrinkDST(ctx context.Context, opts DSTOptions, failing *DSTReport) (*DSTReport, error) {
	if failing.OK() {
		return nil, errors.New("the run has no violation, so there is nothing to shrink")
	}
	kind := violationKind(failing.Violations[0])
	opts.Seed, opts.Changes, opts.AllowFaults, opts.Faults = failing.Seed, nil, nil, nil
	var failed error
	run := func(s Schedule, heal int) *DSTReport {
		o := opts
		o.Schedule, o.HealRounds = s, heal
		rep, err := RunDST(ctx, o)
		if err != nil {
			failed = errors.Join(failed, err)
			return nil
		}
		return rep
	}
	fails := func(s Schedule, heal int) bool {
		if failed != nil || len(s) == 0 {
			return false
		}
		rep := run(s, heal)
		return rep != nil && slices.ContainsFunc(rep.Violations, func(v string) bool { return violationKind(v) == kind })
	}
	kept, heal := failing.Schedule, opts.HealRounds
	if !fails(kept, heal) {
		return nil, errors.Join(ErrNotReproduced, failed)
	}
	for {
		before := fmt.Sprint(kept, heal)
		for heal > 0 && fails(kept, heal-1) {
			heal--
		}
		kept = dst.Minimize(kept, func(s []Step) bool { return fails(s, heal) })
		kept = withoutFaults(kept, func(s Schedule) bool { return fails(s, heal) })
		if failed != nil {
			return nil, failed
		}
		if fmt.Sprint(kept, heal) == before {
			break
		}
	}
	rep := run(kept, heal)
	return rep, failed
}

// withoutFaults takes out the faults that fails does not need, and no step.
func withoutFaults(s Schedule, fails func(Schedule) bool) Schedule {
	type at struct{ step, fault int }
	var all []at
	for i, step := range s {
		for j := range step.Faults {
			all = append(all, at{i, j})
		}
	}
	with := func(keep []at) Schedule {
		out := slices.Clone(s)
		for i := range out {
			out[i].Faults = nil
		}
		for _, k := range keep {
			out[k.step].Faults = append(out[k.step].Faults, s[k.step].Faults[k.fault])
		}
		return out
	}
	return with(dst.Minimize(all, func(keep []at) bool { return fails(with(keep)) }))
}

// ShrinkRun looks for the fewest schedules of Run(opts) that still fail. Most often that
// is one.
func ShrinkRun(ctx context.Context, opts Options, failing *Report) (*Report, error) {
	if failing.OK() || len(failing.Failed) == 0 {
		return nil, errors.New("no schedule failed, so there is nothing to shrink")
	}
	opts.Seed, opts.Schedules = failing.Seed, failing.Schedules
	var failed error
	var last *Report
	fails := func(only []int) bool {
		if failed != nil || len(only) == 0 {
			return false
		}
		opts.Only = only
		rep, err := Run(ctx, opts)
		if err != nil {
			failed = err
			return false
		}
		if !rep.OK() {
			last = rep
		}
		return !rep.OK()
	}
	first := failing.Failed[0]
	if fails([]int{first}) {
		return last, nil
	}
	// It needs what an earlier schedule left behind.
	all := failing.Only
	if len(all) == 0 {
		all = make([]int, first+1)
		for i := range all {
			all[i] = i
		}
	}
	if !fails(all) {
		return nil, errors.Join(ErrNotReproduced, failed)
	}
	least := dst.Minimize(all, fails)
	if fails(least); failed != nil {
		return nil, failed
	}
	return last, nil
}

// Replay is the command that runs the schedules of the report again.
func (r *Report) Replay() string {
	command := fmt.Sprintf("go run ./cmd/seigo-sim --seed %d --schedules %d", r.Seed, r.Schedules)
	if r.mutant != "" {
		command += " --mutant " + r.mutant
	}
	only := r.Only
	if len(only) == 0 && len(r.Failed) > 0 {
		only = r.Failed[:1]
	}
	if len(only) == 0 {
		return command
	}
	var numbers []string
	for _, n := range only {
		numbers = append(numbers, strconv.Itoa(n))
	}
	return command + " --schedule " + strings.Join(numbers, ",")
}

// ShrinkMultiAgent looks for the fewest steps after which the run of failing has gone
// wrong. The steps of a run with fewer of them are the same, so its first steps are
// enough to replay it.
func ShrinkMultiAgent(ctx context.Context, opts MultiAgentOptions, failing *MultiAgentReport) (*MultiAgentReport, error) {
	if failing.AnomalyFree() {
		return nil, errors.New("the run has no anomaly, so there is nothing to shrink")
	}
	opts.Seed = failing.Seed
	var failed error
	run := func(steps int) *MultiAgentReport {
		opts.Steps = steps
		rep, err := RunMultiAgentDST(ctx, opts)
		if err != nil {
			failed = errors.Join(failed, err)
			return &MultiAgentReport{}
		}
		return rep
	}
	rep := run(dst.LowestThat(failing.Steps, func(steps int) bool { return !run(steps).AnomalyFree() }))
	if failed != nil {
		return nil, failed
	}
	if rep.AnomalyFree() {
		return nil, ErrNotReproduced
	}
	return rep, nil
}

// Replay is the command that runs the report again.
func (r *MultiAgentReport) Replay() string {
	command := fmt.Sprintf("go run ./cmd/seigo-sim --multi-agent --shrink=false --seed %d --steps %d --agents %d", r.Seed, r.Steps, r.agents)
	if r.mutant != "" {
		command += " --mutant " + r.mutant
	}
	return command
}

// Explain is the text for a test that failed with r: every violation, and the command
// that replays the smallest schedule with the first of them.
func (r *DSTReport) Explain(ctx context.Context) string {
	text := fmt.Sprintf("seed %d:\n%s", r.Seed, strings.Join(r.Violations, "\n"))
	small, err := ShrinkDST(ctx, r.opts, r)
	if err != nil {
		return text + fmt.Sprintf("\nnot shrunk: %v\nReplay: %s", err, r.Replay())
	}
	return text + fmt.Sprintf("\nThe smallest schedule, %d of %d steps and %d of %d faults:\n%s\nReplay: %s",
		len(small.Schedule), len(r.Schedule), small.Schedule.faults(), r.Schedule.faults(), strings.Join(small.Violations, "\n"), small.Replay())
}

// Explain is the text for a test that failed with r.
func (r *MultiAgentReport) Explain(ctx context.Context) string {
	text := fmt.Sprintf("seed %d: anomalies %v, %d changes of a policy missed\n%s", r.Seed, r.Anomalies, r.PolicyDrift, strings.Join(r.Details, "\n"))
	small, err := ShrinkMultiAgent(ctx, MultiAgentOptions{Seed: r.Seed, Agents: r.agents, Mutant: r.mutant}, r)
	if err != nil {
		return text + fmt.Sprintf("\nnot shrunk: %v\nReplay: %s", err, r.Replay())
	}
	return text + fmt.Sprintf("\nThe first %d of %d steps are enough.\nReplay: %s", small.Steps, r.Steps, small.Replay())
}
