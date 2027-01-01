// Command seigo-sim runs the deterministic simulations of Seigo. When a run breaks a
// rule, it looks for the smallest schedule that still does, and prints the one command
// that replays it.
//
// Exit code 0 says that every rule held, 1 that one did not or that the simulation could
// not run, and 2 that the command was wrong.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/sim"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

// flagsOf names the mode of every flag that only one mode has.
var flagsOf = map[string]string{
	"schedules": "", "schedule": "",
	"replay": "dst", "heal": "dst", "probe-pack": "dst", "target-knows-keys": "dst", "hold-absent": "dst",
	"agents": "multi-agent",
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("seigo-sim", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.Int64("seed", sim.DefaultSeed, "deterministic PRNG seed")
	schedules := fs.Int("schedules", 5000, "number of deterministic fault-injection schedules to run")
	only := fs.String("schedule", "", "run only these of the --schedules, such as 17 or 3,17; the first is 0")
	dstMode := fs.Bool("dst", false, "run RFC-005 deterministic real-kernel simulation (sim.RunDST)")
	agentMode := fs.Bool("multi-agent", false, "run the simulation of several agents that share resources")
	steps := fs.Int("steps", 200, "number of deterministic steps, with --dst or --multi-agent")
	agents := fs.Int("agents", 4, "number of agents, with --multi-agent")
	replay := fs.String("replay", "", "with --dst: run exactly this schedule of steps and faults, in place of one from the seed")
	heal := fs.Int("heal", 0, "with --dst: rounds without faults after the schedule, in which every run must settle")
	probePack := fs.Bool("probe-pack", false, "with --dst: ask a target that lies to its probes, through a probe pack")
	knowsKeys := fs.Bool("target-knows-keys", false, "with --dst: the target applies a key only once")
	holdAbsent := fs.Bool("hold-absent", false, "with --dst: leave out allow_timed_absent_retry")
	mutant := fs.String("mutant", "", fmt.Sprintf("deliberately break one rule, to see that it is found: %s; with --dst %s; with --multi-agent %s",
		strings.Join(sim.Mutants[""], ", "), strings.Join(sim.Mutants["dst"], ", "), strings.Join(sim.Mutants["multi-agent"], ", ")))
	shrink := fs.Bool("shrink", true, "look for the smallest schedule that fails; never with --replay or --schedule")
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		return 2
	}
	wrong := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "seigo-sim: "+format+"\n", a...)
		return 2
	}
	mode := ""
	switch {
	case *dstMode && *agentMode:
		return wrong("--dst and --multi-agent are two simulations: name one")
	case *dstMode:
		mode = "dst"
	case *agentMode:
		mode = "multi-agent"
	}
	var misplaced []string
	fs.Visit(func(f *flag.Flag) {
		if of, ok := flagsOf[f.Name]; ok && of != mode || f.Name == "steps" && (mode == "" || *replay != "") {
			misplaced = append(misplaced, "--"+f.Name)
		}
	})
	switch {
	case fs.NArg() > 0:
		return wrong("unexpected argument %q", fs.Arg(0))
	case len(misplaced) > 0:
		return wrong("%s has no meaning in this simulation", strings.Join(misplaced, ", "))
	case *mutant != "" && !slices.Contains(sim.Mutants[mode], *mutant):
		return wrong("this simulation has no mutant %q, only %s", *mutant, strings.Join(sim.Mutants[mode], ", "))
	case *mutant == "status_probe" && !*probePack:
		return wrong("the mutant status_probe needs --probe-pack")
	case *steps < 1 || *schedules < 1 || *agents < 1 || *heal < 0:
		return wrong("--steps, --schedules and --agents are at least 1, and --heal is not negative")
	}

	var rep, small report
	var err error
	found := ""
	switch mode {
	case "dst":
		opts := sim.DSTOptions{Seed: uint64(*seed), Steps: *steps, HealRounds: *heal, ProbePack: *probePack, TargetKnowsKeys: *knowsKeys, HoldAbsent: *holdAbsent, Mutant: *mutant}
		if *replay != "" {
			if opts.Schedule, err = sim.ParseSchedule(*replay); err != nil {
				return wrong("--replay: %v", err)
			}
		}
		var r *sim.DSTReport
		if r, err = sim.RunDST(ctx, opts); err != nil {
			break
		}
		rep, found = r, fmt.Sprintf("seed %d with %d steps and %d faults", r.Seed, len(r.Schedule), len(r.Faults))
		if *shrink && *replay == "" && !r.OK() {
			small, err = shrunk(sim.ShrinkDST(ctx, opts, r))
		}
	case "multi-agent":
		opts := sim.MultiAgentOptions{Seed: *seed, Steps: *steps, Agents: *agents, Mutant: *mutant}
		var r *sim.MultiAgentReport
		if r, err = sim.RunMultiAgentDST(ctx, opts); err != nil {
			break
		}
		rep, found = r, fmt.Sprintf("seed %d with %d steps", r.Seed, r.Steps)
		if *shrink && !r.OK() {
			small, err = shrunk(sim.ShrinkMultiAgent(ctx, opts, r))
		}
	default:
		opts := sim.Options{Seed: *seed, Schedules: *schedules, Mutant: *mutant}
		if *only != "" {
			for _, text := range strings.Split(*only, ",") {
				n, err := strconv.Atoi(strings.TrimSpace(text))
				if err != nil || n < 0 || n >= *schedules || slices.Contains(opts.Only, n) {
					return wrong("--schedule: %q is not one of the %d schedules, each named once, from 0", text, *schedules)
				}
				opts.Only = append(opts.Only, n)
			}
		}
		var r *sim.Report
		if r, err = sim.Run(ctx, opts); err != nil {
			break
		}
		rep, found = r, fmt.Sprintf("seed %d with %d schedules, of which %d broke a rule", r.Seed, r.Schedules, len(r.Failed))
		if *shrink && *only == "" && !r.OK() {
			small, err = shrunk(sim.ShrinkRun(ctx, opts, r))
		}
	}
	switch {
	case rep == nil:
		fmt.Fprintf(stderr, "simulation error: %v\n", err)
		return 1
	case small != nil:
		fmt.Fprintf(stdout, "Found by %s. This is the smallest part of it that fails:\n%s", found, small.FormatTable())
	default:
		fmt.Fprint(stdout, rep.FormatTable())
		if err != nil {
			fmt.Fprintf(stderr, "seigo-sim: it could not be made smaller: %v\n", err)
		}
	}
	if !rep.OK() {
		return 1
	}
	return 0
}

// report is what the three simulations have in common.
type report interface {
	OK() bool
	FormatTable() string
}

// shrunk keeps a nil pointer from becoming a report.
func shrunk[T any, R interface {
	*T
	report
}](r R, err error) (report, error) {
	if r == nil {
		return nil, err
	}
	return r, err
}
