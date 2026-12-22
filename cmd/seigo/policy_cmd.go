package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sheringfords/seigo/internal/policy"
)

const policyTestUsage = "usage: seigo policy test [--json] [--allow-blind-spots] <policy.yaml> <fixtures.json>"

// cmdPolicy implements `seigo policy test`: deterministic fixture checks of
// a policy's content rules plus adversarial blind-spot search.
//
// Exit codes: 0 all fixtures pass and no blind spot; 1 a fixture's decision
// differs from its expectation; 2 usage or invalid input; 3 blind spots
// found (unless --allow-blind-spots).
func cmdPolicy(args []string) int {
	return runPolicyCmd(args, os.Stdout, os.Stderr)
}

func runPolicyCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "test" {
		fmt.Fprintln(stderr, policyTestUsage)
		return 2
	}
	fs := flag.NewFlagSet("policy test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	allowBlind := fs.Bool("allow-blind-spots", false, "do not fail (exit 3) when adversarial variants weaken a decision")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, policyTestUsage)
		return 2
	}
	polRaw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fixRaw, err := os.ReadFile(fs.Arg(1))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	pol, err := policy.LoadTestPolicy(polRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fix, err := policy.LoadTestFixtures(fixRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	rep := policy.RunPolicyTests(pol, fix)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, c := range rep.Cases {
			status := "PASS"
			if !c.Pass {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "%s  %-40s expect %-16s got %s", status, c.Name, c.Expect, c.Got)
			if c.MatchedRule != "" {
				fmt.Fprintf(stdout, "  (rule %q)", c.MatchedRule)
			}
			fmt.Fprintln(stdout)
		}
		for _, r := range rep.UnmatchedRules {
			fmt.Fprintf(stdout, "UNMATCHED rule %q: no fixture reaches it\n", r)
		}
		for _, b := range rep.BlindSpots {
			fmt.Fprintf(stdout, "BLIND SPOT  %s: %s turns %s into %s  params=%s\n", b.Case, b.Mutation, b.Original, b.Got, b.Params)
		}
		for _, n := range rep.NotEvaluated {
			fmt.Fprintf(stdout, "NOTE %s\n", n)
		}
		fmt.Fprintf(stdout, "%d cases, %d failed; %d adversarial variants, %d blind spots; %d rules never matched\n",
			len(rep.Cases), rep.Failed, rep.MutantsRun, len(rep.BlindSpots), len(rep.UnmatchedRules))
	}
	switch {
	case rep.Failed > 0:
		return 1
	case len(rep.BlindSpots) > 0 && !*allowBlind:
		return 3
	}
	return 0
}
