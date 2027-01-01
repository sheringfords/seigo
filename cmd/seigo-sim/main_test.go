package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var replayLine = regexp.MustCompile(`(?m)^Replay: +go run \./cmd/seigo-sim (.+)$`)

// violations are the lines of a report that say what went wrong.
func violations(report string) string {
	return strings.Join(regexp.MustCompile(`(?m)^  - .*$`).FindAllString(report, -1), "\n")
}

// The printed command is a whole proof of a failure: it fails in the same way, without the
// run that found it, and quickly. The real kernel passes the same schedule.
func TestPrintedCommandReplaysTheFailure(t *testing.T) {
	for name, c := range map[string]struct{ args, mutant, smallest string }{
		"schedules":   {"--schedules 200", " --mutant blind_retry", `--schedule \d+$`},
		"kernel":      {"--dst --steps 60 --probe-pack --heal 1", " --mutant status_probe", `--replay (pay|wire)\d+\+net_[a-z0-9_@:]+,probe$`},
		"many agents": {"--multi-agent --seed 1 --steps 60", " --mutant hides_policy", `--steps [1-5]?\d --agents 4 --mutant hides_policy$`},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errs strings.Builder
			if code := run(t.Context(), strings.Fields(c.args+c.mutant), &out, &errs); code != 1 {
				t.Fatalf("exit %d\n%s%s", code, &out, &errs)
			}
			lines := replayLine.FindAllStringSubmatch(out.String(), -1)
			if len(lines) != 1 || !strings.HasPrefix(out.String(), "Found by seed ") || !regexp.MustCompile(c.smallest).MatchString(lines[0][1]) {
				t.Fatalf("no command for the smallest schedule:\n%s", &out)
			}
			t.Log(lines[0][1])
			var again strings.Builder
			start := time.Now()
			if code := run(t.Context(), strings.Fields(lines[0][1]), &again, &errs); code != 1 || violations(out.String()) == "" || violations(again.String()) != violations(out.String()) {
				t.Errorf("exit %d, and not the same failure:\n%s\n%s", code, violations(out.String()), &again)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("the replay took %s", took)
			}
			if code := run(t.Context(), strings.Fields(strings.Replace(lines[0][1], c.mutant, "", 1)), &again, &errs); code != 0 {
				t.Errorf("the real kernel: exit %d\n%s", code, &again)
			}
		})
	}
}

func TestWrongUsage(t *testing.T) {
	for args, want := range map[string]string{
		"extra":                         `unexpected argument "extra"`,
		"--nothing":                     "flag provided but not defined",
		"--dst --multi-agent":           "name one",
		"--dst --schedule 3":            "--schedule has no meaning",
		"--replay pay1":                 "--replay has no meaning",
		"--dst --replay pay1 --steps 5": "--steps has no meaning",
		"--steps 5":                     "--steps has no meaning",
		"--dst --replay pay1,sell2":     `no step "sell2"`,
		"--schedules 5 --schedule 5":    `"5" is not one of the 5 schedules`,
		"--schedules 5 --schedule 1,1":  `"1" is not one`,
		"--schedules 0":                 "at least 1",
		"--dst --mutant blind_retry":    `no mutant "blind_retry"`,
		"--dst --mutant status_probe":   "needs --probe-pack",
	} {
		var out, errs strings.Builder
		if code := run(t.Context(), strings.Fields(args), &out, &errs); code != 2 || !strings.Contains(errs.String(), want) || out.Len() > 0 {
			t.Errorf("%s: exit %d, %q, want %q", args, code, errs.String(), want)
		}
	}
	var out, errs strings.Builder
	if code := run(t.Context(), []string{"--schedules", "40", "--schedule", "3,17"}, &out, &errs); code != 0 || strings.Contains(out.String(), "Replay:") {
		t.Errorf("exit %d\n%s%s", code, &out, &errs)
	}
}
