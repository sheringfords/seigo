//go:build race

package conformance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// raceFlags is the only exclusion from the race detector: the C code of SQLite,
// translated to Go. `modernc.org/...` would also leave out modernc.org/libc, whose
// locks the detector has to see, and then it reports races that are none.
const raceFlags = "-race -gcflags=modernc.org/sqlite/lib=-race=false"

// TestRaceFlagsKeepTheDetector: the flags that `make race` and CI use do not
// hide a data race of Seigo.
func TestRaceFlagsKeepTheDetector(t *testing.T) {
	root := repoRoot(t)
	canary := func(flags ...string) (bool, string) {
		t.Helper()
		args := append([]string{"test", "-count=1", "-v", "-tags=racecanary", "-run=^TestRaceCanary$"}, flags...)
		cmd := exec.Command("go", append(args, "./internal/store")...)
		cmd.Dir, cmd.Env = root, append(os.Environ(), "GOFLAGS=")
		out, err := cmd.CombinedOutput()
		if !strings.Contains(string(out), "=== RUN   TestRaceCanary") {
			t.Fatalf("the canary did not run: %v\n%s", err, out)
		}
		return err == nil, string(out)
	}
	if ok, out := canary(strings.Fields(raceFlags)...); ok || !strings.Contains(out, "WARNING: DATA RACE") {
		t.Errorf("a data race in internal/store is not found with %s:\n%s", raceFlags, out)
	}
	// The canary notices an exclusion that is too wide.
	if ok, out := canary("-race", "-gcflags=github.com/sheringfords/seigo/...=-race=false"); !ok {
		t.Errorf("the canary fails for another reason than its race:\n%s", out)
	}
}

// TestRaceFlagsAreNarrow: nothing in the repository excludes more, and CI does not
// use results that Go remembers from an earlier run: go does not see that a test
// runs a program that has changed since.
func TestRaceFlagsAreNarrow(t *testing.T) {
	root := repoRoot(t)
	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	exclusion := regexp.MustCompile(`\S*-race=false\S*`)
	goTest := regexp.MustCompile(`(?m)^.*\bgo test\b.*$`)
	for _, file := range append(workflows, filepath.Join(root, "Makefile")) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if name := filepath.Base(file); (name == "Makefile" || name == "ci.yml") && !strings.Contains(text, raceFlags) {
			t.Errorf("%s does not use %q", file, raceFlags)
		}
		for _, found := range exclusion.FindAllString(strings.ReplaceAll(text, raceFlags, ""), -1) {
			t.Errorf("%s: %s is not the exclusion that the canary checks", file, found)
		}
		for _, line := range goTest.FindAllString(text, -1) {
			if !strings.Contains(line, "-count=1") && !strings.Contains(line, "-fuzz ") {
				t.Errorf("%s: without -count=1: %s", file, strings.TrimSpace(line))
			}
		}
	}
}
