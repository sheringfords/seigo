package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestSplitGivesEachTestToOneShard(t *testing.T) {
	var tests []string
	seconds := map[string]float64{"TestGone": 100}
	total := 0.0
	for i := range 200 {
		name := fmt.Sprintf("Test%03d", i)
		tests = append(tests, name)
		if i%3 != 0 { // the others have no recorded time
			seconds[name] = float64(i%17) / 2
			total += seconds[name]
		}
	}
	for n := 1; n <= 7; n++ {
		shards := split(tests, seconds, n)
		if len(shards) != n {
			t.Fatalf("%d shards, want %d", len(shards), n)
		}
		all := slices.Concat(shards...)
		slices.Sort(all)
		if !slices.Equal(all, tests) {
			t.Fatalf("%d shards run %d of %d tests", n, len(all), len(tests))
		}
		for i, shard := range shards {
			load := 0.0
			for _, name := range shard {
				load += seconds[name]
			}
			if math.Abs(load-total/float64(n)) > 8 {
				t.Errorf("shard %d/%d takes %.1f of %.1f seconds", i+1, n, load, total)
			}
		}
		backward := slices.Clone(tests)
		slices.Reverse(backward)
		if again := split(backward, seconds, n); fmt.Sprint(again) != fmt.Sprint(shards) {
			t.Errorf("the order of the list changes the shards")
		}
	}
	if shards := split([]string{"TestA"}, nil, 3); len(slices.Concat(shards...)) != 1 {
		t.Errorf("%v", shards)
	}
}

func TestNamesAreMatchedExactly(t *testing.T) {
	names := testNames("TestA\nTestAB\nBenchmarkX\nFuzzY\nExampleZ\nok  \tpkg\t0.1s\n")
	if want := []string{"TestA", "TestAB", "FuzzY", "ExampleZ"}; !slices.Equal(names, want) {
		t.Fatalf("%v, want %v", names, want)
	}
	if re := regexp.MustCompile(exactly([]string{"TestA", "FuzzY"})); re.MatchString("TestAB") || !re.MatchString("TestA") || !re.MatchString("FuzzY") {
		t.Fatal(re)
	}
}

// module makes a module with one package and enters it.
func module(t *testing.T, tests string) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{"go.mod": "module example.test\n\ngo 1.26\n", "x_test.go": "package x\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nvar _ = os.Exit\n" + tests} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	t.Setenv("GOFLAGS", "")
	t.Setenv("GITHUB_STEP_SUMMARY", filepath.Join(dir, "summary.md"))
}

func TestRunReportsFailures(t *testing.T) {
	const good = "func TestGood(t *testing.T) {}\nfunc TestGoodToo(t *testing.T) {}\n"
	for name, c := range map[string]struct {
		tests string
		want  string // in the output or the error; empty if the run passes
	}{
		"all pass":            {good, ""},
		"one fails":           {good + "func TestBad(t *testing.T) { t.Run(\"sub\", func(t *testing.T) { t.Error(\"the reason\") }) }\n", "the reason"},
		"one panics":          {good + "func TestBad(t *testing.T) { panic(\"the reason\") }\n", "the reason"},
		"one ends the binary": {good + "func TestBad(t *testing.T) { os.Exit(0) }\n", "unexpected call to os.Exit"},
		"it does not build":   {good + "func TestBad(t *testing.T) { undefinedName() }\n", ""},
	} {
		for _, shards := range []int{0, 2} {
			t.Run(fmt.Sprint(name, "/", shards), func(t *testing.T) {
				module(t, c.tests)
				var out strings.Builder
				err := run(options{shards: shards, timeout: "1m", top: 5, args: []string{"."}}, &out)
				if (err == nil) != (name == "all pass") {
					t.Fatalf("%v\n%s", err, out.String())
				}
				if !strings.Contains(out.String()+fmt.Sprint(err), c.want) {
					t.Errorf("no %q in\n%s\n%v", c.want, out.String(), err)
				}
				if name == "all pass" {
					if summary, err := os.ReadFile("summary.md"); err != nil || !strings.Contains(string(summary), "TestGoodToo") {
						t.Errorf("summary: %s %v", summary, err)
					}
				}
			})
		}
	}
}

func TestOneShardAndRecord(t *testing.T) {
	module(t, "func TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n")
	seen := ""
	for shard := 1; shard <= 2; shard++ {
		var out strings.Builder
		if err := run(options{shards: 2, shard: shard, timeout: "1m", top: 5, args: []string{"."}}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "TestA") == strings.Contains(out.String(), "TestB") {
			t.Errorf("shard %d does not have one of the two tests:\n%s", shard, out.String())
		}
		seen += out.String()
	}
	if !strings.Contains(seen, "TestA") || !strings.Contains(seen, "TestB") {
		t.Error("the shards together do not run all tests")
	}
	if err := run(options{shards: 2, timeout: "1m", record: true, args: []string{"."}}, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	if _, err := readTimings(filepath.Join("testdata", "timings.json")); err != nil {
		t.Error(err)
	}
	if err := run(options{shards: 2, shard: 1, record: true, args: []string{"."}}, &strings.Builder{}); err == nil {
		t.Error("one shard recorded the timings of the package")
	}
}
