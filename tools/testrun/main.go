// Command testrun runs go test and reports the slowest tests, and it can split
// the tests of one package into shards that take about the same time.
//
//	go run ./tools/testrun [flags] -- [build flags] packages
//	go run ./tools/testrun -shards 4 -- [build flags] ./internal/server
//	go run ./tools/testrun -shards 4 -shard 2 -- [build flags] ./internal/server
//	go run ./tools/testrun -changed
//
// Everything after -- goes to go test. With -shards there is one package, whose
// test binary is built once. All shards run here at the same time, or only the
// one that -shard names. A test that belongs to a shard but does not report a
// result is a failure.
//
// Shards are balanced with testdata/timings.json of the package. -record writes
// it, from a run of all tests. It only decides which shard a test is in: a test
// that is not in the file runs all the same.
//
// -changed is make check-fast: see runChanged.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// unknownSeconds stands for a test without a recorded time.
const unknownSeconds = 0.05

func main() {
	var o options
	flag.IntVar(&o.shards, "shards", 0, "split the tests of one package into this many shards")
	flag.IntVar(&o.shard, "shard", 0, "run only this shard, from 1; 0 runs all of them at the same time")
	flag.StringVar(&o.timeout, "timeout", "10m", "time limit of each test binary")
	flag.IntVar(&o.top, "top", 15, "how many of the slowest tests to report")
	flag.BoolVar(&o.record, "record", false, "write the timings of the package, after a run of all its shards that passed")
	changed := flag.Bool("changed", false, "check only what changed since the last common commit with -since, without the slow tests")
	since := flag.String("since", "origin/main", "what -changed compares with; the local main if it is not there")
	flag.Parse()
	o.args = flag.Args()
	check := func() error { return run(o, os.Stdout) }
	if *changed {
		check = func() error { return runChanged(*since, os.Stdout) }
	}
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, "testrun:", err)
		os.Exit(1)
	}
}

type options struct {
	shards, shard, top int
	timeout            string
	record             bool
	args               []string
}

func run(o options, w io.Writer) error {
	if len(o.args) == 0 {
		return fmt.Errorf("no package: go run ./tools/testrun [flags] -- [build flags] packages")
	}
	if o.shards < 0 || o.shard < 0 || o.shard > o.shards {
		return fmt.Errorf("-shard is from 1 to -shards")
	}
	if o.record && (o.shards == 0 || o.shard != 0) {
		return fmt.Errorf("-record needs -shards and all of the shards")
	}
	if o.shards > 0 {
		return runShards(o, w)
	}
	log := newLog(w)
	cmd := exec.Command("go", append([]string{"test", "-json", "-count=1", "-timeout", o.timeout}, o.args...)...)
	err := log.follow(cmd)
	log.report(o.top, nil)
	return log.verdict(err)
}

func runShards(o options, w io.Writer) error {
	pkg := o.args[len(o.args)-1]
	info, err := exec.Command("go", "list", "-f", "{{.ImportPath}}\n{{.Dir}}", pkg).Output()
	fields := strings.Split(strings.TrimSpace(string(info)), "\n")
	if err != nil || len(fields) != 2 {
		return fmt.Errorf("-shards needs exactly one package, not %q (%v)", pkg, err)
	}
	path, dir := fields[0], fields[1]

	tmp, err := os.MkdirTemp("", "testrun-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	bin := filepath.Join(tmp, "package.test")
	build := exec.Command("go", append([]string{"test", "-c", "-o", bin}, o.args...)...)
	build.Stdout, build.Stderr = w, os.Stderr
	if err := build.Run(); err != nil {
		return fmt.Errorf("build the tests of %s: %w", path, err)
	}
	list := exec.Command(bin, "-test.list", ".")
	list.Dir, list.Stderr = dir, os.Stderr
	out, err := list.Output()
	if err != nil {
		return fmt.Errorf("list the tests of %s: %w", path, err)
	}
	tests := testNames(string(out))
	if len(tests) == 0 {
		return fmt.Errorf("%s has no tests", path)
	}
	timings := filepath.Join(dir, "testdata", "timings.json")
	seconds, err := readTimings(timings)
	if err != nil {
		return err
	}

	log := newLog(w)
	var wg sync.WaitGroup
	errs := make([]error, o.shards)
	for i, names := range split(tests, seconds, o.shards) {
		if len(names) == 0 || o.shard != 0 && o.shard != i+1 {
			continue
		}
		name := fmt.Sprintf("%s shard %d/%d", path, i+1, o.shards)
		cmd := exec.Command("go", "tool", "test2json", "-t", "-p", name,
			bin, "-test.v=test2json", "-test.paniconexit0", "-test.timeout", o.timeout, "-test.run", exactly(names))
		cmd.Dir = dir
		wg.Go(func() {
			errs[i] = log.follow(cmd)
			if missing := log.missing(name, names); errs[i] == nil && len(missing) > 0 {
				errs[i] = fmt.Errorf("it ended without a result of %s", strings.Join(missing, ", "))
			}
			if errs[i] != nil {
				errs[i] = fmt.Errorf("%s: %w", name, errs[i])
				log.broke(name)
			}
		})
	}
	wg.Wait()
	log.report(o.top, seconds)
	for _, err := range errs {
		if err := log.verdict(err); err != nil {
			return err
		}
	}
	if o.record {
		return writeTimings(timings, log.seconds())
	}
	return nil
}

var runnable = regexp.MustCompile(`^(Test|Fuzz|Example)\w*$`)

// testNames returns what go test would run of the lines of -test.list.
func testNames(list string) []string {
	var names []string
	for line := range strings.Lines(list) {
		if line = strings.TrimSpace(line); runnable.MatchString(line) {
			names = append(names, line)
		}
	}
	return names
}

func exactly(names []string) string { return "^(" + strings.Join(names, "|") + ")$" }

// split gives each test to exactly one of n shards: the longest first, each to
// the shard with the least to do so far. The same input gives the same shards on
// every machine.
func split(tests []string, seconds map[string]float64, n int) [][]string {
	cost := func(name string) float64 {
		if s, ok := seconds[name]; ok {
			return s
		}
		return unknownSeconds
	}
	order := slices.Clone(tests)
	slices.SortFunc(order, func(a, b string) int {
		if ca, cb := cost(a), cost(b); ca != cb {
			if ca > cb {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	shards, load := make([][]string, n), make([]float64, n)
	for _, name := range order {
		i := slices.Index(load, slices.Min(load))
		shards[i], load[i] = append(shards[i], name), load[i]+cost(name)
	}
	return shards
}

func readTimings(file string) (map[string]float64, error) {
	raw, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var seconds map[string]float64
	if err := json.Unmarshal(raw, &seconds); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return seconds, nil
}

// writeTimings leaves out the tests that take next to nothing, so that the file
// changes with the slow ones only.
func writeTimings(file string, seconds map[string]float64) error {
	slow := map[string]float64{}
	for name, s := range seconds {
		if s = math.Round(s*10) / 10; s > 0 {
			slow[name] = s
		}
	}
	raw, err := json.MarshalIndent(slow, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	return os.WriteFile(file, append(raw, '\n'), 0o644)
}

// event is a line of go test -json.
type event struct {
	Action, Package, ImportPath, Test, Output string
	Elapsed                                   float64
}

type key struct{ pkg, test string }

type result struct {
	action  string // pass, fail or skip; empty while the test runs
	elapsed float64
	output  strings.Builder
}

// testLog collects the events of one or more runs. It prints the result of each
// package, and all output of what did not pass.
type testLog struct {
	mu      sync.Mutex
	w       io.Writer
	results map[key]*result
	order   []key
	failed  bool
}

func newLog(w io.Writer) *testLog { return &testLog{w: w, results: map[key]*result{}} }

func (l *testLog) follow(cmd *exec.Cmd) error {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	if err := cmd.Start(); err != nil {
		return err
	}
	for r := bufio.NewReader(out); ; {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			l.line(line)
		}
		if err != nil {
			break
		}
	}
	err = cmd.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(errOut.Bytes())
	return err
}

func (l *testLog) line(raw []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var e event
	if json.Unmarshal(raw, &e) != nil {
		_, _ = l.w.Write(raw)
		return
	}
	if e.Action == "build-output" || e.Action == "build-fail" {
		l.failed = l.failed || e.Action == "build-fail"
		fmt.Fprint(l.w, e.Output)
		return
	}
	k := key{e.Package, e.Test}
	r := l.results[k]
	if r == nil {
		r = &result{}
		l.results[k], l.order = r, append(l.order, k)
	}
	switch e.Action {
	case "output":
		r.output.WriteString(e.Output)
	case "pass", "fail", "skip":
		r.action, r.elapsed = e.Action, e.Elapsed
		if e.Test != "" {
			if e.Action != "fail" {
				r.output.Reset()
			}
			return
		}
		if e.Action == "fail" {
			l.failed = true
			l.printFailures(e.Package)
		}
		if e.Action != "skip" { // skip: no test files
			fmt.Fprintf(l.w, "%-4s  %7.1fs  %s\n", e.Action, e.Elapsed, e.Package)
		}
	}
}

// printFailures prints the output of the tests of pkg that did not end well,
// which includes those that never ended.
func (l *testLog) printFailures(pkg string) {
	for _, k := range l.order {
		if r := l.results[k]; k.pkg == pkg && r.action != "pass" && r.action != "skip" || k == (key{pkg, ""}) {
			fmt.Fprint(l.w, r.output.String())
		}
	}
}

// broke prints the output of a shard that failed, unless its result did. A
// binary that panics or exits reports none for the package.
func (l *testLog) broke(pkg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r := l.results[key{pkg, ""}]; r == nil || r.action != "fail" {
		l.printFailures(pkg)
	}
}

func (l *testLog) verdict(err error) error {
	if err == nil && l.failed {
		return fmt.Errorf("tests failed")
	}
	return err
}

// missing returns the tests of names without a result in pkg.
func (l *testLog) missing(pkg string, names []string) (missing []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, name := range names {
		if r := l.results[key{pkg, name}]; r == nil || r.action == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

// seconds returns the time of each test, without subtests.
func (l *testLog) seconds() map[string]float64 {
	seconds := map[string]float64{}
	for k, r := range l.results {
		if k.test != "" && !strings.Contains(k.test, "/") {
			seconds[k.test] = r.elapsed
		}
	}
	return seconds
}

// report prints the slowest tests, and adds them to the summary of a GitHub
// Actions job. recorded are the times to compare them with, if there are any.
func (l *testLog) report(top int, recorded map[string]float64) {
	keys := slices.DeleteFunc(slices.Collect(maps.Keys(l.results)), func(k key) bool {
		return k.test == "" || strings.Contains(k.test, "/")
	})
	slices.SortFunc(keys, func(a, b key) int {
		if d := l.results[b].elapsed - l.results[a].elapsed; d != 0 {
			return int(math.Copysign(1, d))
		}
		return strings.Compare(a.pkg+a.test, b.pkg+b.test)
	})
	var b strings.Builder
	fmt.Fprintf(&b, "### Slowest tests\n\n| Seconds | Recorded | Test | Package |\n| ---: | ---: | :--- | :--- |\n")
	for _, k := range keys[:min(top, len(keys))] {
		s, before := l.results[k].elapsed, ""
		if r, ok := recorded[k.test]; ok {
			before = fmt.Sprintf("%.1f", r)
			if s > 2*r+1 {
				before += " (slower)"
			}
		}
		fmt.Fprintf(&b, "| %.1f | %s | %s | %s |\n", s, before, k.test, k.pkg)
	}
	fmt.Fprintf(l.w, "\n%s\n", b.String())
	if file := os.Getenv("GITHUB_STEP_SUMMARY"); file != "" {
		if f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			fmt.Fprintf(f, "%s\n", b.String())
			_ = f.Close()
		}
	}
}
