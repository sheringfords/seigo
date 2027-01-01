package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// slowSeconds is how long a test may take to be part of the fast check.
const slowSeconds = 0.5

// runChanged checks what differs from the last common commit with since, in the working
// tree and the commits: gofmt, a build of everything, and go vet and the fast tests of
// the changed packages. After a deletion go vet takes every package, since only it sees
// the tests that used what is gone. It is for the time between two edits. It proves less than
// make race: no race detector, no slow test, and no test of a package that only uses a
// changed one.
func runChanged(since string, w io.Writer) error {
	start := time.Now()
	root, err := output("git", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	root = strings.TrimSuffix(root, "\n")
	base, name := baseOf(root, since)
	files, err := changedFiles(root, base)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Fprintf(w, "check-fast: nothing changed since %s\n", name)
		return nil
	}
	var sources, docs []string
	packages := map[string]bool{}
	module, deleted := false, false // what can break a package that did not change
	for _, f := range files {
		switch _, err := os.Stat(filepath.Join(root, f)); {
		case f == "go.mod" || f == "go.sum":
			module = true
		case !strings.HasSuffix(f, ".go"):
		case err == nil:
			sources = append(sources, f)
		default:
			deleted = true
		}
		if dir := packageOf(root, f); dir != "" {
			packages["./"+filepath.ToSlash(dir)] = true
		} else {
			docs = append(docs, f)
		}
	}
	fmt.Fprintf(w, "check-fast: %d files in %d packages changed since %s\n", len(files), len(packages), name)
	if len(docs) > 0 {
		fmt.Fprintf(w, "no package has %s, so no test ran for it\n", strings.Join(docs, ", "))
	}

	if len(sources) > 0 {
		out, err := outputIn(root, "gofmt", append([]string{"-l"}, sources...)...)
		if err != nil {
			return err
		}
		if out != "" {
			return fmt.Errorf("not formatted, run gofmt -w on:\n%s", out)
		}
	}
	if !module && !deleted && len(sources) == 0 && len(packages) == 0 {
		return nil
	}
	// The users of a deleted package are broken, although no changed package is left.
	if err := step(root, w, "go", "build", "./..."); err != nil {
		return err
	}
	dirs := slices.Sorted(maps.Keys(packages))
	vet := dirs
	if module || deleted {
		vet = []string{"./..."}
	}
	if len(vet) > 0 {
		if err := step(root, w, "go", append([]string{"vet"}, vet...)...); err != nil {
			return err
		}
	}
	if err := testChanged(root, dirs, files, w); err != nil {
		return err
	}
	fmt.Fprintf(w, "check-fast: ok in %.1fs. make race is the whole check.\n", time.Since(start).Seconds())
	return nil
}

// testChanged runs the tests of the packages in dirs, without the slow ones.
func testChanged(root string, dirs, files []string, w io.Writer) error {
	log := newLog(w)
	var wg sync.WaitGroup
	errs := make([]error, len(dirs))
	// A test binary uses several processors itself.
	turn := make(chan struct{}, 4)
	var left []string
	slow := 0
	for i, dir := range dirs {
		seconds, err := readTimings(filepath.Join(root, dir, "testdata", "timings.json"))
		if err != nil {
			return err
		}
		args := []string{"test", "-json", "-short"}
		var skipped []string
		for _, name := range slices.Sorted(maps.Keys(seconds)) {
			if seconds[name] >= slowSeconds {
				skipped = append(skipped, name)
			}
		}
		if slow += len(skipped); len(skipped) > 0 {
			args = append(args, "-skip", exactly(skipped))
			if edited := slices.DeleteFunc(testsIn(root, dir, files), func(name string) bool { return !slices.Contains(skipped, name) }); len(edited) > 0 {
				left = append(left, fmt.Sprintf("go test %s -run '%s'", dir, exactly(edited)))
			}
		}
		cmd := exec.Command("go", append(args, dir)...)
		cmd.Dir = root
		wg.Go(func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			errs[i] = log.follow(cmd)
		})
	}
	wg.Wait()
	if err := log.verdict(errors.Join(errs...)); err != nil {
		return err
	}
	if slow > 0 {
		fmt.Fprintf(w, "%d slow tests of these packages did not run\n", slow)
	}
	if len(left) > 0 {
		fmt.Fprintf(w, "some of them are in files that you changed:\n  %s\n", strings.Join(left, "\n  "))
	}
	return nil
}

// baseOf returns the last common commit with since, or with the local main if since is
// not there, as in a clone without a remote.
func baseOf(root, since string) (commit, name string) {
	for _, ref := range []string{since, "main"} {
		if out, err := outputIn(root, "git", "merge-base", "HEAD", ref); ref != "" && err == nil {
			return strings.TrimSpace(out), ref
		}
	}
	return "HEAD", "HEAD"
}

// changedFiles lists, from the root, the files that differ from base: committed, staged,
// edited, deleted, or new and not ignored.
func changedFiles(root, base string) ([]string, error) {
	diff, err := outputIn(root, "git", "diff", "--name-only", "--no-renames", "-z", base, "--")
	if err != nil {
		return nil, err
	}
	fresh, err := outputIn(root, "git", "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil, err
	}
	files := strings.FieldsFunc(diff+fresh, func(r rune) bool { return r == 0 })
	slices.Sort(files)
	return slices.Compact(files), nil
}

// packageOf returns the directory of the package that file belongs to: its own, or for a
// file that is no source, such as one in testdata, the next one above with a source. It
// is "" if there is none.
func packageOf(root, file string) string {
	for dir := filepath.Dir(filepath.FromSlash(file)); ; dir = filepath.Dir(dir) {
		ignored := slices.ContainsFunc(strings.Split(dir, string(filepath.Separator)), func(part string) bool {
			return part == "testdata" || strings.HasPrefix(part, "_") || strings.HasPrefix(part, ".") && part != "."
		})
		if sources, _ := filepath.Glob(filepath.Join(escape(root), escape(dir), "*.go")); len(sources) > 0 && !ignored {
			return dir
		}
		if dir == "." {
			return ""
		}
		if _, err := os.Stat(filepath.Join(root, dir, "go.mod")); err == nil {
			return "" // another module
		}
	}
}

var glob = regexp.MustCompile(`[\\*?\[]`)

func escape(path string) string { return glob.ReplaceAllString(path, `\$0`) }

var testFunc = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz|Example)\w*)\(`)

// testsIn returns the tests in those of files that are in the package in dir.
func testsIn(root, dir string, files []string) []string {
	var names []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") || filepath.Dir(f) != filepath.Clean(dir) {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(root, f)) // a deleted one has no tests
		for _, m := range testFunc.FindAllSubmatch(raw, -1) {
			names = append(names, string(m[1]))
		}
	}
	return names
}

// step runs a command and shows what it says if it fails.
func step(dir string, w io.Writer, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		_, _ = w.Write(out)
		return fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	return nil
}

func output(name string, args ...string) (string, error) { return outputIn("", name, args...) }

func outputIn(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w\n%s", name, args[0], err, errOut.String())
	}
	return string(out), nil
}
