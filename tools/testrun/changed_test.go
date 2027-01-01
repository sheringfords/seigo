package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// project makes a repository with a commit on main and returns how to write a file, run
// git and run the check in it.
func project(t *testing.T) (write func(name, text string), git func(args ...string), check func() (string, error)) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	for name, value := range map[string]string{"GOFLAGS": "", "GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_SYSTEM": os.DevNull, "GIT_DIR": "", "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.invalid",
		"GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.invalid"} {
		if t.Setenv(name, value); value == "" {
			_ = os.Unsetenv(name)
		}
	}
	write = func(name, text string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git = func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	check = func() (string, error) {
		var out strings.Builder
		err := runChanged("origin/main", &out)
		return out.String(), err
	}
	write("go.mod", "module example.test\n\ngo 1.26\n")
	write(".gitignore", "/ignored/\n")
	write("README.md", "x\n")
	write("a/a.go", "package a\n\nfunc A() int { return 1 }\n")
	write("a/a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {\n\tif A() != 1 {\n\t\tt.Error(\"A is wrong\")\n\t}\n}\n")
	write("b/b.go", "package b\n\nimport \"example.test/a\"\n\nvar B = a.A()\n")
	write("b/b_test.go", "package b\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) { t.Error(\"the tests of b ran\") }\n")
	git("init", "-q", "-b", "main")
	git("add", ".")
	git("commit", "-q", "-m", "one")
	return write, git, check
}

func TestCheckFastOnACleanTree(t *testing.T) {
	write, git, check := project(t)
	if out, err := check(); err != nil || !strings.Contains(out, "nothing changed since main") {
		t.Fatalf("%v\n%s", err, out)
	}
	// An ignored file is no change, and a commit on a branch is one.
	write("ignored/x.go", "package ignored\n\nvar  X = 1\n")
	if out, err := check(); err != nil || !strings.Contains(out, "nothing changed") {
		t.Errorf("%v\n%s", err, out)
	}
	git("checkout", "-q", "-b", "work")
	write("a/more.go", "package a\n\nfunc More() {}\n")
	git("add", ".")
	git("commit", "-q", "-m", "two")
	out, err := check()
	if err != nil || !strings.Contains(out, "1 files in 1 packages changed since main") || !strings.Contains(out, "pass ") || !strings.Contains(out, "example.test/a\n") || strings.Contains(out, "example.test/b") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestCheckFastOnADirtyTree(t *testing.T) {
	const good = "package a\n\nfunc A() int { return 1 } // edited\n"
	for name, c := range map[string]struct {
		file, text string
		want       string // in the output or the error
		ok         bool
	}{
		"an edit":                     {"a/a.go", good, "check-fast: ok in ", true},
		"a new file":                  {"a/new file.go", "package a\n\nvar New = 1\n", "1 files in 1 packages", true},
		"a new package":               {"c/c.go", "package c\n", "1 files in 1 packages", true},
		"test data":                   {"a/testdata/deep/x.json", "{}", "1 files in 1 packages", true},
		"a document":                  {"README.md", "y\n", "no package has README.md", true},
		"not formatted":               {"a/a.go", "package a\n\nfunc  A() int { return 1 }\n", "gofmt -w on:\na/a.go", false},
		"a new file is not formatted": {"a/new.go", "package a\nvar  New = 1\n", "a/new.go", false},
		"go vet complains":            {"a/a.go", "package a\n\nimport \"fmt\"\n\nfunc A() int { fmt.Printf(\"%d\", \"x\"); return 1 }\n", "wrong type", false},
		"a test fails":                {"a/a.go", "package a\n\nfunc A() int { return 2 }\n", "A is wrong", false},
		"a user does not build":       {"a/a.go", "package a\n\nfunc Other() int { return 1 }\n", "undefined: a.A", false},
	} {
		t.Run(name, func(t *testing.T) {
			write, _, check := project(t)
			write(c.file, c.text)
			out, err := check()
			if (err == nil) != c.ok {
				t.Fatalf("%v\n%s", err, out)
			}
			if err != nil {
				out += err.Error()
			}
			if !strings.Contains(out, c.want) || strings.Contains(out, "the tests of b ran") {
				t.Errorf("no %q in\n%s", c.want, out)
			}
		})
	}
	t.Run("a deleted file", func(t *testing.T) {
		_, git, check := project(t)
		git("rm", "-q", "b/b.go", "b/b_test.go")
		if out, err := check(); err != nil || !strings.Contains(out, "2 files in 0 packages") || !strings.Contains(out, "check-fast: ok in ") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// Without a file of its own, a deleted package is in no list of changed packages. Its
// users did not change, and do not build any more.
func TestCheckFastSeesTheUsersOfADeletedPackage(t *testing.T) {
	for name, commit := range map[string]bool{"in the working tree": false, "in a commit": true} {
		t.Run("a package imports it, deleted "+name, func(t *testing.T) {
			_, git, check := project(t)
			git("checkout", "-q", "-b", "work")
			git("rm", "-q", "-r", "a")
			if commit {
				git("commit", "-q", "-m", "two")
			}
			out, err := check()
			if err == nil || !strings.Contains(err.Error(), "go build") || !strings.Contains(out, "2 files in 0 packages") || !strings.Contains(out, "example.test/a") {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
	t.Run("only a test imports it", func(t *testing.T) {
		write, git, check := project(t)
		write("b/b.go", "package b\n")
		write("b/b_test.go", "package b\n\nimport _ \"example.test/a\"\n")
		git("add", ".")
		git("commit", "-q", "-m", "two")
		git("rm", "-q", "-r", "a")
		out, err := check()
		if err == nil || !strings.Contains(err.Error(), "go vet") || !strings.Contains(out, "example.test/a") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// A test that testdata/timings.json calls slow is left out, and the output says so.
func TestCheckFastLeavesOutSlowTests(t *testing.T) {
	write, _, check := project(t)
	write("a/testdata/timings.json", `{"TestSlow": 0.5, "TestSlowButBetter": 0.4}`)
	write("a/more_test.go", "package a\n\nimport \"testing\"\n\nfunc TestSlow(t *testing.T) { t.Error(\"it ran\") }\n\nfunc TestSlowButBetter(t *testing.T) {}\n")
	out, err := check()
	if err != nil || !strings.Contains(out, "1 slow tests of these packages did not run") || !strings.Contains(out, "go test ./a -run '^(TestSlow)$'") {
		t.Errorf("%v\n%s", err, out)
	}
	write("a/more_test.go", "package a\n\nimport \"testing\"\n\nfunc TestSlowButBetter(t *testing.T) { t.Error(\"it ran\") }\n")
	if out, err := check(); err == nil || !strings.Contains(out, "it ran") {
		t.Errorf("%v\n%s", err, out)
	}
}
