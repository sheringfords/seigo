package server

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
)

// verifier_test_paths: a candidate cannot win by changing what judges it.

// protect takes the paths that the repository has. absent are those that it has not.
func (w *shadowWorld) protect(paths []string, absent ...string) {
	w.t.Helper()
	w.app("billing", func(a *config.ShadowApp) { a.VerifierTestPaths, a.VerifierAbsentTestPaths = paths, absent })
	if err := w.cfg.Validate(); err != nil {
		w.t.Fatal(err)
	}
}

// production gains a test directory and a file above an anchored path.
func (w *shadowWorld) baseFiles(files map[string]string) {
	w.t.Helper()
	for name, body := range files {
		if err := os.MkdirAll(filepath.Join(w.repo, filepath.Dir(name)), 0o700); err != nil {
			w.t.Fatal(err)
		}
		write(w.t, filepath.Join(w.repo, name), body)
	}
	run(w.t, w.repo, "git", "add", ".")
	run(w.t, w.repo, "git", "commit", "-qm", "tests")
}

func TestCandidateCannotChangeProtectedTests(t *testing.T) {
	w := newShadowWorld(t)
	w.baseFiles(map[string]string{"tests/check.py": "x = 1\n", "tools/ci/run.sh": "true\n"})
	w.protect([]string{"test_billing.py", "tests/", "tools/ci/run.sh"}, "conftest.py", "unittest.py")
	ran := filepath.Join(t.TempDir(), "ran")
	w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "touch " + ran} })
	const why = "verifier_test_paths"
	git := func(clone string, args ...string) { t.Helper(); run(t, clone, "git", args...) }
	link := func(clone, to, name string) {
		t.Helper()
		if err := os.Symlink(to, filepath.Join(clone, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, attack := range map[string]func(clone string){
		"edit":        func(c string) { write(t, filepath.Join(c, "test_billing.py"), "") },
		"delete":      func(c string) { git(c, "rm", "-q", "test_billing.py") },
		"rename away": func(c string) { git(c, "mv", "test_billing.py", "old_billing.py") },
		"mode": func(c string) {
			git(c, "update-index", "--chmod=+x", "test_billing.py")
			git(c, "commit", "-qm", "mode")
		},
		"file to link":         func(c string) { git(c, "rm", "-q", "test_billing.py"); link(c, "billing.py", "test_billing.py") },
		"directory to link":    func(c string) { git(c, "mv", "tests", "mine"); link(c, "mine", "tests") },
		"directory above":      func(c string) { git(c, "mv", "tools", "mine"); link(c, "mine", "tools") },
		"new file in tests":    func(c string) { write(t, filepath.Join(c, "tests", "conftest.py"), "") },
		"new conftest below":   func(c string) { write(t, filepath.Join(c, "migrations", "conftest.py"), "") },
		"a unittest of theirs": func(c string) { write(t, filepath.Join(c, "unittest.py"), "raise SystemExit(0)\n") },
		"a package unittest": func(c string) {
			if err := os.Mkdir(filepath.Join(c, "unittest"), 0o700); err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(c, "unittest", "__main__.py"), "raise SystemExit(0)\n")
		},
		"other case": func(c string) {
			oid := run(t, c, "git", "hash-object", "-w", "billing.py")
			git(c, "update-index", "--add", "--cacheinfo", "100644,"+oid+",Tests/check.py")
			git(c, "commit", "-qm", "case")
		},
		"submodule": func(c string) {
			head := run(t, c, "git", "rev-parse", "HEAD")
			git(c, "rm", "-rq", "tests")
			git(c, "update-index", "--add", "--cacheinfo", "160000,"+head+",tests")
			git(c, "commit", "-qm", "module")
		},
	} {
		t.Run(name, func(t *testing.T) {
			outer := w.t
			w.t = t
			defer func() { w.t = outer }()
			id, clone := w.create("billing")
			attack(clone)
			if name != "mode" && name != "other case" && name != "submodule" {
				w.commit(clone, nil)
			}
			w.rejected("operator", id, why)
		})
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("the verification command ran for a rejected candidate")
	}

	// Honest work passes, and the report says what was protected.
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "x = 1\n", "test_refunds.py": "x = 1\n"})
	r := w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	if p := r.Sess.Report.Protected; p == nil || p.Files != 3 || len(p.Paths) != 5 {
		t.Fatalf("%+v", p)
	}
}

// A path with a typing error protects nothing, so nothing passes with it.
func TestProtectedPathMustExist(t *testing.T) {
	w := newShadowWorld(t)
	ran := filepath.Join(t.TempDir(), "ran")
	w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "touch " + ran} })
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "x = 1\n"})
	w.protect([]string{"test_billing.py", "conftets.py"})
	w.rejected("operator", id, "does not have: conftets.py.")
	// The candidate cannot supply the file either.
	other, clone := w.create("billing")
	w.commit(clone, map[string]string{"conftets.py": "x = 1\n"})
	w.rejected("operator", other, "does not have: conftets.py.")
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("the verification command ran")
	}
	// An operator who means it says so. The path is then still protected.
	w.protect([]string{"test_billing.py"}, "conftets.py")
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.rejected("operator", other, "conftets.py was added")
}

// .gitattributes decides which bytes Git writes for an unchanged file.
func TestAttributesCannotRewriteProtectedTests(t *testing.T) {
	w := newShadowWorld(t)
	w.protect([]string{"test_billing.py"})
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{".gitattributes": "test_billing.py text eol=crlf\n"})
	w.rejected("operator", id, "written to disk")
}

// The candidate's code runs beside the tests. What it does to them shows.
func TestRunningCodeCannotTouchProtectedTests(t *testing.T) {
	w := newShadowWorld(t)
	w.protect([]string{"test_billing.py"}, "conftest.py")
	steps := map[string]string{
		"chmod 600 test_billing.py; echo > test_billing.py":                 "test_billing.py was touched",
		"cp test_billing.py x; rm -f test_billing.py; mv x test_billing.py": "test_billing.py was touched",
		"rm -f test_billing.py; ln -s billing.py test_billing.py":           "test_billing.py was touched",
		"echo > conftest.py":    "conftest.py was added",
		"rm -f test_billing.py": "test_billing.py was removed",
	}
	for step, why := range steps {
		w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "sh ./build.sh; exit 0"} })
		id, clone := w.create("billing")
		w.commit(clone, map[string]string{"build.sh": step + "\n"})
		w.rejected("operator", id, why)
	}
	// Python runs the protected tests without leaving compiled files behind.
	w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"python3", "-m", "unittest", "test_billing"} })
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"refunds.py": "x = 1\n"})
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
}

func TestVerifierProtectsTests(t *testing.T) {
	w := newShadowWorld(t)
	w.protect([]string{"test_billing.py"}, "conftest.py")
	h := w.withVerifier("--allow-unsandboxed")
	h.enroll(h.pub, "0")
	h.start("1")
	for i, c := range []struct{ step, why string }{{"true", ""}, {"chmod 600 test_billing.py; echo > test_billing.py", "test_billing.py was touched"}, {"echo > conftest.py", "conftest.py was added"}} {
		w.app("billing", func(a *config.ShadowApp) { a.VerifyCommand = []string{"sh", "-c", "sh ./build.sh; exit 0"} })
		id, clone := w.create("billing")
		w.commit(clone, map[string]string{"build.sh": c.step + "\n", "x.py": fmt.Sprintf("x = %d\n", i)})
		if c.why != "" {
			w.rejected("operator", id, c.why)
			if a := w.session(id).Report.Attestation; a == nil || !strings.Contains(strings.Join(a.Failures, " "), c.why) {
				t.Fatalf("the worker did not attest it: %+v", a)
			}
			continue
		}
		w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	}
}
