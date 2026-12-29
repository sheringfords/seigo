package shadow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/testpaths"
)

// verifier_test_paths: the tests belong to the operator. A candidate that
// changes them is rejected before any of its code runs. While its code does
// run, the files are read-only, and afterwards they must be untouched.
//
// This keeps the files honest, not the process: code under test that is loaded
// into the test program can still change that program in memory.

// ProtectedTests is what verifier_test_paths and verifier_absent_test_paths
// covered. Files counts those in the base.
type ProtectedTests struct {
	Paths []string `json:"paths"`
	Files int      `json:"files"`
}

// protectTests compares the protected files of the candidate's tree with those
// of the base. An entry that names nothing there protects nothing that the
// operator meant, so it fails.
func protectTests(ctx context.Context, app config.ShadowApp, r *Report, w *Witness) error {
	if len(app.ProtectedPaths()) == 0 {
		return nil
	}
	set, err := testpaths.Parse(app.ProtectedPaths())
	if err != nil {
		return err
	}
	base, err := reconcile.TreeFiles(ctx, app.Repository, w.BaseSHA)
	if err != nil {
		return err
	}
	tree, err := reconcile.TreeFiles(ctx, app.Repository, w.CombinedTree)
	if err != nil {
		return err
	}
	r.Protected = &ProtectedTests{Paths: app.ProtectedPaths(), Files: set.Count(base)}
	missing, err := testpaths.Unmatched(app.VerifierTestPaths, base)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		r.fail("verifier_test_paths names files that " + app.TargetRef + " does not have: " + testpaths.Summary(missing) +
			". An operator must correct the path, or list it under verifier_absent_test_paths if it is meant to be missing")
	}
	if w.VerifierTestsDigest, err = testsManifest(app, set, base); err != nil {
		r.fail("the test files that only the operator may change cannot be signed: a name is not valid UTF-8")
	}
	if found := set.Compare(base, tree); len(found) > 0 {
		r.fail("the candidate changes tests that only the operator may change (verifier_test_paths): " + testpaths.Summary(found))
	}
	return nil
}

// testsManifest names the protected files of the base with their modes and blobs,
// and the paths that protect them. The candidate has the same files, or
// protectTests rejects it.
func testsManifest(app config.ShadowApp, set testpaths.Set, base map[string]testpaths.Entry) (string, error) {
	type file struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		OID  string `json:"oid"`
	}
	files := []file{}
	for name, e := range base {
		if set.Match(name) {
			files = append(files, file{name, e.Mode, e.OID})
		}
	}
	slices.SortFunc(files, func(a, b file) int { return strings.Compare(a.Path, b.Path) })
	return digest("seigo.verifier-test-paths.v1", struct {
		Present []string `json:"verifier_test_paths"`
		Absent  []string `json:"verifier_absent_test_paths"`
		Files   []file   `json:"files"`
	}{append([]string{}, app.VerifierTestPaths...), append([]string{}, app.VerifierAbsentTestPaths...), files})
}

var errTestFiles = errors.New("the protected test files are not those of the base")

// sameTests compares the files that Git wrote to work with those that it
// writes for the base. A candidate's .gitattributes can change the bytes of a
// file whose blob is unchanged.
func sameTests(ctx context.Context, app config.ShadowApp, base, work string, r *Report) error {
	set, err := testpaths.Parse(app.ProtectedPaths())
	if err != nil || set.Empty() {
		return err
	}
	dir, err := os.MkdirTemp("", "seigo-tests-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	own := filepath.Join(dir, "tree")
	if err := os.Mkdir(own, 0o700); err != nil {
		return err
	}
	if err := reconcile.MaterializeTree(ctx, app.Repository, base, own, filepath.Join(dir, "index")); err != nil {
		return err
	}
	want, err1 := set.Scan(own)
	got, err2 := set.Scan(work)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if found := set.Compare(want, got); len(found) > 0 {
		r.fail("the candidate changes how tests that only the operator may change are written to disk: " + testpaths.Summary(found))
		return errTestFiles
	}
	return nil
}

// noBytecode keeps Python from writing compiled files next to protected ones,
// where a new file counts as tampering.
const noBytecode = "PYTHONDONTWRITEBYTECODE=1"

// withFrozenTests runs a command while the protected files in work are
// read-only, and fails the report if they are not as before in the end.
func withFrozenTests(protected []string, work string, env []string, r *Report, run func(env []string) (int, error)) (int, error) {
	if len(protected) == 0 {
		return run(env)
	}
	set, err := testpaths.Parse(protected)
	if err != nil {
		return 0, err
	}
	frozen, err := set.Freeze(work)
	if err != nil {
		r.fail(fmt.Sprintf("the test files cannot be protected: %v", err))
		return 0, errTestFiles
	}
	defer frozen.Thaw()
	code, err := run(append(env[:len(env):len(env)], noBytecode))
	if found := frozen.Changed(); len(found) > 0 {
		r.fail("the verification command, or code that it ran, touched tests that only the operator may change: " + testpaths.Summary(found))
	}
	return code, err
}
