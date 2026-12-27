package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/testpaths"
)

// Git helpers of Shadow Production. The candidate repository is written by an
// agent, so production only ever fetches objects from it; it never shares a
// .git directory with it (a linked worktree could move production refs).

// ResolveCommit resolves ref to a full commit ID.
func ResolveCommit(ctx context.Context, repo, ref string) (string, error) {
	return resolveCommit(ctx, repo, ref)
}

// ResolveTree returns the tree of a full commit ID.
func ResolveTree(ctx context.Context, repo, commit string) (string, error) {
	if !gitOID.MatchString(commit) {
		return "", errors.New("shadow: invalid commit ID")
	}
	tree, err := gitRun(ctx, repo, nil, "rev-parse", "--verify", "--end-of-options", commit+"^{tree}")
	if err != nil || !gitOID.MatchString(tree) {
		return "", errors.New("shadow: cannot resolve the commit's tree")
	}
	return tree, nil
}

// CloneShadow makes an independent clone of repo in dir with branch checked out
// at base and no remote. The clone shares no files with repo, and holds only
// what targetRef reaches: with a local path, Git copies the object store as it
// is, and the candidates of other sessions and unreachable commits with it.
func CloneShadow(ctx context.Context, repo, dir, targetRef, branch, base string) error {
	if _, err := gitRun(ctx, repo, nil, "clone", "--no-local", "--no-tags", "--single-branch",
		"--branch", strings.TrimPrefix(targetRef, "refs/heads/"), "--no-checkout", "--", repo, dir); err != nil {
		return errors.New("shadow: cannot clone the repository")
	}
	if _, err := gitRun(ctx, dir, nil, "remote", "remove", "origin"); err != nil {
		return errors.New("shadow: cannot detach the clone")
	}
	if _, err := gitRun(ctx, dir, nil, "checkout", "-q", "-b", branch, base); err != nil {
		return errors.New("shadow: cannot check out the candidate branch")
	}
	return nil
}

func shadowRef(id string) string { return "refs/seigo/shadow/" + id }

// ImportCandidate copies the candidate branch from clone, the agent's clone or
// the session's quarantine, into repo
// as refs/seigo/shadow/<id> and returns its commit ID. No branch moves.
func ImportCandidate(ctx context.Context, repo, clone, branch, id string) (string, error) {
	_, err1 := os.Stat(filepath.Join(clone, ".git"))
	_, err2 := os.Stat(filepath.Join(clone, "HEAD")) // a bare repository
	if err1 != nil && err2 != nil {
		return "", errors.New("shadow: the candidate repository is missing")
	}
	if _, err := gitRun(ctx, repo, nil, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags", "--no-write-fetch-head", "--no-auto-gc",
		"--", clone, "+refs/heads/"+branch+":"+shadowRef(id)); err != nil {
		return "", fmt.Errorf("shadow: cannot import candidate branch %s", branch)
	}
	return resolveCommit(ctx, repo, shadowRef(id))
}

// DropCandidate removes the ref made by ImportCandidate, if any.
func DropCandidate(ctx context.Context, repo, id string) error {
	if _, err := gitRun(ctx, repo, nil, "update-ref", "-d", shadowRef(id)); err != nil {
		return errors.New("shadow: cannot delete the candidate ref")
	}
	return nil
}

// ChangedPaths lists the files that differ between base and tree. A file that
// was renamed is there under both names.
func ChangedPaths(ctx context.Context, repo, base, tree string) ([]string, error) {
	out, err := gitRunRaw(ctx, repo, "diff", "--no-renames", "--name-only", "--ignore-submodules=none", "-z", base, tree)
	if err != nil {
		return nil, errors.New("shadow: cannot compare the candidate with its base")
	}
	return strings.FieldsFunc(string(out), func(r rune) bool { return r == 0 }), nil
}

// TreeFiles lists every file, link and submodule of a tree by its path.
func TreeFiles(ctx context.Context, repo, tree string) (map[string]testpaths.Entry, error) {
	out, err := gitRunRaw(ctx, repo, "ls-tree", "-r", "-z", "--full-tree", tree)
	if err != nil {
		return nil, errors.New("shadow: cannot list the files of a tree")
	}
	files := map[string]testpaths.Entry{}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if line == "" {
			continue // an empty tree
		}
		meta, name, ok := strings.Cut(line, "\t")
		f := strings.Fields(meta) // mode type oid
		if !ok || len(f) != 3 {
			return nil, errors.New("shadow: cannot read the files of a tree")
		}
		files[name] = testpaths.Entry{Mode: f[0], OID: f[2]}
	}
	return files, nil
}

// CheckScopes fails when the change from base to tree touches anything outside
// declared. Promote repeats the check.
func CheckScopes(ctx context.Context, repo, repoName, base, tree string, declared []gitfence.Scope) error {
	touched, err := diffBranchScopes(ctx, repo, repoName, base, tree)
	if err != nil {
		return err
	}
	return gitfence.CheckDeclaredScopes(declared, touched)
}
