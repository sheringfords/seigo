package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/gitfence"
)

// Git helpers of Shadow Production. The candidate repository is written by an
// agent, so production only ever fetches objects from it; it never shares a
// .git directory with it (a linked worktree could move production refs).

// ErrMigrationHistory means the candidate changed or removed a migration that
// the base already has, or added one that sorts before it.
var ErrMigrationHistory = errors.New("shadow: existing migrations are immutable and new ones must sort after them")

// MigrationFile is one SQL file of a migrations directory.
type MigrationFile struct{ Name, SQL string }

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
// at base and no remote. The clone shares no files with repo.
func CloneShadow(ctx context.Context, repo, dir, targetRef, branch, base string) error {
	if _, err := gitRun(ctx, repo, nil, "clone", "--no-hardlinks", "--no-tags", "--single-branch",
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

// NewMigrations returns the *.sql files of dir that tree has and base lacks,
// in name order. A changed or removed file of base is ErrMigrationHistory.
func NewMigrations(ctx context.Context, repo, base, tree, dir string) ([]MigrationFile, error) {
	list := func(treeish string) (names []string, oids map[string]string, err error) {
		out, err := gitRun(ctx, repo, nil, "ls-tree", "-z", treeish, "--", dir+"/")
		if err != nil {
			return nil, nil, fmt.Errorf("shadow: list migrations: %w", err)
		}
		oids = map[string]string{}
		for _, line := range strings.Split(out, "\x00") {
			meta, file, ok := strings.Cut(line, "\t")
			name := path.Base(file)
			if !ok || !strings.HasSuffix(name, ".sql") {
				continue
			}
			f := strings.Fields(meta) // mode, type, object
			if len(f) != 3 || (f[0] != "100644" && f[0] != "100755") {
				return nil, nil, fmt.Errorf("shadow: migration %s is not a regular file", name)
			}
			names, oids[name] = append(names, name), f[2]
		}
		return names, oids, nil
	}
	oldNames, old, err := list(base)
	if err != nil {
		return nil, err
	}
	names, cur, err := list(tree)
	if err != nil {
		return nil, err
	}
	last := ""
	for _, n := range oldNames {
		if cur[n] != old[n] {
			return nil, fmt.Errorf("%w: %s", ErrMigrationHistory, n)
		}
		last = max(last, n)
	}
	var out []MigrationFile
	for _, n := range names { // ls-tree sorts by name
		if _, exists := old[n]; exists {
			continue
		}
		if n <= last {
			return nil, fmt.Errorf("%w: %s", ErrMigrationHistory, n)
		}
		body, err := gitRunRaw(ctx, repo, "cat-file", "blob", cur[n])
		if err != nil {
			return nil, fmt.Errorf("shadow: read migration %s", n)
		}
		out = append(out, MigrationFile{Name: n, SQL: string(body)})
	}
	return out, nil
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
