package config_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestResolveStateDirWorktreeSharing(t *testing.T) {
	t.Setenv("SEIGO_STATE_DIR", "")

	tmp := t.TempDir()
	mainRepo := filepath.Join(tmp, "repo")
	worktreeDir := filepath.Join(tmp, "wt-worker-1")

	if err := os.MkdirAll(mainRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit(mainRepo, "init")
	if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(mainRepo, "add", "README.md")
	runGit(mainRepo, "commit", "-m", "init")
	runGit(mainRepo, "worktree", "add", "-b", "worker-1", worktreeDir)

	rMain := config.ResolveStateDir(mainRepo, "")
	rWT := config.ResolveStateDir(worktreeDir, "")
	if rMain.Source != "git-common-dir" || rWT.Source != "git-common-dir" {
		t.Fatalf("expected git-common-dir for both, got main=%+v wt=%+v", rMain, rWT)
	}
	if rMain.Dir != rWT.Dir {
		t.Fatalf("worktrees did not share state dir:\nmain=%s\nwt=%s", rMain.Dir, rWT.Dir)
	}

	// Explicit --state overrides git-common-dir.
	custom := filepath.Join(tmp, "custom-state")
	rFlag := config.ResolveStateDir(worktreeDir, custom)
	if rFlag.Source != "flag:--state" || rFlag.Dir != custom {
		t.Fatalf("expected flag override %s, got %+v", custom, rFlag)
	}

	// Non-git directory falls back to local .seigo.
	nonGit := filepath.Join(tmp, "plain")
	if err := os.MkdirAll(nonGit, 0o755); err != nil {
		t.Fatal(err)
	}
	rPlain := config.ResolveStateDir(nonGit, "")
	if rPlain.Source != "local:.seigo" {
		t.Fatalf("expected local:.seigo outside git, got %+v", rPlain)
	}
}
