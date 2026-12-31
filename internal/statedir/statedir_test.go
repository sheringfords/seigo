package statedir_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/statedir"
)

func TestResolveStateDirOutsideWorkspaceAndGit(t *testing.T) {
	t.Setenv("SEIGO_STATE_DIR", "")
	xdg := filepath.Join(t.TempDir(), "xdg-state")
	t.Setenv("XDG_STATE_HOME", xdg)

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

	rMain := statedir.ResolveServe(mainRepo, "")
	rWT := statedir.ResolveServe(worktreeDir, "")
	wantDir := filepath.Join(xdg, "seigo")
	if rMain.Source != "env:XDG_STATE_HOME" || rMain.Dir != wantDir {
		t.Fatalf("expected XDG state dir %s, got %+v", wantDir, rMain)
	}
	if rMain.Dir != rWT.Dir {
		t.Fatalf("expected same default state dir outside repo: main=%s wt=%s", rMain.Dir, rWT.Dir)
	}
	if strings.HasPrefix(rMain.Dir, mainRepo) || strings.Contains(rMain.Dir, ".git") {
		t.Fatalf("default state dir must not be inside workspace or .git: %s", rMain.Dir)
	}

	// Explicit --state overrides XDG_STATE_HOME.
	custom := filepath.Join(tmp, "custom-state")
	rFlag := statedir.ResolveServe(worktreeDir, custom)
	if rFlag.Source != "flag:--state" || rFlag.Dir != custom {
		t.Fatalf("expected flag override %s, got %+v", custom, rFlag)
	}

	// Without XDG_STATE_HOME, falls back to ~/.local/state/seigo (still outside workspace).
	t.Setenv("XDG_STATE_HOME", "")
	rPlain := statedir.ResolveServe(mainRepo, "")
	if rPlain.Source != "home:.local/state/seigo" {
		t.Fatalf("expected home:.local/state/seigo, got %+v", rPlain)
	}
	if strings.HasPrefix(rPlain.Dir, mainRepo) || strings.Contains(rPlain.Dir, ".git") {
		t.Fatalf("fallback state dir must not be inside workspace or .git: %s", rPlain.Dir)
	}

	// Resolve for local CLI also never defaults inside .git.
	rLocal := statedir.Resolve(mainRepo, "")
	if strings.Contains(rLocal.Dir, ".git") {
		t.Fatalf("local Resolve must not default inside .git: %s", rLocal.Dir)
	}
}
