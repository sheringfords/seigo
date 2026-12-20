package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	s, err := gitRun(context.Background(), dir, []string{"GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid"}, args...)
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return s
}
func putGit(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}
func TestGitPivot(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal("git required")
	}
	dir := t.TempDir()
	gitTest(t, dir, "init", "-b", "main")
	putGit(t, dir, "shared", "original\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "initial")
	initial := gitTest(t, dir, "rev-parse", "HEAD")
	gitTest(t, dir, "checkout", "-b", "candidate")
	putGit(t, dir, "candidate", "candidate\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "candidate")
	branch := gitTest(t, dir, "rev-parse", "HEAD")
	gitTest(t, dir, "checkout", "main")
	putGit(t, dir, "base", "base\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	base := gitTest(t, dir, "rev-parse", "HEAD")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &GitDriver{Repository: dir, BaseRef: "refs/heads/main", BaseSHA: base, Branch: "candidate", SigningKey: priv, Command: []string{"sh", "-c", "test -f base && test -f candidate && test -f shared"}, Timeout: time.Minute}
	w, err := d.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !w.VerificationRan || w.ExitCode != 0 || w.BaseSHA != base || w.BranchSHA != branch {
		t.Fatalf("witness: %+v", w)
	}
	if err = w.Verify(pub); err != nil {
		t.Fatal(err)
	}
	tampered := *w
	tampered.ExitCode = 5
	if tampered.Verify(pub) == nil {
		t.Fatal("tampered accepted")
	}
	if gitTest(t, dir, "status", "--porcelain") != "" || gitTest(t, dir, "rev-parse", "HEAD") != base {
		t.Fatal("caller checkout changed")
	}
	fallback, err := d.fallbackMerge(context.Background(), base, branch)
	if err != nil {
		t.Fatal("fallback: ", err)
	}
	if fallback != w.MergedTreeSHA {
		t.Fatal("fallback tree differs")
	}
	d.Command = []string{"sh", "-c", "exit 7"}
	failed, err := d.Check(context.Background())
	if err != nil || failed.ExitCode != 7 || failed.Verify(pub) != nil {
		t.Fatalf("failed build witness: %+v %v", failed, err)
	}
	d.BaseSHA = initial
	if _, err = d.Check(context.Background()); !errors.Is(err, ErrBaseDrift) {
		t.Fatalf("drift: %v", err)
	}
	d.BaseSHA = base
	gitTest(t, dir, "checkout", "candidate")
	putGit(t, dir, "shared", "candidate change\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "conflicting candidate")
	gitTest(t, dir, "checkout", "main")
	putGit(t, dir, "shared", "base change\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "conflicting base")
	d.BaseSHA = gitTest(t, dir, "rev-parse", "HEAD")
	if _, err = d.Check(context.Background()); !errors.Is(err, ErrMergeConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
}
func TestGitPivotRefDriftDuringBuild(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init", "-b", "main")
	putGit(t, dir, "file", "one")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "one")
	one := gitTest(t, dir, "rev-parse", "HEAD")
	putGit(t, dir, "file", "two")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "two")
	two := gitTest(t, dir, "rev-parse", "HEAD")
	gitTest(t, dir, "update-ref", "refs/heads/main", one)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	d := GitDriver{Repository: dir, BaseRef: "refs/heads/main", BaseSHA: one, Branch: two, SigningKey: priv, Command: []string{"git", "-C", dir, "update-ref", "refs/heads/main", two}}
	if _, err := d.Check(context.Background()); !errors.Is(err, ErrBaseDrift) {
		t.Fatalf("mid-build drift: %v", err)
	}
}
