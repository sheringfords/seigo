package reconcile

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The Git side of the quarantine remote. An agent's push goes into a bare
// repository of its session, which only the server writes. It borrows the
// production repository's objects and shares nothing else with it: no ref, no
// configuration and no hook.

// ObjectFormat returns the hash function of repo: sha1 or sha256.
func ObjectFormat(ctx context.Context, repo string) (string, error) {
	f, err := gitRun(ctx, repo, nil, "rev-parse", "--show-object-format")
	if err != nil || f != "sha1" && f != "sha256" {
		return "", errors.New("shadow: cannot read the repository's object format")
	}
	return f, nil
}

// BranchExists reports whether repo has the full ref name.
func BranchExists(ctx context.Context, repo, ref string) (bool, error) {
	_, err := gitRun(ctx, repo, nil, "show-ref", "--verify", "--quiet", "--", ref)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}

// ValidBranch reports whether Git accepts name as a branch name.
func ValidBranch(ctx context.Context, repo, name string) bool {
	out, err := gitRun(ctx, repo, nil, "check-ref-format", "--branch", name)
	return err == nil && out == name && !strings.HasPrefix(name, "-") // no @{-1}
}

// InitQuarantine creates the bare repository dir for candidates against repo.
func InitQuarantine(ctx context.Context, repo, dir string) error {
	format, err := ObjectFormat(ctx, repo)
	if err != nil {
		return err
	}
	objects, err := gitRun(ctx, repo, nil, "rev-parse", "--path-format=absolute", "--git-path", "objects")
	if err != nil || !filepath.IsAbs(objects) || strings.ContainsAny(objects, "\n\"") {
		return errors.New("shadow: cannot find the repository's objects")
	}
	if _, err := gitRun(ctx, filepath.Dir(dir), nil, "init", "-q", "--bare", "--template=", "--object-format="+format, "--", dir); err != nil {
		return errors.New("shadow: cannot create the quarantine repository")
	}
	info := filepath.Join(dir, "objects", "info")
	if err := os.MkdirAll(info, 0o700); err != nil {
		return errors.New("shadow: cannot create the quarantine repository")
	}
	if err := os.WriteFile(filepath.Join(info, "alternates"), []byte(objects+"\n"), 0o600); err != nil {
		return errors.New("shadow: cannot link the quarantine repository")
	}
	return nil
}

// AlignQuarantine makes branch what the session recorded, or removes it when
// commit is empty: a crash may have come between a push and its record. A ref
// at target, the tip of the production branch if a push follows, tells Git that this history is
// complete here, so that a shallow clone can push.
func AlignQuarantine(ctx context.Context, dir, branch, commit, target string) error {
	args := []string{"update-ref", "-d", "refs/heads/" + branch}
	if commit != "" {
		args = []string{"update-ref", "refs/heads/" + branch, commit}
	}
	_, err := gitRun(ctx, dir, nil, args...)
	if err == nil && target != "" {
		_, err = gitRun(ctx, dir, nil, "update-ref", "refs/seigo/target", target)
	}
	if err != nil {
		return errors.New("shadow: cannot restore the candidate branch")
	}
	return nil
}

// serveGit runs a server-side Git command of the smart HTTP protocol. The
// options outrank the repository's configuration.
func serveGit(ctx context.Context, options []string, args []string, in io.Reader, out io.Writer) error {
	argv := []string{"-c", "core.hooksPath=" + os.DevNull, "-c", "gc.auto=0", "-c", "maintenance.auto=false"}
	for _, o := range options {
		argv = append(argv, "-c", o)
	}
	cmd := exec.CommandContext(ctx, "git", append(argv, args...)...)
	cmd.Env = gitEnv() // no GIT_PROTOCOL: version 2 serves any object by its ID
	cmd.Stdin, cmd.Stdout = in, out
	cmd.WaitDelay = 5 * time.Second
	return cmd.Run()
}

// ReceivePack takes the commands and the pack of one push into the quarantine
// repository dir. Its report goes to out.
func ReceivePack(ctx context.Context, dir string, maxBytes int64, in io.Reader, out io.Writer) error {
	return serveGit(ctx, []string{"receive.fsckObjects=true", "receive.denyNonFastForwards=true", "receive.denyDeletes=true",
		"receive.autogc=false", "receive.maxInputSize=" + strconv.FormatInt(maxBytes, 10)}, []string{"receive-pack", "--stateless-rpc", dir}, in, out)
}

// UploadPack answers a fetch from repo. Only what targetRef reaches can be
// fetched: every other ref, and HEAD, is hidden.
func UploadPack(ctx context.Context, repo, targetRef string, in io.Reader, out io.Writer) error {
	return serveGit(ctx, []string{"transfer.hideRefs=refs", "transfer.hideRefs=HEAD", "transfer.hideRefs=!" + targetRef,
		"uploadpack.allowAnySHA1InWant=false", "uploadpack.allowReachableSHA1InWant=false", "uploadpack.allowTipSHA1InWant=false",
		"uploadpack.allowFilter=false", "uploadpack.allowRefInWant=false"}, []string{"upload-pack", "--stateless-rpc", repo}, in, out)
}
