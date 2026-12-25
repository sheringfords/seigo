package reconcile

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	// Git's helpers end with it: one that lived on could still write objects.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if cmd.Process != nil {
		err = errors.Join(err, endGroup(cmd.Process.Pid))
	}
	return err
}

// QuarantineFiles is what the object store of a quarantine repository holds.
type QuarantineFiles struct {
	Bytes int64
	paths map[string]bool
}

// ListQuarantine lists the object files of the quarantine repository dir. It
// first removes what a transfer that was cut off left there. No other process
// may use the repository meanwhile.
func ListQuarantine(dir string) (*QuarantineFiles, error) {
	return walkQuarantine(dir, func(rel string, d fs.DirEntry) bool {
		return strings.HasPrefix(d.Name(), "tmp_") || strings.HasPrefix(d.Name(), "incoming-")
	})
}

// RestoreQuarantine removes every object file that is not in keep. Git stores
// the objects of a push before it decides on the ref, so a refused push leaves
// them behind. Files that were there before are not touched, and neither are
// the production repository's objects.
func RestoreQuarantine(dir string, keep *QuarantineFiles) error {
	_, err := walkQuarantine(dir, func(rel string, d fs.DirEntry) bool { return !d.IsDir() && !keep.paths[rel] })
	return err
}

// walkQuarantine removes the entries that drop selects and lists the others.
func walkQuarantine(dir string, drop func(rel string, d fs.DirEntry) bool) (*QuarantineFiles, error) {
	out, objects := &QuarantineFiles{paths: map[string]bool{}}, filepath.Join(dir, "objects")
	err := filepath.WalkDir(objects, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == objects {
			return err
		}
		rel, err := filepath.Rel(objects, path)
		if err != nil {
			return err
		}
		if drop(rel, d) {
			if err := os.RemoveAll(path); err != nil {
				return err
			}
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out.paths[rel] = true
		out.Bytes += info.Size()
		return nil
	})
	if err != nil {
		return nil, errors.New("shadow: cannot tidy the quarantine repository")
	}
	return out, nil
}

// ReceivePack takes the commands and the pack of one push into the quarantine
// repository dir. Its report goes to out. The pack stays a pack: unpacked, a
// small one full of deltas could fill the disk.
func ReceivePack(ctx context.Context, dir string, maxBytes int64, in io.Reader, out io.Writer) error {
	return serveGit(ctx, []string{"receive.fsckObjects=true", "receive.denyNonFastForwards=true", "receive.denyDeletes=true",
		"receive.autogc=false", "receive.unpackLimit=1", "receive.maxInputSize=" + strconv.FormatInt(maxBytes, 10)}, []string{"receive-pack", "--stateless-rpc", dir}, in, out)
}

// ReachableCommits returns those of ids that are commits in the history of
// head. Unknown objects, other types and commits of other branches are left out
// alike. All are full object IDs.
func ReachableCommits(ctx context.Context, repo, head string, ids []string) (map[string]bool, error) {
	git := func(in []string, args ...string) ([]string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = gitEnv("GIT_NO_REPLACE_OBJECTS=1")
		cmd.Stdin = strings.NewReader(strings.Join(in, "\n") + "\n")
		out, err := cmd.Output()
		if err != nil {
			return nil, errors.New("shadow: cannot read the repository's history")
		}
		return strings.Split(string(bytes.TrimSpace(out)), "\n"), nil
	}
	for _, id := range append([]string{head}, ids...) {
		if !gitOID.MatchString(id) {
			return nil, errors.New("shadow: invalid object ID")
		}
	}
	out := map[string]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	types, err := git(ids, "cat-file", "--batch-check=%(objecttype)")
	if err != nil || len(types) != len(ids) {
		return nil, errors.New("shadow: cannot read the repository's objects")
	}
	walk := []string{"^" + head}
	for i, id := range ids {
		if types[i] == "commit" && !out[id] {
			out[id] = true
			walk = append(walk, id)
		}
	}
	if len(walk) == 1 {
		return out, nil
	}
	hidden, err := git(walk, "rev-list", "--stdin") // what head does not reach
	if err != nil {
		return nil, err
	}
	for _, id := range hidden {
		delete(out, id)
	}
	return out, nil
}

// UploadPack answers a fetch from repo. Every ref but targetRef, and HEAD, is
// hidden. That alone does not hide objects: Git checks that a commit is
// reachable, but serves a tree or a blob to anyone who names it. So in must
// name only commits that ReachableCommits returned.
func UploadPack(ctx context.Context, repo, targetRef string, in io.Reader, out io.Writer) error {
	return serveGit(ctx, []string{"transfer.hideRefs=refs", "transfer.hideRefs=HEAD", "transfer.hideRefs=!" + targetRef,
		"uploadpack.allowAnySHA1InWant=false", "uploadpack.allowReachableSHA1InWant=false", "uploadpack.allowTipSHA1InWant=false",
		"uploadpack.allowFilter=false", "uploadpack.allowRefInWant=false"}, []string{"upload-pack", "--stateless-rpc", repo}, in, out)
}
