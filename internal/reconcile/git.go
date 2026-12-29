package reconcile

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

// BuildTestWitness attests only to a local merge and optional command execution.
// It does not assert that a ref advanced, a deployment occurred, or tests were adequate.
type BuildTestWitness struct {
	Schema               string `json:"schema"`
	BaseSHA              string `json:"base_sha"`
	BranchSHA            string `json:"branch_sha"`
	MergedTreeSHA        string `json:"merged_tree_sha"`
	CommandHash          string `json:"cmd_hash"`
	ExitCode             int    `json:"exit_code"`
	VerificationRan      bool   `json:"verification_ran"`
	AuthorityIncarnation uint64 `json:"authority_incarnation,omitempty"`
	GeneratedAt          string `json:"generated_at"`
	Signature            string `json:"signature"`
}

func (w BuildTestWitness) digest() ([]byte, error) {
	w.Signature = ""
	b, err := canonjson.JCSValue(w)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(append([]byte("seigo.build-test-witness.v1\x00"), b...))
	return h[:], nil
}

// Verify requires a caller-pinned key. Receipt-provided keys are never trusted.
func (w BuildTestWitness) Verify(public ed25519.PublicKey) error {
	if len(public) != ed25519.PublicKeySize || w.Schema != "seigo.build-test-witness.v1" || !gitOID.MatchString(w.BaseSHA) || !gitOID.MatchString(w.BranchSHA) || !gitOID.MatchString(w.MergedTreeSHA) || !hexDigest.MatchString(w.CommandHash) {
		return errors.New("invalid build witness")
	}
	digest, err := w.digest()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(w.Signature)
	if err != nil || !ed25519.Verify(public, digest, sig) {
		return errors.New("invalid build witness signature")
	}
	return nil
}

var gitOID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ErrBaseDrift = errors.New("pivot: expected base SHA drifted")
var ErrMergeConflict = errors.New("pivot: candidate does not merge cleanly")

// GitDriver is an opt-in local pivot preflight. Command is an operator-supplied
// argv, never a shell template or agent input. An ephemeral directory is NOT a
// sandbox: run untrusted code only in an externally isolated worker.
type GitDriver struct {
	Repository           string
	BaseRef              string // e.g. refs/heads/main; defaults to HEAD
	BaseSHA              string // mandatory full expected commit object ID
	Branch               string // candidate commit/ref, resolved once
	Command              []string
	SigningKey           crypto.Signer // Ed25519
	AuthorityIncarnation uint64
	Timeout              time.Duration
	// Env adds KEY=VALUE pairs to the command's otherwise minimal environment.
	Env []string
	// Output receives the command's combined output (default: discarded).
	Output io.Writer
	// Run, when set, runs Command somewhere else, on the files in dir, and
	// returns its exit code. An error means there is no usable result.
	Run func(ctx context.Context, dir string) (int, error)
}

func (*GitDriver) Name() string { return "git" }
func gitEnv(extra ...string) []string {
	// Do not inherit GIT_DIR, index/worktree overrides, credentials, or arbitrary
	// application secrets. Git's local configuration is still operator-trusted.
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C"}
	return append(env, extra...)
}
func gitRun(ctx context.Context, repo string, extra []string, args ...string) (string, error) {
	argv := append([]string{"-c", "core.hooksPath=" + os.DevNull, "-c", "commit.gpgSign=false", "-C", repo}, args...)
	cmd := exec.CommandContext(ctx, "git", argv...)
	cmd.Env = gitEnv(extra...)
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}
func resolveCommit(ctx context.Context, repo, ref string) (string, error) {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
		return "", errors.New("invalid git revision")
	}
	oid, err := gitRun(ctx, repo, nil, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	if err != nil || !gitOID.MatchString(oid) {
		return "", errors.New("cannot resolve commit")
	}
	return oid, nil
}

// Check pins both commits, merges without touching the caller's checkout, and
// returns a signed witness even for a normally exited failing verification.
func (d *GitDriver) Check(ctx context.Context) (*BuildTestWitness, error) {
	ctx, cancel := context.WithTimeout(ctx, effectiveTimeout(d.Timeout, 0))
	defer cancel()
	if !gitOID.MatchString(d.BaseSHA) || proof.Ed25519Public(d.SigningKey) == nil {
		return nil, errors.New("pivot: full base SHA and Ed25519 signing key required")
	}
	baseRef := d.BaseRef
	if baseRef == "" {
		baseRef = "HEAD"
	}
	base, err := resolveCommit(ctx, d.Repository, baseRef)
	if err != nil {
		return nil, err
	}
	if base != d.BaseSHA {
		return nil, ErrBaseDrift
	}
	branch, err := resolveCommit(ctx, d.Repository, d.Branch)
	if err != nil {
		return nil, err
	}
	tree, err := MergeTree(ctx, d.Repository, base, branch)
	if err != nil {
		return nil, err
	}
	command := d.Command
	if command == nil {
		command = []string{}
	}
	commandJSON, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	cmdHash := sha256.Sum256(commandJSON)
	w := &BuildTestWitness{
		Schema:               "seigo.build-test-witness.v1",
		BaseSHA:              base,
		BranchSHA:            branch,
		MergedTreeSHA:        tree,
		CommandHash:          hex.EncodeToString(cmdHash[:]),
		AuthorityIncarnation: d.AuthorityIncarnation,
		GeneratedAt:          time.Now().UTC().Format(time.RFC3339Nano),
	}
	if len(command) > 0 {
		if command[0] == "" {
			return nil, errors.New("pivot: empty verification executable")
		}
		dir, err := os.MkdirTemp("", "seigo-pivot-*")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		work := filepath.Join(dir, "tree")
		if err = os.Mkdir(work, 0o700); err != nil {
			return nil, err
		}
		if err = MaterializeTree(ctx, d.Repository, tree, work, filepath.Join(dir, "index")); err != nil {
			return nil, err
		}
		if d.Run != nil {
			w.ExitCode, err = d.Run(ctx, work)
		} else {
			w.ExitCode, err = RunVerification(ctx, command, work, d.Env, d.Output)
		}
		if err != nil {
			return nil, err
		}
		w.VerificationRan = true
	}
	// Ref movement while building invalidates the preflight. Ref promotion must
	// independently use compare-and-swap against BaseSHA after this check.
	current, err := resolveCommit(ctx, d.Repository, baseRef)
	if err != nil {
		return nil, err
	}
	if current != base {
		return nil, ErrBaseDrift
	}
	digest, err := w.digest()
	if err != nil {
		return nil, err
	}
	sig, err := proof.SignEd25519(d.SigningKey, digest)
	if err != nil {
		return nil, err
	}
	w.Signature = base64.StdEncoding.EncodeToString(sig)
	return w, nil
}

// MaterializeTree writes the files of a tree into the empty directory work,
// using a private index file.
func MaterializeTree(ctx context.Context, repo, tree, work, index string) error {
	env := []string{"GIT_INDEX_FILE=" + index, "GIT_WORK_TREE=" + work}
	if _, err := gitRun(ctx, repo, env, "read-tree", tree); err != nil {
		return errors.New("pivot: cannot read merged tree")
	}
	if _, err := gitRun(ctx, repo, env, "checkout-index", "--all", "--force"); err != nil {
		return errors.New("pivot: cannot materialize merged tree")
	}
	return nil
}

// MergeTree merges branch into base without touching any checkout or ref and
// returns the merged tree's object ID. Both must be full commit IDs.
func MergeTree(ctx context.Context, repo, base, branch string) (string, error) {
	tree, mergeErr := gitRun(ctx, repo, nil, "merge-tree", "--write-tree", base, branch)
	if mergeErr != nil {
		var exit *exec.ExitError
		if errors.As(mergeErr, &exit) && exit.ExitCode() == 1 {
			return "", ErrMergeConflict
		}
		// Older Git lacks --write-tree. Use an isolated clone and a real merge;
		// read-tree alone is not a correct content-merge fallback.
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		var err error
		if tree, err = (&GitDriver{Repository: repo}).fallbackMerge(ctx, base, branch); err != nil {
			return "", err
		}
	}
	tree = strings.Split(tree, "\n")[0]
	if !gitOID.MatchString(tree) {
		return "", errors.New("pivot: invalid merged tree")
	}
	return tree, nil
}

// Served is a command that Serve started.
type Served struct {
	Group  int             // process group
	Exited <-chan struct{} // closed when the command ends
	// Stop kills the group and waits. An error means that some of it lives on.
	Stop func() error
}

// ErrLeftRunning reports processes that survived the command that started them.
var ErrLeftRunning = errors.New("pivot: the command left processes that could not be ended")

// endGroup kills what is left of a command's process group, however the
// command itself ended, and waits until it is gone. It cannot reach a process
// that moved to a group or session of its own: only a container or a PID
// namespace ends those.
func endGroup(group int) error {
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if errors.Is(syscall.Kill(-group, syscall.SIGKILL), syscall.ESRCH) {
			return nil
		}
		if time.Now().After(deadline) {
			return ErrLeftRunning
		}
	}
}

// Serve starts an operator-chosen argv like RunVerification does, but returns
// while it runs.
func Serve(ctx context.Context, command []string, dir string, env []string, output io.Writer) (*Served, error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := verificationCmd(ctx, command, dir, env, output)
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, errors.New("pivot: the serve command did not start")
	}
	done := make(chan struct{})
	var left error
	go func() {
		_ = cmd.Wait()
		left = endGroup(cmd.Process.Pid)
		close(done)
	}()
	return &Served{Group: cmd.Process.Pid, Exited: done, Stop: func() error { cancel(); <-done; return left }}, nil
}

func verificationCmd(ctx context.Context, command []string, dir string, env []string, output io.Writer) *exec.Cmd {
	if output == nil {
		output = io.Discard
	}
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Dir = dir
	// Nothing of the server's own environment but PATH, and no broker secret
	// even if a caller passes one.
	cmd.Env = config.FilterEnv(gitEnv(env...))
	cmd.Stdout = output
	cmd.Stderr = output
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = time.Second
	return cmd
}

// RunVerification runs an operator-chosen argv in dir with a minimal
// environment plus env, and returns its exit code. The whole process group is
// killed when ctx ends and when the command does, whatever its exit code. An
// error means the command gave no usable result. It is not a sandbox.
func RunVerification(ctx context.Context, command []string, dir string, env []string, output io.Writer) (code int, err error) {
	cmd := verificationCmd(ctx, command, dir, env, output)
	defer func() {
		if cmd.Process == nil { // it never started
			return
		}
		if left := endGroup(cmd.Process.Pid); left != nil && err == nil {
			code, err = 0, left
		}
	}()
	err = cmd.Run()
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() < 0 {
			return 0, errors.New("pivot: verification could not complete")
		}
		return exit.ExitCode(), nil
	}
	return 0, nil
}

func (d *GitDriver) fallbackMerge(ctx context.Context, base, branch string) (string, error) {
	dir, err := os.MkdirTemp("", "seigo-merge-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	clone := filepath.Join(dir, "repo")
	source, err := filepath.Abs(d.Repository)
	if err != nil {
		return "", err
	}
	if _, err = gitRun(ctx, dir, nil, "clone", "--shared", "--no-checkout", "--", source, clone); err != nil {
		return "", errors.New("pivot: merge fallback unavailable")
	}
	if _, err = gitRun(ctx, clone, nil, "checkout", "--detach", base); err != nil {
		return "", errors.New("pivot: fallback checkout failed")
	}
	if _, err = gitRun(ctx, clone, []string{"GIT_AUTHOR_NAME=Seigo", "GIT_AUTHOR_EMAIL=seigo@example.invalid", "GIT_COMMITTER_NAME=Seigo", "GIT_COMMITTER_EMAIL=seigo@example.invalid"}, "merge", "--no-commit", "--no-ff", branch); err != nil {
		return "", ErrMergeConflict
	}
	tree, err := gitRun(ctx, clone, nil, "write-tree")
	if err != nil {
		return "", err
	}
	// Copy the merged tree back through an object-only fetch; never update refs.
	if _, err = gitRun(ctx, d.Repository, nil, "fetch", "--no-write-fetch-head", "--", clone, tree); err != nil {
		return "", fmt.Errorf("pivot: fallback object import failed")
	}
	return tree, nil
}

// Probe exposes preflight evidence, always INCONCLUSIVE about external commit:
// a clean merge or passing test cannot authorize replay of an uncertain deploy.
func (d *GitDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	w, err := d.Check(ctx)
	r := ProbeResult{Driver: d.Name(), Verdict: VerdictInconclusive, Reason: "local pivot preflight; external commit not established", DurationMS: time.Since(start).Milliseconds()}
	if err != nil {
		r.Reason = "pivot preflight failed"
		return r
	}
	r.Evidence = map[string]any{"witness": w, "ready": w.ExitCode == 0}
	return r
}
