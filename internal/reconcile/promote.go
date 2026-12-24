package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/gitfence"
)

var (
	ErrStewardOnly          = errors.New("pivot: ref promotion requires steward authority")
	ErrWitnessSubstitution  = errors.New("pivot: build/test witness does not match candidate tree or command")
	ErrWitnessFailed        = errors.New("pivot: build/test witness did not pass")
	ErrWitnessStaleAuth     = errors.New("pivot: build/test witness authority_incarnation is stale")
	ErrReceiptPersistFailed = errors.New("pivot: ref promoted atomically, but promotion receipt persistence failed; run RecoverPromotion")
	ErrNoDeclaredScopes     = errors.New("pivot: promotion requires declared write scopes")
)

// CommandDigest computes the canonical SHA-256 hex digest of an argv command slice.
func CommandDigest(command []string) (string, error) {
	if command == nil {
		command = []string{}
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyForPromotion strictly validates a BuildTestWitness against a pinned
// signing key, expected merged tree SHA, expected base SHA, expected command
// digest, and minimum authority incarnation.
func (w BuildTestWitness) VerifyForPromotion(public ed25519.PublicKey, expectedTreeSHA, expectedBaseSHA, expectedCmdHash string, minAuthorityIncarnation uint64) error {
	if err := w.Verify(public); err != nil {
		return err
	}
	if !w.VerificationRan || w.ExitCode != 0 {
		return ErrWitnessFailed
	}
	if w.BaseSHA != expectedBaseSHA {
		return ErrBaseDrift
	}
	if w.MergedTreeSHA != expectedTreeSHA || w.CommandHash != expectedCmdHash {
		return ErrWitnessSubstitution
	}
	if minAuthorityIncarnation > 0 && w.AuthorityIncarnation < minAuthorityIncarnation {
		return ErrWitnessStaleAuth
	}
	return nil
}

// PromoteRequest describes a steward-only CAS promotion of a verified candidate
// branch onto TargetRef. Candidate branches/worktrees are NEVER reset on rejection.
type PromoteRequest struct {
	Repository              string
	RepoName                string // logical repo name for AST scope checks (e.g. "app")
	TargetRef               string // e.g. "refs/heads/main"
	Branch                  string // candidate branch/commit SHA
	StewardID               string
	IsSteward               bool
	Witness                 *BuildTestWitness
	TrustedKey              ed25519.PublicKey
	ExpectedCommand         []string
	MinAuthorityIncarnation uint64
	// DeclaredWriteScopes is required: every scope the candidate touches must be
	// covered by one of these. Declare repo:<r> explicitly for a repo-wide change.
	DeclaredWriteScopes []gitfence.Scope
	// ReadIntents optionally lists the read dependencies the candidate was built
	// against, each bound to the ContentHash ScopeStateAt reported when the agent
	// acquired it. A dependency changed on TargetRef since then fails closed with
	// gitfence.ErrStaleIntent: the candidate must refresh, even if it merges.
	ReadIntents   []gitfence.IntentSpec
	CommitMessage string
	// PersistReceipt optionally persists the promotion receipt after CAS update-ref.
	// If it returns an error, Promote returns (result, ErrReceiptPersistFailed) with
	// result.Committed == true so callers can reconcile via RecoverPromotion.
	PersistReceipt func(ctx context.Context, res PromotionResult) error
	// BeforeUpdate, when set, receives the commit that is about to become the
	// ref's value. If it fails, the ref does not move. A caller that stores the
	// commit durably can recover with CommitLanded.
	BeforeUpdate func(ctx context.Context, commit string) error
}

// PromotionResult records the outcome of a steward CAS promotion.
type PromotionResult struct {
	TargetRef      string            `json:"target_ref"`
	BaseSHA        string            `json:"base_sha"`
	BranchSHA      string            `json:"branch_sha"`
	MergedTreeSHA  string            `json:"merged_tree_sha"`
	PromotedCommit string            `json:"promoted_commit"`
	StewardID      string            `json:"steward_id"`
	Committed      bool              `json:"committed"`
	Witness        *BuildTestWitness `json:"witness"`
	PromotedAt     string            `json:"promoted_at"`
}

// RecoveryResult summarizes authoritative ref-history inspection after a crash
// between CAS git update-ref and receipt persistence.
type RecoveryResult struct {
	TargetRef        string
	CurrentHeadSHA   string
	CurrentTreeSHA   string
	AlreadyCommitted bool
	MatchedCommitSHA string
}

// Promote performs steward-only combined-tree validation, AST declared-scope
// enforcement, and atomic CAS ref promotion (git update-ref <ref> <new> <old>).
func Promote(ctx context.Context, req PromoteRequest) (*PromotionResult, error) {
	if !req.IsSteward || strings.TrimSpace(req.StewardID) == "" {
		return nil, ErrStewardOnly
	}
	if req.Witness == nil || len(req.TrustedKey) != ed25519.PublicKeySize || req.TargetRef == "" || req.Branch == "" {
		return nil, errors.New("pivot: witness, trusted key, target ref, and branch required")
	}
	if len(req.DeclaredWriteScopes) == 0 {
		return nil, ErrNoDeclaredScopes
	}
	expectedCmdHash, err := CommandDigest(req.ExpectedCommand)
	if err != nil {
		return nil, err
	}

	// 1. Resolve current target base ref and candidate commit.
	currentBase, err := resolveCommit(ctx, req.Repository, req.TargetRef)
	if err != nil {
		return nil, err
	}
	if currentBase != req.Witness.BaseSHA {
		return nil, ErrBaseDrift
	}
	branchSHA, err := resolveCommit(ctx, req.Repository, req.Branch)
	if err != nil {
		return nil, err
	}
	if branchSHA != req.Witness.BranchSHA {
		return nil, ErrWitnessSubstitution
	}
	repoName := req.RepoName
	if repoName == "" {
		repoName = "repo"
	}
	// Early warning: reject stale read dependencies before any merge work.
	if err := gitfence.CheckIntentFreshness(req.ReadIntents, ScopeStateAt(ctx, req.Repository, repoName, currentBase)); err != nil {
		return nil, err
	}

	// 2. Recompute merged tree headlessly to reject any witness tree substitution.
	mergedTree, err := MergeTree(ctx, req.Repository, currentBase, branchSHA)
	if err != nil {
		return nil, err
	}

	// 3. Strictly verify witness signature, passing exit code, tree SHA, base SHA, command digest, and authority incarnation.
	if err := req.Witness.VerifyForPromotion(req.TrustedKey, mergedTree, currentBase, expectedCmdHash, req.MinAuthorityIncarnation); err != nil {
		return nil, err
	}

	// 4. Enforce declared write scopes against the actual AST diff between the
	// base and the merged tree: exactly what would land, without the base's own
	// newer commits that the candidate does not have.
	touched, err := diffBranchScopes(ctx, req.Repository, repoName, currentBase, mergedTree)
	if err != nil {
		return nil, err
	}
	if err := gitfence.CheckDeclaredScopes(req.DeclaredWriteScopes, touched); err != nil {
		return nil, err
	}

	// 5. Create merge commit object pointing to mergedTree with parents (currentBase, branchSHA).
	msg := strings.TrimSpace(req.CommitMessage)
	if msg == "" {
		msg = fmt.Sprintf("seigo steward promotion of %s by %s", branchSHA[:12], req.StewardID)
	}
	commitEnv := []string{
		"GIT_AUTHOR_NAME=Seigo Steward",
		"GIT_AUTHOR_EMAIL=steward@seigo.invalid",
		"GIT_COMMITTER_NAME=Seigo Steward",
		"GIT_COMMITTER_EMAIL=steward@seigo.invalid",
	}
	newCommit, err := gitRun(ctx, req.Repository, commitEnv, "commit-tree", mergedTree, "-p", currentBase, "-p", branchSHA, "-m", msg)
	if err != nil || !gitOID.MatchString(newCommit) {
		return nil, fmt.Errorf("pivot: commit-tree failed: %w", err)
	}

	if req.BeforeUpdate != nil {
		if err := req.BeforeUpdate(ctx, newCommit); err != nil {
			return nil, fmt.Errorf("pivot: promotion not started: %w", err)
		}
	}

	// 6. Atomic CAS ref promotion: fails closed if TargetRef moved concurrently.
	// Never resets or mutates the candidate branch/worktree.
	if _, err := gitRun(ctx, req.Repository, nil, "update-ref", req.TargetRef, newCommit, currentBase); err != nil {
		if now, rErr := resolveCommit(ctx, req.Repository, req.TargetRef); rErr == nil && now != currentBase {
			return nil, ErrBaseDrift
		}
		return nil, fmt.Errorf("pivot: update-ref failed: %w", err)
	}

	res := &PromotionResult{
		TargetRef:      req.TargetRef,
		BaseSHA:        currentBase,
		BranchSHA:      branchSHA,
		MergedTreeSHA:  mergedTree,
		PromotedCommit: newCommit,
		StewardID:      req.StewardID,
		Committed:      true,
		Witness:        req.Witness,
		PromotedAt:     time.Now().UTC().Format(time.RFC3339Nano),
	}
	if req.PersistReceipt != nil {
		if err := req.PersistReceipt(ctx, *res); err != nil {
			return res, fmt.Errorf("%w: %v", ErrReceiptPersistFailed, err)
		}
	}
	return res, nil
}

// RecoverPromotion inspects authoritative Git ref history after a crash between
// CAS git update-ref and receipt persistence, reconciling cleanly without ever
// force-resetting any ref or branch.
func RecoverPromotion(ctx context.Context, repo, targetRef, expectedTreeSHA, expectedBranchSHA string) (*RecoveryResult, error) {
	headSHA, err := resolveCommit(ctx, repo, targetRef)
	if err != nil {
		return nil, err
	}
	headTree, err := gitRun(ctx, repo, nil, "rev-parse", "--verify", headSHA+"^{tree}")
	if err != nil {
		return nil, err
	}
	out := &RecoveryResult{
		TargetRef:      targetRef,
		CurrentHeadSHA: headSHA,
		CurrentTreeSHA: headTree,
	}
	// A steward promotion always creates a commit whose second parent is the
	// candidate and whose tree is the witnessed merged tree. Require both, so a
	// coincidental tree match or an unrelated merge of the same branch is not
	// mistaken for this promotion. Walk recent history in case another steward
	// promoted on top.
	revList, err := gitRun(ctx, repo, nil, "rev-list", "--parents", "-n", "256", headSHA)
	if err != nil {
		return nil, fmt.Errorf("pivot: rev-list: %w", err)
	}
	for _, line := range strings.Split(revList, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !slices.Contains(fields[1:], expectedBranchSHA) {
			continue
		}
		cid := fields[0]
		t, tErr := gitRun(ctx, repo, nil, "rev-parse", "--verify", cid+"^{tree}")
		if tErr != nil {
			return nil, tErr
		}
		if t == expectedTreeSHA {
			out.AlreadyCommitted = true
			out.MatchedCommitSHA = cid
			return out, nil
		}
	}
	return out, nil
}

// CommitLanded reports whether targetRef contains exactly commit, and fails
// unless that commit is a promotion of branch onto base with the given tree and
// message. Unlike RecoverPromotion it never accepts a merge that looks alike.
func CommitLanded(ctx context.Context, repo, targetRef, commit, base, branch, tree, message string) (bool, error) {
	for _, oid := range []string{commit, base, branch, tree} {
		if !gitOID.MatchString(oid) {
			return false, errors.New("pivot: full object IDs required")
		}
	}
	got, err := gitRun(ctx, repo, nil, "show", "-s", "--no-show-signature", "--format=%T %P%n%B", commit)
	if err != nil {
		return false, fmt.Errorf("pivot: cannot read the recorded commit: %w", err)
	}
	if got != tree+" "+base+" "+branch+"\n"+strings.TrimSpace(message) {
		return false, errors.New("pivot: the recorded commit is not this promotion")
	}
	head, err := resolveCommit(ctx, repo, targetRef)
	if err != nil {
		return false, err
	}
	if _, err := gitRun(ctx, repo, nil, "merge-base", "--is-ancestor", commit, head); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return false, nil
		}
		return false, fmt.Errorf("pivot: cannot inspect the recorded commit: %w", err)
	}
	return true, nil
}

func diffBranchScopes(ctx context.Context, repo, repoName, baseSHA, branchSHA string) ([]gitfence.Scope, error) {
	// --no-renames: a rename must report both the deleted and the added path,
	// otherwise the deleted file's symbols escape the declared-scope check.
	// -z keeps unusual paths unquoted.
	namesOut, err := gitRun(ctx, repo, nil, "diff", "--no-renames", "--raw", "--ignore-submodules=none", "--abbrev=40", "-z", baseSHA, branchSHA)
	if err != nil {
		return nil, fmt.Errorf("pivot: diff --raw: %w", err)
	}
	if namesOut == "" {
		return nil, nil
	}
	var all []gitfence.Scope
	fields := strings.Split(strings.TrimSuffix(namesOut, "\x00"), "\x00")
	if len(fields)%2 != 0 {
		return nil, errors.New("pivot: unexpected diff output")
	}
	for i := 0; i < len(fields); i += 2 {
		// ":<old mode> <new mode> <old ID> <new ID> <status>", then the path.
		meta, relPath := strings.Fields(fields[i]), fields[i+1]
		if len(meta) != 5 {
			return nil, errors.New("pivot: unexpected diff output")
		}
		oldMode, newMode, status := strings.TrimPrefix(meta[0], ":"), meta[1], meta[4]
		const gitlink = "160000" // a submodule has a commit, not a source file
		dir := path.Dir(relPath)
		if dir == "." {
			dir = "root"
		}
		fileBase := path.Base(relPath)
		wholeFile := true // unless Go symbols account for the entire change
		if strings.HasSuffix(fileBase, ".go") && oldMode != gitlink && newMode != gitlink {
			// Only a side that the diff says is absent may be empty.
			var beforeSrc, afterSrc []byte
			if status != "A" {
				if beforeSrc, err = gitRunRaw(ctx, repo, "cat-file", "blob", baseSHA+":"+relPath); err != nil {
					return nil, fmt.Errorf("pivot: read %s at the base: %w", relPath, err)
				}
			}
			if status != "D" {
				if afterSrc, err = gitRunRaw(ctx, repo, "cat-file", "blob", branchSHA+":"+relPath); err != nil {
					return nil, fmt.Errorf("pivot: read %s in the change: %w", relPath, err)
				}
			}
			sd, err := gitfence.DiffGoSymbols(repoName, dir, fileBase, beforeSrc, afterSrc)
			if err != nil {
				return nil, err
			}
			all = append(all, sd.ModifiedScopes...)
			wholeFile = oldMode != newMode || len(sd.ModifiedScopes) == 0
		}
		if wholeFile {
			sc, err := gitfence.Parse(fmt.Sprintf("repo:%s/pkg:%s/file:%s", repoName, dir, fileBase))
			if err != nil {
				sc, err = gitfence.Parse(fmt.Sprintf("repo:%s/pkg:%s", repoName, dir))
				if err != nil {
					return nil, err
				}
			}
			all = append(all, sc)
		}
	}
	return all, nil
}

// ScopeStateAt resolves the authoritative state of a gitfence scope at commit:
// a package's tree ID, a file's blob ID, or a Go symbol's AST content hash (the
// same hash DiffGoSymbols compares). Agents bind read intents to these values;
// Promote re-resolves them at the current target base. Package "root" is the
// repository root, matching diffBranchScopes.
func ScopeStateAt(ctx context.Context, repo, repoName, commit string) func(gitfence.Scope) (gitfence.IntentState, error) {
	return func(sc gitfence.Scope) (gitfence.IntentState, error) {
		r, pkg, file, sym := sc.Segments()
		if r != repoName {
			return gitfence.IntentState{}, fmt.Errorf("pivot: scope %s is not in repo %s", sc, repoName)
		}
		dir := pkg
		if dir == "root" {
			dir = ""
		}
		objectID := func(rel string) gitfence.IntentState {
			spec := commit + "^{tree}"
			if rel != "" {
				spec = commit + ":" + rel
			}
			id, err := gitRun(ctx, repo, nil, "rev-parse", "--verify", "--quiet", spec)
			if err != nil || !gitOID.MatchString(id) {
				return gitfence.IntentState{}
			}
			return gitfence.IntentState{ContentHash: id, Exists: true}
		}
		switch {
		case pkg == "":
			return objectID(""), nil
		case file == "" && sym == "":
			return objectID(dir), nil
		case sym == "":
			return objectID(path.Join(dir, file)), nil
		}
		var files []string
		if file != "" {
			files = []string{path.Join(dir, file)}
		} else {
			args := []string{"ls-tree", "--name-only", "-z", commit}
			if dir != "" {
				args = append(args, "--", dir+"/")
			}
			out, err := gitRun(ctx, repo, nil, args...)
			if err != nil {
				return gitfence.IntentState{}, fmt.Errorf("pivot: ls-tree: %w", err)
			}
			for _, f := range strings.Split(out, "\x00") {
				if strings.HasSuffix(f, ".go") {
					files = append(files, f)
				}
			}
		}
		for _, f := range files {
			if !objectID(f).Exists {
				continue // file absent at commit
			}
			src, err := gitRunRaw(ctx, repo, "cat-file", "blob", commit+":"+f)
			if err != nil {
				return gitfence.IntentState{}, fmt.Errorf("pivot: read %s: %w", f, err)
			}
			a, err := gitfence.ExtractGoSymbols(repoName, pkg, path.Base(f), src)
			if err != nil {
				return gitfence.IntentState{}, err
			}
			if info, ok := a.Symbols[sym]; ok {
				return gitfence.IntentState{ContentHash: info.ContentHash, Exists: true}, nil
			}
		}
		return gitfence.IntentState{}, nil
	}
}

func gitRunRaw(ctx context.Context, repo string, args ...string) ([]byte, error) {
	out, err := gitRun(ctx, repo, nil, args...)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}
