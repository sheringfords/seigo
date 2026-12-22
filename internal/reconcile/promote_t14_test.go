package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/gitfence"
)

func setupGoGitRepo(t *testing.T) (repo string, baseSHA string) {
	t.Helper()
	repo = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(gitEnv(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	writeFile := func(rel, content string) {
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("go.mod", "module example.invalid/t14\n\ngo 1.22\n")
	writeFile("calc/calc.go", "package calc\n\nfunc Discount(cents int) int { return cents / 10 }\nfunc Allowed(x int) int { return x }\nfunc Sneaky(x int) int { return x }\n")
	writeFile("calc/calc_test.go", "package calc\n\nimport \"testing\"\n\nfunc TestDiscount(t *testing.T) {\n\tif got := Discount(1000); got != 100 {\n\t\tt.Fatalf(\"want 100, got %d\", got)\n\t}\n}\n")
	run("add", ".")
	run("commit", "-m", "base")
	baseSHA = run("rev-parse", "refs/heads/main")
	return repo, baseSHA
}

// T14: Clean-text-merge semantic conflict + negative control, steward-only CAS
// promotion, witness substitution rejection, moved-base rejection, undeclared
// write rejection, and crash-after-update-ref recovery.
func TestStage3_T14_SemanticConflictStewardCASAndCrashRecovery(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not installed")
	}
	ctx := context.Background()
	repo, baseSHA := setupGoGitRepo(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	gitDo := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(gitEnv(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.invalid",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.invalid",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	// Create Branch A (green in isolation): changes Discount from 10% to 20% and updates TestDiscount.
	gitDo("checkout", "-b", "branch-a", baseSHA)
	_ = os.WriteFile(filepath.Join(repo, "calc/calc.go"), []byte("package calc\n\nfunc Discount(cents int) int { return cents / 5 }\nfunc Allowed(x int) int { return x }\nfunc Sneaky(x int) int { return x }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "calc/calc_test.go"), []byte("package calc\n\nimport \"testing\"\n\nfunc TestDiscount(t *testing.T) {\n\tif got := Discount(1000); got != 200 {\n\t\tt.Fatalf(\"want 200, got %d\", got)\n\t}\n}\n"), 0o644)
	gitDo("add", ".")
	gitDo("commit", "-m", "branch-a: change discount to 20%")
	branchASHA := gitDo("rev-parse", "HEAD")

	// Create Branch B (green in isolation on base): adds checkout.go expecting old 10% Discount contract.
	gitDo("checkout", "-b", "branch-b", baseSHA)
	_ = os.WriteFile(filepath.Join(repo, "calc/checkout.go"), []byte("package calc\n\nfunc FinalPrice(cents int) int { return cents - Discount(cents) }\n"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "calc/checkout_test.go"), []byte("package calc\n\nimport \"testing\"\n\nfunc TestFinalPrice(t *testing.T) {\n\tif got := FinalPrice(1000); got != 900 {\n\t\tt.Fatalf(\"want 900, got %d\", got)\n\t}\n}\n"), 0o644)
	gitDo("add", ".")
	gitDo("commit", "-m", "branch-b: add checkout expecting 10% discount")
	branchBSHA := gitDo("rev-parse", "HEAD")

	// Create Branch C (undeclared write): modifies Sneaky when only Allowed will be declared.
	gitDo("checkout", "-b", "branch-c", baseSHA)
	_ = os.WriteFile(filepath.Join(repo, "calc/calc.go"), []byte("package calc\n\nfunc Discount(cents int) int { return cents / 10 }\nfunc Allowed(x int) int { return x + 1 }\nfunc Sneaky(x int) int { return x + 99 }\n"), 0o644)
	gitDo("add", ".")
	gitDo("commit", "-m", "branch-c: touch Sneaky undeclared")
	branchCSHA := gitDo("rev-parse", "HEAD")

	gitDo("checkout", "main")
	testCmd := []string{"go", "test", "./..."}
	declCalc, err := gitfence.Parse("repo:t14/pkg:calc")
	if err != nil {
		t.Fatal(err)
	}
	decl := []gitfence.Scope{declCalc}

	// Agents bind read intents to the authoritative state at the base they start from.
	atBase := ScopeStateAt(ctx, repo, "t14", baseSHA)
	stateOf := func(resolve func(gitfence.Scope) (gitfence.IntentState, error), raw string) gitfence.IntentState {
		t.Helper()
		sc, err := gitfence.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		st, err := resolve(sc)
		if err != nil || !st.Exists || st.ContentHash == "" {
			t.Fatalf("resolve %s: %+v err=%v", raw, st, err)
		}
		return st
	}
	allowedAtBase := stateOf(atBase, "repo:t14/pkg:calc/sym:Allowed") // bare symbol: package-wide lookup
	discountAtBase := stateOf(atBase, "repo:t14/pkg:calc/file:calc.go/sym:Discount")
	_ = stateOf(atBase, "repo:t14/pkg:calc/file:calc.go") // file -> blob id
	_ = stateOf(atBase, "repo:t14/pkg:calc")              // package -> tree id
	missing, _ := gitfence.Parse("repo:t14/pkg:calc/sym:Missing")
	if st, err := atBase(missing); err != nil || st.Exists {
		t.Fatalf("missing symbol must resolve as absent, got %+v err=%v", st, err)
	}

	// Negative control for the semantic conflict: Branch B really is green in
	// isolation on the original base, so only the combined tree can catch it.
	drvBIso := &GitDriver{
		Repository: repo, BaseRef: "refs/heads/main", BaseSHA: baseSHA, Branch: branchBSHA,
		Command: testCmd, SigningKey: priv, AuthorityIncarnation: 2, Timeout: 30 * time.Second,
	}
	if w, err := drvBIso.Check(ctx); err != nil || !w.VerificationRan || w.ExitCode != 0 {
		t.Fatalf("negative control: Branch B must pass in isolation on base, got %+v err=%v", w, err)
	}

	// 1. Build signed witness for Branch A against baseSHA.
	drvA := &GitDriver{
		Repository:           repo,
		BaseRef:              "refs/heads/main",
		BaseSHA:              baseSHA,
		Branch:               branchASHA,
		Command:              testCmd,
		SigningKey:           priv,
		AuthorityIncarnation: 2,
		Timeout:              30 * time.Second,
	}
	witnessA, err := drvA.Check(ctx)
	if err != nil || !witnessA.VerificationRan || witnessA.ExitCode != 0 {
		t.Fatalf("expected Branch A witness to pass: witness=%+v err=%v", witnessA, err)
	}

	// 2. Non-steward promotion MUST be rejected with ErrStewardOnly.
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "agent-1", IsSteward: false, Witness: witnessA, TrustedKey: pub, ExpectedCommand: testCmd,
	}); !errors.Is(err, ErrStewardOnly) {
		t.Fatalf("expected ErrStewardOnly, got %v", err)
	}

	// 3. Witness substitution (wrong ExpectedCommand) MUST be rejected with ErrWitnessSubstitution.
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessA, TrustedKey: pub, ExpectedCommand: []string{"go", "test", "-race", "./..."},
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); !errors.Is(err, ErrWitnessSubstitution) {
		t.Fatalf("expected ErrWitnessSubstitution on command mismatch, got %v", err)
	}

	// 4. Stale AuthorityIncarnation MUST be rejected with ErrWitnessStaleAuth.
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessA, TrustedKey: pub, ExpectedCommand: testCmd, MinAuthorityIncarnation: 3,
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); !errors.Is(err, ErrWitnessStaleAuth) {
		t.Fatalf("expected ErrWitnessStaleAuth, got %v", err)
	}

	// 5. Undeclared dependency write on Branch C MUST be rejected with ErrUndeclaredWrite
	// while leaving branch-c untouched.
	drvC := &GitDriver{
		Repository: repo, BaseRef: "refs/heads/main", BaseSHA: baseSHA, Branch: branchCSHA,
		Command: testCmd, SigningKey: priv, AuthorityIncarnation: 2, Timeout: 30 * time.Second,
	}
	witnessC, err := drvC.Check(ctx)
	if err != nil || witnessC.ExitCode != 0 {
		t.Fatalf("branch-c witness failed: %+v err=%v", witnessC, err)
	}
	declAllowed, _ := gitfence.Parse("repo:t14/pkg:calc/file:calc.go/sym:Allowed")
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, RepoName: "t14", TargetRef: "refs/heads/main", Branch: branchCSHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessC, TrustedKey: pub, ExpectedCommand: testCmd,
		DeclaredWriteScopes: []gitfence.Scope{declAllowed},
	}); !errors.Is(err, gitfence.ErrUndeclaredWrite) {
		t.Fatalf("expected ErrUndeclaredWrite for branch-c touching Sneaky, got %v", err)
	}
	if got := gitDo("rev-parse", "refs/heads/branch-c"); got != branchCSHA {
		t.Fatalf("rejected candidate branch-c was mutated: %s != %s", got, branchCSHA)
	}

	// 5b. A valid, signed witness for a different candidate MUST NOT be reusable:
	// Branch C's passing witness presented for Branch A is a substitution.
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessC, TrustedKey: pub, ExpectedCommand: testCmd,
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); !errors.Is(err, ErrWitnessSubstitution) {
		t.Fatalf("expected ErrWitnessSubstitution for cross-candidate witness reuse, got %v", err)
	}
	// 5c. A witness signed by an untrusted key MUST be rejected.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessA, TrustedKey: otherPub, ExpectedCommand: testCmd,
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); err == nil {
		t.Fatal("expected rejection for witness under untrusted key")
	}
	// 5d. Omitting declared write scopes fails closed.
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessA, TrustedKey: pub, ExpectedCommand: testCmd,
	}); !errors.Is(err, ErrNoDeclaredScopes) {
		t.Fatalf("expected ErrNoDeclaredScopes, got %v", err)
	}
	if got := gitDo("rev-parse", "refs/heads/main"); got != baseSHA {
		t.Fatalf("main moved during rejected promotions: %s != %s", got, baseSHA)
	}

	// 6. Steward promotes Branch A onto refs/heads/main AND simulates a crash after
	// CAS git update-ref before receipt persistence!
	resA, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchASHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessA, TrustedKey: pub, ExpectedCommand: testCmd,
		MinAuthorityIncarnation: 2, RepoName: "t14", DeclaredWriteScopes: decl,
		// Fresh read dependency (Allowed is unchanged on main) does not block.
		ReadIntents: []gitfence.IntentSpec{{Scope: "repo:t14/pkg:calc/sym:Allowed", Mode: gitfence.ModeRead, ContentHash: allowedAtBase.ContentHash}},
		PersistReceipt: func(context.Context, PromotionResult) error {
			return errors.New("simulated crash before receipt persist")
		},
	})
	if !errors.Is(err, ErrReceiptPersistFailed) || resA == nil || !resA.Committed {
		t.Fatalf("expected ErrReceiptPersistFailed with Committed=true, got res=%+v err=%v", resA, err)
	}
	// RecoverPromotion inspects authoritative ref history and reconciles cleanly without force-reset.
	rec, err := RecoverPromotion(ctx, repo, "refs/heads/main", resA.MergedTreeSHA, branchASHA)
	if err != nil || !rec.AlreadyCommitted || rec.MatchedCommitSHA != resA.PromotedCommit {
		t.Fatalf("expected RecoverPromotion to reconcile committed ref, got %+v err=%v", rec, err)
	}
	mainAfterA := resA.PromotedCommit
	if rec, err := RecoverPromotion(ctx, repo, "refs/heads/main", resA.MergedTreeSHA, branchCSHA); err != nil || rec.AlreadyCommitted {
		t.Fatalf("RecoverPromotion must not match a candidate that was never promoted, got %+v err=%v", rec, err)
	}

	// 7. Moved-base race: attempting to promote Branch C with its old witness (signed for baseSHA)
	// MUST fail with ErrBaseDrift now that main moved to mainAfterA!
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchCSHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessC, TrustedKey: pub, ExpectedCommand: testCmd,
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); !errors.Is(err, ErrBaseDrift) {
		t.Fatalf("expected ErrBaseDrift after main moved, got %v", err)
	}

	// 8. NEGATIVE CONTROL + SEMANTIC CONFLICT CATCH:
	// Textual git merge-tree between mainAfterA (Branch A) and Branch B succeeds cleanly!
	mergedTreeAB, mergeErr := gitRun(ctx, repo, nil, "merge-tree", "--write-tree", mainAfterA, branchBSHA)
	if mergeErr != nil {
		t.Fatalf("negative control failed: expected clean textual merge-tree between Branch A and Branch B, got %v", mergeErr)
	}
	if !gitOID.MatchString(strings.Split(mergedTreeAB, "\n")[0]) {
		t.Fatalf("negative control returned invalid tree: %q", mergedTreeAB)
	}

	// Yet Seigo's combined-tree build/test witness runs `go test ./...` on the merged tree
	// and catches the broken contract (FinalPrice expected 900, got 800)!
	drvB := &GitDriver{
		Repository: repo, BaseRef: "refs/heads/main", BaseSHA: mainAfterA, Branch: branchBSHA,
		Command: testCmd, SigningKey: priv, AuthorityIncarnation: 2, Timeout: 30 * time.Second,
	}
	witnessB, err := drvB.Check(ctx)
	if err != nil {
		t.Fatalf("branch-b witness check errored unexpectedly: %v", err)
	}
	if !witnessB.VerificationRan || witnessB.ExitCode == 0 {
		t.Fatalf("expected combined-tree witness to catch semantic conflict (ExitCode != 0), got %+v", witnessB)
	}

	// Early warning: Branch B was planned against Discount at base. Declaring that
	// read dependency makes promotion fail closed as stale before any merge work,
	// because Branch A changed Discount on main since.
	if discountNow := stateOf(ScopeStateAt(ctx, repo, "t14", mainAfterA), "repo:t14/pkg:calc/file:calc.go/sym:Discount"); discountNow.ContentHash == discountAtBase.ContentHash {
		t.Fatal("Discount hash must change after Branch A promotion")
	}
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchBSHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessB, TrustedKey: pub, ExpectedCommand: testCmd,
		RepoName: "t14", DeclaredWriteScopes: decl,
		ReadIntents: []gitfence.IntentSpec{{Scope: "repo:t14/pkg:calc/file:calc.go/sym:Discount", Mode: gitfence.ModeRead, ContentHash: discountAtBase.ContentHash}},
	}); !errors.Is(err, gitfence.ErrStaleIntent) {
		t.Fatalf("expected ErrStaleIntent for stale Discount read dependency, got %v", err)
	}

	// Steward Promote rejects Branch B with ErrWitnessFailed, leaves main at mainAfterA,
	// and preserves isolated branch-b untouched!
	if _, err := Promote(ctx, PromoteRequest{
		Repository: repo, TargetRef: "refs/heads/main", Branch: branchBSHA,
		StewardID: "steward-1", IsSteward: true, Witness: witnessB, TrustedKey: pub, ExpectedCommand: testCmd,
		RepoName: "t14", DeclaredWriteScopes: decl,
	}); !errors.Is(err, ErrWitnessFailed) {
		t.Fatalf("expected ErrWitnessFailed on semantic conflict, got %v", err)
	}
	if got := gitDo("rev-parse", "refs/heads/main"); got != mainAfterA {
		t.Fatalf("main moved despite failed witness: %s != %s", got, mainAfterA)
	}
	if got := gitDo("rev-parse", "refs/heads/branch-b"); got != branchBSHA {
		t.Fatalf("isolated candidate branch-b was mutated: %s != %s", got, branchBSHA)
	}
}
