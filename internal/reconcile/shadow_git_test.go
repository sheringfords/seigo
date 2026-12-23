package reconcile

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/gitfence"
)

func shadowGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// An unreadable blob must not look like an absent file.
func TestUnreadableBlobFailsTheScopeCheck(t *testing.T) {
	repo := t.TempDir()
	shadowGit(t, repo, "init", "-q", "-b", "main")
	commit := func(src string) string {
		if err := os.WriteFile(filepath.Join(repo, "a.go"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		shadowGit(t, repo, "add", ".")
		shadowGit(t, repo, "commit", "-qm", "x")
		return shadowGit(t, repo, "rev-parse", "HEAD")
	}
	base := commit("package a\n\nfunc F() int { return 1 }\n")
	next := commit("package a\n\nfunc F() int { return 2 }\n")
	scope, err := gitfence.Parse("repo:app")
	if err != nil {
		t.Fatal(err)
	}
	check := func() error {
		return CheckScopes(context.Background(), repo, "app", base, next, []gitfence.Scope{scope})
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{base, next} {
		oid := shadowGit(t, repo, "rev-parse", c+":a.go")
		file := filepath.Join(repo, ".git", "objects", oid[:2], oid[2:])
		if err := os.Rename(file, file+".gone"); err != nil {
			t.Fatal(err)
		}
		if check() == nil {
			t.Errorf("accepted a change with the blob of %s missing", c)
		}
		if err := os.Rename(file+".gone", file); err != nil {
			t.Fatal(err)
		}
	}
}

// The verify command sees none of the server's environment.
func TestVerificationEnvironmentIsClean(t *testing.T) {
	t.Setenv("SEIGO_OPERATOR_TOKEN", "leak-1")
	t.Setenv("SOME_PRODUCTION_DSN", "leak-2")
	config.RegisterBrokerSecretEnv("SHADOW_ENV_TEST_KEY")
	var out bytes.Buffer
	code, err := RunVerification(context.Background(), []string{"env"}, t.TempDir(),
		[]string{"SEIGO_SHADOW_DATABASE=copy", "SHADOW_ENV_TEST_KEY=leak-3", "SEIGO_DSN=leak-4"}, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "SEIGO_SHADOW_DATABASE=copy") || strings.Contains(out.String(), "leak") {
		t.Fatalf("exit %d, %v:\n%s", code, err, out.String())
	}
}

// A change of the file mode alone has no symbol, but it is a change.
func TestModeChangeReportsTheFile(t *testing.T) {
	repo := t.TempDir()
	shadowGit(t, repo, "init", "-q", "-b", "main")
	for name, src := range map[string]string{"a.go": "package a\n\nfunc F() int { return 1 }\n", "run.sh": "true\n"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	shadowGit(t, repo, "add", ".")
	shadowGit(t, repo, "commit", "-qm", "x")
	base := shadowGit(t, repo, "rev-parse", "HEAD")
	next := func(file string, edit bool) string {
		shadowGit(t, repo, "reset", "-q", "--hard", base)
		if edit {
			if err := os.WriteFile(filepath.Join(repo, file), []byte("package a\n\nfunc F() int { return 2 }\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			shadowGit(t, repo, "add", ".")
		}
		shadowGit(t, repo, "update-index", "--chmod=+x", file)
		shadowGit(t, repo, "commit", "-qm", "mode")
		return shadowGit(t, repo, "rev-parse", "HEAD")
	}
	for _, c := range []struct {
		file string
		edit bool
	}{{"a.go", false}, {"a.go", true}, {"run.sh", false}} {
		sha := next(c.file, c.edit)
		for scope, ok := range map[string]bool{"repo:app/pkg:root/file:" + c.file: true, "repo:app/pkg:root/sym:F": false, "repo:app/pkg:other": false} {
			sc, err := gitfence.Parse(scope)
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckScopes(context.Background(), repo, "app", base, sha, []gitfence.Scope{sc}); (err == nil) != ok {
				t.Errorf("%+v declared as %s: %v", c, scope, err)
			}
		}
	}
}

// A submodule may be called x.go. It has no source to read.
func TestSubmoduleNamedLikeGoFile(t *testing.T) {
	repo := t.TempDir()
	shadowGit(t, repo, "init", "-q", "-b", "main")
	shadowGit(t, repo, "commit", "-q", "--allow-empty", "-m", "x")
	commit := func(args ...string) string {
		shadowGit(t, repo, args...)
		shadowGit(t, repo, "commit", "-qm", "x")
		return shadowGit(t, repo, "rev-parse", "HEAD")
	}
	base := shadowGit(t, repo, "rev-parse", "HEAD")
	link := func(oid string) []string {
		return []string{"update-index", "--add", "--cacheinfo", "160000," + oid + ",x.go"}
	}
	blob := filepath.Join(t.TempDir(), "blob")
	if err := os.WriteFile(blob, []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added := commit(link(strings.Repeat("1", 40))...)
	moved := commit(link(strings.Repeat("2", 40))...)
	file := commit("update-index", "--cacheinfo", "100644,"+shadowGit(t, repo, "hash-object", "-w", blob)+",x.go")
	for name, d := range map[string][2]string{"added": {base, added}, "moved": {added, moved}, "to a file": {moved, file}, "from a file": {file, moved}, "deleted": {moved, base}} {
		for scope, ok := range map[string]bool{"repo:app/pkg:root/file:x.go": true, "repo:app/pkg:other": false} {
			sc, err := gitfence.Parse(scope)
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckScopes(context.Background(), repo, "app", d[0], d[1], []gitfence.Scope{sc}); (err == nil) != ok {
				t.Errorf("%s declared as %s: %v", name, scope, err)
			}
		}
	}
}
