// Package statedir finds the directory in which Seigo keeps its state. It asks
// git, so it is not part of internal/config, which runs no programs.
package statedir

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// Resolution describes the resolved Seigo state directory and how it was selected.
type Resolution struct {
	Dir    string
	Source string // "flag:--state", "env:SEIGO_STATE_DIR", "git-common-dir", or "local:.seigo"
}

// Resolve determines the shared Seigo state directory:
//  1. Explicit --state flag value (if non-empty)
//  2. SEIGO_STATE_DIR environment variable (if non-empty)
//  3. <git-common-dir>/seigo when inside a git repository or git worktree, so
//     multiple swarm workers across worktrees automatically share one store
//  4. <workDir>/.seigo fallback outside git
func Resolve(workDir, explicitStateDir string) Resolution {
	if s := strings.TrimSpace(explicitStateDir); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "flag:--state"}
	}
	if s := strings.TrimSpace(os.Getenv("SEIGO_STATE_DIR")); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "env:SEIGO_STATE_DIR"}
	}
	if commonDir, ok := gitCommonDir(workDir); ok {
		return Resolution{
			Dir:    filepath.Join(commonDir, "seigo"),
			Source: "git-common-dir",
		}
	}
	base := workDir
	if strings.TrimSpace(base) == "" {
		base = "."
	}
	return Resolution{
		Dir:    absClean(base, config.DefaultStateDir),
		Source: "local:.seigo",
	}
}

func absClean(workDir, p string) string {
	if !filepath.IsAbs(p) && strings.TrimSpace(workDir) != "" {
		p = filepath.Join(workDir, p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func gitCommonDir(workDir string) (string, bool) {
	if strings.TrimSpace(workDir) == "" {
		return "", false
	}
	cmd := exec.Command("git", "-C", workDir, "rev-parse", "--git-common-dir")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", false
	}
	raw := strings.TrimSpace(out.String())
	if raw == "" {
		return "", false
	}
	resolved := absClean(workDir, raw)
	// Resolve symlinks (e.g. /var vs /private/var on macOS) so worktrees match canonically.
	if eval, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = eval
	}
	return resolved, true
}
