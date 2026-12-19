package config

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// StateResolution describes the resolved Seigo state directory and how it was selected.
type StateResolution struct {
	Dir    string
	Source string // "flag:--state", "env:SEIGO_STATE_DIR", "git-common-dir", or "local:.seigo"
}

// ResolveStateDir determines the shared Seigo state directory:
//  1. Explicit --state flag value (if non-empty)
//  2. SEIGO_STATE_DIR environment variable (if non-empty)
//  3. <git-common-dir>/seigo when inside a git repository or git worktree, so
//     multiple swarm workers across worktrees automatically share one store
//  4. <workDir>/.seigo fallback outside git
func ResolveStateDir(workDir, explicitStateDir string) StateResolution {
	if s := strings.TrimSpace(explicitStateDir); s != "" {
		return StateResolution{Dir: absClean(workDir, s), Source: "flag:--state"}
	}
	if s := strings.TrimSpace(os.Getenv("SEIGO_STATE_DIR")); s != "" {
		return StateResolution{Dir: absClean(workDir, s), Source: "env:SEIGO_STATE_DIR"}
	}
	if commonDir, ok := gitCommonDir(workDir); ok {
		return StateResolution{
			Dir:    filepath.Join(commonDir, "seigo"),
			Source: "git-common-dir",
		}
	}
	base := workDir
	if strings.TrimSpace(base) == "" {
		base = "."
	}
	return StateResolution{
		Dir:    absClean(base, DefaultStateDir),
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
