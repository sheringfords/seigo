// Package statedir finds the directory in which Seigo keeps its state.
// For `seigo serve`, it resolves to a user-owned state directory outside the
// agent's working tree and .git directory so an agent process cannot tamper
// with the store or signing key.
package statedir

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// Resolution describes the resolved Seigo state directory and how it was selected.
type Resolution struct {
	Dir    string
	Source string // "flag:--state", "env:SEIGO_STATE_DIR", "env:XDG_STATE_HOME", "home:.local/state/seigo", "tmp:seigo-state", or "local:.seigo"
}

// ResolveServe determines the state directory for `seigo serve`, never
// defaulting inside .git or the workspace:
//  1. Explicit --state flag value (if non-empty)
//  2. SEIGO_STATE_DIR environment variable (if non-empty)
//  3. $XDG_STATE_HOME/seigo (if XDG_STATE_HOME is set and non-empty)
//  4. $HOME/.local/state/seigo
//  5. <tempdir>/seigo-state fallback if the home directory cannot be determined
func ResolveServe(workDir, explicitStateDir string) Resolution {
	if s := strings.TrimSpace(explicitStateDir); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "flag:--state"}
	}
	if s := strings.TrimSpace(os.Getenv("SEIGO_STATE_DIR")); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "env:SEIGO_STATE_DIR"}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return Resolution{Dir: absClean(workDir, filepath.Join(xdg, "seigo")), Source: "env:XDG_STATE_HOME"}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return Resolution{Dir: filepath.Join(home, ".local", "state", "seigo"), Source: "home:.local/state/seigo"}
	}
	return Resolution{Dir: filepath.Join(os.TempDir(), "seigo-state"), Source: "tmp:seigo-state"}
}

// Resolve determines the state directory for local CLI commands, never
// defaulting inside .git:
//  1. Explicit --state flag value (if non-empty)
//  2. SEIGO_STATE_DIR environment variable (if non-empty)
//  3. <workDir>/.seigo
func Resolve(workDir, explicitStateDir string) Resolution {
	if s := strings.TrimSpace(explicitStateDir); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "flag:--state"}
	}
	if s := strings.TrimSpace(os.Getenv("SEIGO_STATE_DIR")); s != "" {
		return Resolution{Dir: absClean(workDir, s), Source: "env:SEIGO_STATE_DIR"}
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
