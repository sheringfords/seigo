package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCheckStateDirRefusesUnsafeBoundaries(t *testing.T) {
	// Inside .git directory -> refused unless overridden.
	gitState := filepath.Join(t.TempDir(), ".git", "seigo")
	if err := checkStateDir(gitState, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), ".git") {
		t.Fatalf("expected .git refusal, got %v", err)
	}
	if err := checkStateDir(gitState, "", os.Getuid(), false, true); err != nil {
		t.Fatalf("expected override to allow .git state dir, got %v", err)
	}

	// Group/world-writable state dir -> refused unless overridden.
	wide := filepath.Join(t.TempDir(), "wide")
	if err := os.MkdirAll(wide, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(wide, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("expected writable state dir refusal, got %v", err)
	}
	if err := checkStateDir(wide, "", os.Getuid(), true, false); err != nil {
		t.Fatalf("expected --insecure-local-dev to allow wide dir, got %v", err)
	}

	// Private 0700 state dir with matching --agent-uid -> refused unless overridden.
	priv := filepath.Join(t.TempDir(), "priv")
	if err := os.MkdirAll(priv, 0o700); err != nil {
		t.Fatal(err)
	}
	uid := strconv.Itoa(os.Getuid())
	if err := checkStateDir(priv, uid, os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), "--agent-uid") {
		t.Fatalf("expected matching --agent-uid refusal, got %v", err)
	}
	if err := checkStateDir(priv, uid, os.Getuid(), false, true); err != nil {
		t.Fatalf("expected override to allow matching --agent-uid, got %v", err)
	}
	// Clean 0700 dir with different uid -> allowed.
	if err := checkStateDir(priv, "", os.Getuid(), false, false); err != nil {
		t.Fatalf("expected clean 0700 state dir to be allowed, got %v", err)
	}
}

func TestRequireAuthorityCheckpointInProduction(t *testing.T) {
	// Non-loopback without checkpoint -> refused.
	if err := requireAuthorityCheckpoint("0.0.0.0:7700", "", false, false); err == nil || !strings.Contains(err.Error(), "--authority-checkpoint") {
		t.Fatalf("expected --authority-checkpoint refusal on non-loopback, got %v", err)
	}
	// Non-loopback with checkpoint -> allowed.
	if err := requireAuthorityCheckpoint("0.0.0.0:7700", "/var/lib/seigo-cp/cp.json", false, false); err != nil {
		t.Fatalf("expected non-loopback with checkpoint to pass, got %v", err)
	}
	// Non-loopback with explicit unsafe override -> allowed.
	if err := requireAuthorityCheckpoint("0.0.0.0:7700", "", false, true); err != nil {
		t.Fatalf("expected unsafe override to pass, got %v", err)
	}
	// Loopback without checkpoint -> allowed.
	if err := requireAuthorityCheckpoint("127.0.0.1:7700", "", false, false); err != nil {
		t.Fatalf("expected loopback without checkpoint to pass, got %v", err)
	}
}
