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

	// Symlink pointing into an existing .git directory -> refused.
	gitTarget := filepath.Join(t.TempDir(), ".git", "seigo-state")
	if err := os.MkdirAll(gitTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	linkToGit := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(gitTarget, linkToGit); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(linkToGit, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), ".git") {
		t.Fatalf("expected symlink into .git to be refused, got %v", err)
	}

	// Dangling symlink pointing into a non-existent .git subdir -> refused.
	danglingGit := filepath.Join(t.TempDir(), "dangling-git-link")
	if err := os.Symlink(filepath.Join(t.TempDir(), ".git", "not-created-yet"), danglingGit); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(danglingGit, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), ".git") {
		t.Fatalf("expected dangling symlink into .git to be refused, got %v", err)
	}

	// Private 0700 state dir inside a non-sticky world-writable parent -> refused.
	wideParent := filepath.Join(t.TempDir(), "wide-parent")
	if err := os.MkdirAll(wideParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideParent, 0o777); err != nil {
		t.Fatal(err)
	}
	nestedPriv := filepath.Join(wideParent, "state")
	if err := os.MkdirAll(nestedPriv, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(nestedPriv, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), "ancestor") {
		t.Fatalf("expected non-sticky writable ancestor refusal, got %v", err)
	}

	// Sticky-bit parent (like /tmp) with 0700 child state dir -> allowed.
	stickyParent := filepath.Join(t.TempDir(), "sticky-parent")
	if err := os.MkdirAll(stickyParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickyParent, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	stickyChild := filepath.Join(stickyParent, "state")
	if err := os.MkdirAll(stickyChild, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(stickyChild, "", os.Getuid(), false, false); err != nil {
		t.Fatalf("expected sticky-bit parent with 0700 child to be allowed, got %v", err)
	}

	// Ancestor owned by --agent-uid (different from serverUID) -> refused.
	agentOwnedParent := filepath.Join(t.TempDir(), "agent-parent")
	if err := os.MkdirAll(agentOwnedParent, 0o700); err != nil {
		t.Fatal(err)
	}
	childOfAgent := filepath.Join(agentOwnedParent, "state")
	if err := checkStateDir(childOfAgent, uid, os.Getuid()+1, false, false); err == nil || !strings.Contains(err.Error(), "ancestor") {
		t.Fatalf("expected agent-owned ancestor refusal, got %v", err)
	}

	// The state directory is private, but the link to it is where others can
	// replace it. Relative and nested links are followed too.
	for _, target := range []string{priv, "hop"} {
		if err := os.Symlink(priv, filepath.Join(wideParent, "hop")); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
		link := filepath.Join(wideParent, "link-to-"+filepath.Base(target))
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		outer := filepath.Join(t.TempDir(), "outer")
		if err := os.Symlink(link, outer); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{link, outer} {
			if err := checkStateDir(p, "", os.Getuid(), false, false); err == nil || !strings.Contains(err.Error(), "ancestor") {
				t.Errorf("%s leads through a directory that others can write to: %v", p, err)
			}
		}
	}
	loop := filepath.Join(t.TempDir(), "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if err := checkStateDir(loop, "", os.Getuid(), false, false); err == nil {
		t.Error("a link to itself is accepted")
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
