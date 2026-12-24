package main

import (
	"testing"

	"github.com/sheringfords/seigo/internal/shadow"
)

// Without Landlock the unshare profile hides no files, and starts only for an
// operator who says so. This profile has not looked for Landlock yet, so the
// test means the same on every system.
func TestUnshareNeedsLandlockOrAFlag(t *testing.T) {
	box, err := shadow.NewSandboxProfile(shadow.SandboxUnshare, "", "linux", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if checkFilesExposed(box, false) == nil {
		t.Error("candidates could read the worker's key, and nobody was asked")
	}
	if err := checkFilesExposed(box, true); err != nil {
		t.Error(err)
	}
	box, err = shadow.NewSandboxProfile(shadow.SandboxDocker, "tests:1", "linux", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFilesExposed(box, false); err != nil {
		t.Error(err)
	}
}
