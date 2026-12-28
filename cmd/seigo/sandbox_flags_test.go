package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/shadow"
)

// A profile that cannot limit what a candidate uses starts only for an operator
// who accepts that.
func TestProfileNeedsLimitsOrAFlag(t *testing.T) {
	box, err := shadow.NewSandboxProfile(shadow.SandboxSeatbelt, "", "darwin", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := useLimits(box, "seatbelt", false); err == nil || !strings.Contains(err.Error(), "--allow-no-limits") {
		t.Error(err)
	}
	if err := useLimits(box, "seatbelt", true); err != nil {
		t.Error(err)
	}
	if box, err = shadow.NewSandboxProfile(shadow.SandboxDocker, "tests:1", "linux", 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := useLimits(box, "docker", false); err != nil || !box.Limited() {
		t.Error(err)
	}
	if runtime.GOOS == "linux" { // it depends on where this test runs
		return
	}
	if box, err = shadow.NewSandboxProfile(shadow.SandboxUnshare, "", "linux", 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := useLimits(box, "unshare", false); err == nil || box.Limited() {
		t.Errorf("limits without a cgroup: %v", err)
	}
}
