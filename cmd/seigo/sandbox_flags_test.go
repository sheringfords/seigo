package main

import (
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/shadow"
)

// Without Landlock the unshare profile hides no files and no sockets, and
// starts only for an operator who accepts both. This profile has not looked for
// Landlock yet, so the test means the same on every system.
func TestUnshareNeedsLandlockOrAFlag(t *testing.T) {
	box, err := shadow.NewSandboxProfile(shadow.SandboxUnshare, "", "linux", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		files, sockets bool
		want           string
	}{{false, false, "--allow-files-exposed"}, {false, true, "--allow-files-exposed"}, {true, false, "--allow-sockets-exposed"}} {
		if err := checkExposed(box, c.files, c.sockets); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if err := checkExposed(box, true, true); err != nil {
		t.Error(err)
	}
	box, err = shadow.NewSandboxProfile(shadow.SandboxDocker, "tests:1", "linux", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkExposed(box, false, false); err != nil {
		t.Error(err)
	}
}
