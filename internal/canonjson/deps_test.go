package canonjson_test

import (
	"os/exec"
	"strings"
	"testing"
)

// The packages that only need a canonical digest must not link the wire
// protocol, IFC or Airlock again.
func TestCanonicalDigestUsersDoNotLinkIFCOrAirlock(t *testing.T) {
	const module = "github.com/sheringfords/seigo/internal/"
	out, err := exec.Command("go", "list", "-deps", module+"canonjson", module+"config", module+"evidence", module+"reconcile", module+"shadow").Output()
	if err != nil {
		t.Fatal(err)
	}
	deps := map[string]bool{}
	for _, p := range strings.Fields(string(out)) {
		deps[p] = true
	}
	if !deps[module+"config"] {
		t.Fatal("go list named no packages")
	}
	for _, p := range []string{"protocol", "ifc", "airlock"} {
		if deps[module+p] {
			t.Errorf("internal/%s is linked by a package that only needs canonical JSON", p)
		}
	}
}
