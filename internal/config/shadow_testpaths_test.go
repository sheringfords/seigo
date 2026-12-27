package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testPathsFile(version, paths, more string) string {
	text := "version: " + version + `
shadow:
  apps:
    billing:
      stewards: [ops]
      repository: /srv/billing
      target_ref: refs/heads/main
      migrations_dir: db/migrations
      verify_command: [pytest]
      verifier_test_paths: ` + paths + "\n" + more
	if version == "2" {
		text += "operators: { ops: {} }\n"
	}
	return text
}

// Both versions of the file take verifier_test_paths and refuse the same.
func TestVerifierTestPathsConfig(t *testing.T) {
	for paths, ok := range map[string]bool{
		`[tests/, conftest.py, /tools/check.sh]`: true,
		`["../other"]`:                           false,
		`["tests/../src"]`:                       false,
		`["tests/*"]`:                            false,
		`[""]`:                                   false,
		`[.git]`:                                 false,
		`[db/]`:                                  false, // no migration could be added
		`tests`:                                  false,
	} {
		for _, version := range []string{"1", "2"} {
			c, err := loadText(t, testPathsFile(version, paths, ""))
			if (err == nil) != ok {
				t.Errorf("version %s, %s: %v", version, paths, err)
			}
			if err == nil && !slices.Equal(c.Shadow.Apps["billing"].VerifierTestPaths, []string{"tests/", "conftest.py", "/tools/check.sh"}) {
				t.Errorf("version %s: %q", version, c.Shadow.Apps["billing"].VerifierTestPaths)
			}
		}
	}
	noRepo := `
version: 1
targets: { api: { base_url: "https://api.example" } }
shadow:
  apps:
    notify:
      stewards: [ops]
      verifier_test_paths: [tests/]
      api: [{ target: api, allow: ["POST /x"], max_calls: 1 }]
`
	if _, err := loadText(t, noRepo); err == nil || !strings.Contains(err.Error(), "needs a repository") {
		t.Errorf("without a repository: %v", err)
	}
}

func TestExplainShowsTestPaths(t *testing.T) {
	for _, version := range []string{"1", "2"} {
		path := filepath.Join(t.TempDir(), DefaultConfigFile)
		explain := func(paths string) *Explanation {
			t.Helper()
			if err := os.WriteFile(path, []byte(testPathsFile(version, paths, "")), 0o600); err != nil {
				t.Fatal(err)
			}
			e, err := Explain(path)
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
		e := explain("[tests/, conftest.py]")
		if len(e.ShadowApps) != 1 || e.ShadowApps[0].Tenant != "default" || !slices.Equal(e.ShadowApps[0].TestPaths, []string{"tests/", "conftest.py"}) || !strings.Contains(e.Effective, "verifier_test_paths:") {
			t.Errorf("version %s: %+v\n%s", version, e.ShadowApps, e.Effective)
		}
		const warning = "may change the tests that judge it"
		if strings.Contains(strings.Join(e.Warnings, "\n"), warning) || !strings.Contains(strings.Join(explain("[]").Warnings, "\n"), warning) {
			t.Errorf("version %s: %q", version, e.Warnings)
		}
	}
}

// Sessions verified before the upgrade keep their policy revision.
func TestShadowAppJSONIsUnchanged(t *testing.T) {
	raw, err := json.Marshal(ShadowApp{})
	if err != nil || strings.Contains(string(raw), "VerifierTestPaths") {
		t.Errorf("%s %v", raw, err)
	}
}
