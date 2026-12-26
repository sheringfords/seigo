package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const branchNeon = `{ provider: neon, api_key_env: NEON_KEY, project_id: calm-sea-1, parent_branch_id: br-main-1 }`

func branchFile(version, branch string) string {
	return "version: " + version + `
shadow:
  apps:
    billing:
      stewards: [ops]
      verify_command: ["true"]
      database: { driver: postgres, dsn_env: SHOP_DSN, skip_unchanged: true, branch: ` + branch + ` }
`
}

// Both versions of the file take the same fields and refuse the same mistakes.
func TestShadowBranchConfig(t *testing.T) {
	for branch, ok := range map[string]bool{
		`{ provider: dump }`: true,
		`{ provider: pg_template, dsn_env: COPIES, template: shop_golden }`:                          true,
		`{ provider: pg_template, dsn_env: COPIES, template: shop_golden, file_copy_method: clone }`: true,
		branchNeon: true,
		`{ provider: neon, api_key_env: K, project_id: p, parent_branch_id: br-a, api_url: "http://127.0.0.1:9/api", ready_timeout: 5m }`: true,

		`{}`:                false,
		`{ provider: zfs }`: false,
		`{ provider: dump, template: shop_golden }`:                                                    false,
		`{ provider: pg_template, dsn_env: COPIES }`:                                                   false,
		`{ provider: pg_template, template: a_golden }`:                                                false,
		`{ provider: pg_template, dsn_env: COPIES, template: seigo_shadow_1 }`:                         false, // a session's copy
		`{ provider: pg_template, dsn_env: COPIES, template: template1 }`:                              false,
		`{ provider: pg_template, dsn_env: COPIES, template: 'a"b' }`:                                  false,
		`{ provider: pg_template, dsn_env: COPIES, template: a, file_copy_method: reflink }`:           false,
		`{ provider: pg_template, dsn_env: COPIES, template: a, api_key_env: K }`:                      false,
		`{ provider: neon, api_key_env: K, project_id: p }`:                                            false,
		`{ provider: neon, api_key_env: K, project_id: p, parent_branch_id: main }`:                    false,
		`{ provider: neon, api_key_env: K, project_id: ../x, parent_branch_id: br-a }`:                 false,
		`{ provider: neon, api_key_env: K, project_id: p, parent_branch_id: br-a, template: a }`:       false,
		`{ provider: neon, api_key_env: K, project_id: p, parent_branch_id: br-a, ready_timeout: 1h }`: false,
	} {
		for _, version := range []string{"1", "2"} {
			text := branchFile(version, branch)
			if version == "2" {
				text += "operators: { ops: {} }\n"
			}
			c, err := loadText(t, text)
			if (err == nil) != ok {
				t.Errorf("version %s, %s: %v", version, branch, err)
			}
			if err == nil && (!c.Shadow.Apps["billing"].Database.SkipUnchanged || c.Shadow.Apps["billing"].Database.Branch == nil) {
				t.Errorf("version %s, %s: %+v", version, branch, c.Shadow.Apps["billing"].Database)
			}
		}
	}
	for _, url := range []string{"http://neon.example/api", "https://u:p@neon.example", "https://neon.example?k=v", "https://neon.example#x", "ftp://127.0.0.1", "http://localhost:1"} {
		if _, err := loadText(t, branchFile("1", `{ provider: neon, api_key_env: K, project_id: p, parent_branch_id: br-a, api_url: "`+url+`" }`)); err == nil {
			t.Errorf("api_url %s was accepted", url)
		}
	}
	if _, err := loadText(t, strings.Replace(branchFile("1", `{ provider: dump }`), "driver: postgres, dsn_env: SHOP_DSN", "driver: sqlite, path: /x.db", 1)); err == nil {
		t.Error("a branch of an SQLite database was accepted")
	}
}

func TestShadowBranchSecrets(t *testing.T) {
	// The key itself in the place of its variable's name.
	_, err := loadText(t, branchFile("1", `{ provider: neon, api_key_env: napi_CANARY, project_id: p, parent_branch_id: br-a }`))
	if err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("a literal key: %v", err)
	}
	t.Setenv("NEON_KEY", "napi_CANARY")
	t.Setenv("SHOP_DSN", "postgres://u:CANARY@h/d")
	for _, version := range []string{"1", "2"} {
		text := branchFile(version, branchNeon)
		if version == "2" {
			text += "operators: { ops: {} }\n"
		}
		path := filepath.Join(t.TempDir(), DefaultConfigFile)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		e, err := Explain(path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(e)
		if s := string(raw); strings.Contains(s, "CANARY") || !strings.Contains(s, "env:NEON_KEY") || !strings.Contains(s, "env:SHOP_DSN") {
			t.Errorf("%s", raw)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.BrokerSecretEnvNames(); !slices.Contains(got, "NEON_KEY") || !slices.Contains(got, "SHOP_DSN") {
			t.Errorf("child processes would get the key: %v", got)
		}
	}
	db := &ShadowDatabase{Branch: &ShadowBranch{Provider: BranchTemplate, DSNEnv: "COPIES"}, DSNEnv: "SHOP"}
	if got := db.SecretEnv(); !slices.Equal(got, []string{"SHOP", "COPIES"}) {
		t.Errorf("%v", got)
	}
}

// The digest of the policy covers the app's JSON. A file without the new
// fields must have the digest that it had before.
func TestShadowDatabaseJSONIsUnchanged(t *testing.T) {
	raw, err := json.Marshal(ShadowDatabase{Driver: "postgres"})
	if err != nil || strings.Contains(string(raw), "Branch") || strings.Contains(string(raw), "SkipUnchanged") {
		t.Errorf("%s %v", raw, err)
	}
}
