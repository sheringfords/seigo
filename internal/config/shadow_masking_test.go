package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func maskingFile(version, database string) string {
	text := "version: " + version + "\nshadow:\n  apps:\n    crm:\n      stewards: [ops]\n      verify_command: [\"true\"]\n      database: { " + database + " }\n"
	if version == "2" {
		text += "operators: { ops: {} }\n"
	}
	return text
}

const (
	liteDB = `driver: sqlite, path: /x.db`
	postDB = `driver: postgres, dsn_env: CRM_DSN`
)

// Both versions of the file take the same fields and refuse the same mistakes.
func TestShadowMaskingConfig(t *testing.T) {
	for database, ok := range map[string]bool{
		liteDB + `, masking: { transforms: { people.phone: null, people.fax: "null", people.note: redact, people.plan: { constant: basic }, people.id: keep, bills.*: keep } }`: true,
		postDB + `, masking: { key_env: MASK_KEY, transforms: { people.email: email, hr.people.ssn: hash } }`:                                                                   true,
		liteDB + `, masking: { transforms: { 'odd "table.a b': redact } }`:                                                                                                      true, // quoted, never refused for its characters
		liteDB + `, masking: {}`:                                                                          false,
		liteDB + `, masking: { transforms: {} }`:                                                          false,
		liteDB + `, masking: { transform: { a.b: redact } }`:                                              false, // misspelled
		liteDB + `, masking: { transforms: { a.b: redact }, key: x }`:                                     false,
		liteDB + `, masking: { transforms: { a.b: redcat } }`:                                             false,
		liteDB + `, masking: { transforms: { a.b: "" } }`:                                                 false,
		liteDB + `, masking: { transforms: { a.b: constant } }`:                                           false,
		liteDB + `, masking: { transforms: { a.b: { constant: null } } }`:                                 false,
		liteDB + `, masking: { transforms: { a.b: { sql: "x" } } }`:                                       false,
		liteDB + `, masking: { transforms: { a.b: redact, a.b: keep } }`:                                  false,
		liteDB + `, masking: { transforms: { a: redact } }`:                                               false,
		liteDB + `, masking: { transforms: { a.: redact } }`:                                              false,
		liteDB + `, masking: { transforms: { main.a.b: redact } }`:                                        false, // SQLite has no schemas here
		liteDB + `, masking: { transforms: { "a.b\u0000": redact } }`:                                     false,
		liteDB + `, masking: { transforms: { a.*: redact } }`:                                             false,
		liteDB + `, masking: { transforms: { a.b: keep } }`:                                               false, // masks nothing
		liteDB + `, masking: { transforms: { a.b: hash } }`:                                               false, // no key
		liteDB + `, masking: { transforms: { a.b: email } }`:                                              false,
		liteDB + `, masking: { key_env: "not a name", transforms: { a.b: hash } }`:                        false,
		postDB + `, masking: { transforms: { a.b.c.d: redact } }`:                                         false,
		postDB + `, masking: { transforms: { people.email: redact, public.people.email: keep } }`:         false, // one column, two rules
		`driver: surface, surface: documents, masking: { transforms: { a.b: redact } }`:                   false,
		`driver: surface, surface: documents, sensitive: true`:                                            false,
		`driver: surface, surface: documents, sensitive: true, masking: { transforms: { a.b: redact } } `: false,
	} {
		for _, version := range []string{"1", "2"} {
			c, err := loadText(t, maskingFile(version, database))
			if (err == nil) != ok {
				t.Errorf("version %s, %s: %v", version, database, err)
			}
			if err == nil && c.Shadow.Apps["crm"].Database.Masking == nil {
				t.Errorf("version %s, %s: the masking is lost", version, database)
			}
		}
	}
	c, err := loadText(t, maskingFile("2", postDB+`, masking: { key_env: MASK_KEY, transforms: { hr.people.phone: null, people.plan: { constant: 7 }, people.email: email } }`))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := c.Shadow.Apps["crm"].Database.MaskRules()
	want := []MaskRule{
		{Name: "hr.people.phone", SensitiveTable: SensitiveTable{"hr", "people"}, Column: "phone", MaskTransform: MaskTransform{Kind: MaskNull}},
		{Name: "people.email", SensitiveTable: SensitiveTable{"public", "people"}, Column: "email", MaskTransform: MaskTransform{Kind: MaskEmail}},
		{Name: "people.plan", SensitiveTable: SensitiveTable{"public", "people"}, Column: "plan", MaskTransform: MaskTransform{Kind: MaskConstant, Value: "7"}},
	}
	if err != nil || !slices.Equal(rules, want) {
		t.Errorf("rules: %+v %v", rules, err)
	}
	if !slices.Contains(c.BrokerSecretEnvNames(), "MASK_KEY") {
		t.Error("child processes would get the masking key")
	}
}

// A label without a masking that covers it refuses the file.
func TestSensitiveNeedsMasking(t *testing.T) {
	const masking = `, masking: { transforms: { people.name: redact, bills.*: keep } }`
	for database, ok := range map[string]bool{
		liteDB + `, sensitive: true` + masking:                               true,
		liteDB + `, sensitive_tables: [people]` + masking:                    true,
		postDB + `, sensitive_tables: [public.people]` + masking:             true,
		liteDB + `, sensitive: true`:                                         false,
		postDB + `, sensitive: true`:                                         false,
		liteDB + `, sensitive_tables: [people]`:                              false,
		liteDB + `, sensitive_tables: [people, bills]` + masking:             false, // keep masks nothing in bills
		liteDB + `, sensitive_tables: [persons]` + masking:                   false,
		postDB + `, sensitive_tables: [hr.people]` + masking:                 false,
		liteDB + `, sensitive_tables: [main.people]` + masking:               false,
		liteDB + `, sensitive_tables: [""]` + masking:                        false,
		liteDB + `, sensitive: true, masking: { transforms: { a.*: keep } }`: false,
	} {
		for _, version := range []string{"1", "2"} {
			if _, err := loadText(t, maskingFile(version, database)); (err == nil) != ok {
				t.Errorf("version %s, %s: %v", version, database, err)
			}
		}
	}
}

func TestShadowIsolationMode(t *testing.T) {
	for database, ok := range map[string]bool{
		postDB + `, isolation_mode: managed_postgres`:                                                                     true,
		postDB + `, isolation_mode: managed_postgres, branch: { provider: dump }`:                                         true,
		postDB + `, isolation_mode: managed`:                                                                              false,
		liteDB + `, isolation_mode: managed_postgres`:                                                                     false,
		`driver: surface, surface: documents, isolation_mode: managed_postgres`:                                           false,
		postDB + `, isolation_mode: managed_postgres, branch: ` + branchNeon:                                              false,
		postDB + `, isolation_mode: managed_postgres, branch: { provider: pg_template, dsn_env: COPIES, template: gold }`: false,
	} {
		if _, err := loadText(t, maskingFile("1", database)); (err == nil) != ok {
			t.Errorf("%s: %v", database, err)
		}
	}
	// The digest of the policy of files without the new fields does not change.
	raw, err := json.Marshal(ShadowDatabase{Driver: "postgres"})
	if s := string(raw); err != nil || strings.Contains(s, "ensitive") || strings.Contains(s, "Mask") || strings.Contains(s, "Isolation") {
		t.Errorf("%s %v", raw, err)
	}
}
