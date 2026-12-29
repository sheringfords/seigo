package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestShadowSurfaceConfig(t *testing.T) {
	file := func(database, more string) string {
		return "version: 1\nshadow:\n  apps:\n    prices:\n      stewards: [ops]\n      database: " + database + "\n" + more
	}
	for database, ok := range map[string]bool{
		`{ driver: surface, surface: documents }`:                                                true,
		`{ driver: surface, surface: documents, options: { file: /x }, secret_env: [DOCS_KEY] }`: true,
		`{ driver: surface }`:                                                                          false,
		`{ driver: documents }`:                                                                        false,
		`{ driver: surface, surface: "No Name" }`:                                                      false,
		`{ driver: surface, surface: documents, path: /x.db }`:                                         false,
		`{ driver: surface, surface: documents, dsn_env: X }`:                                          false,
		`{ driver: surface, surface: documents, skip_unchanged: true }`:                                false,
		`{ driver: surface, surface: documents, allow_destructive: [a] }`:                              false,
		`{ driver: surface, surface: documents, secret_env: ["not a name"] }`:                          false,
		`{ driver: sqlite, path: /x.db, surface: documents, invariants: [{name: a, query: q}] }`:       false,
		`{ driver: sqlite, path: /x.db, options: { file: /x }, invariants: [{name: a, query: q}] }`:    false,
		`{ driver: sqlite, path: /x.db, secret_env: [DOCS_KEY], invariants: [{ name: a, query: q }] }`: false,
	} {
		if _, err := loadText(t, file(database, "")); (err == nil) != ok {
			t.Errorf("%s: %v", database, err)
		}
	}
	const good = `{ driver: surface, surface: documents, secret_env: [DOCS_KEY] }`
	if _, err := loadText(t, file(good, "      verify_command: [\"true\"]\n      verifier_url: https://v.example\n      verifier_worker_id: v\n")); err == nil {
		t.Error("the copy of a surface would go to a verifier that cannot read it")
	}
	c, err := loadText(t, file(good, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.BrokerSecretEnvNames(), "DOCS_KEY") {
		t.Error("child processes would get the credentials of the surface")
	}
	raw, err := json.Marshal(ShadowDatabase{Driver: "postgres"})
	if err != nil || strings.Contains(string(raw), "Surface") || strings.Contains(string(raw), "Options") {
		t.Errorf("the policy digest of other databases changes: %s %v", raw, err)
	}
}
