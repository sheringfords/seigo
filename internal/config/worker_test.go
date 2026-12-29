package config

import (
	"strings"
	"testing"
)

func TestWorkerTarget(t *testing.T) {
	load := func(target string) error {
		_, err := loadText(t, "version: 1\ntargets:\n  db:\n    policy: {default: allow}\n    "+strings.ReplaceAll(target, "\n", "\n    ")+"\n")
		return err
	}
	if err := load("worker: true\nallow_tools: [transfer]\neffect: idempotent\ndedupe_retention: 24h\ntimeout: 4m30s"); err != nil {
		t.Errorf("a worker target: %v", err)
	}
	for target, want := range map[string]string{
		"worker: false": "base_url",
		"worker: true\nbase_url: https://example.com":                                "base_url",
		"worker: true\nheaders: {X-A: b}":                                            "headers",
		"worker: true\nsecret_refs: [{name: a, provider: env, ref: A, header: X-A}]": "secret_refs",
		"worker: true\nallow_routes: [POST /x]":                                      "allow_routes",
		"worker: true\nkeep_alive_reads: [GET /x]":                                   "keep_alive_reads",
		"worker: true\nfence_token_header: true":                                     "fence_token_header",
		"worker: true\ntool_effects: {look: read_only}":                              "read_only",
		"worker: true\ntimeout: 5m":                                                  "4m30s",
		"worker: true\neffect: pivot":                                                "reconcile",
		"worker: true\nmcp_passthrough_methods: [resources/read]":                    "mcp_passthrough_methods",
		"worker: true\neffect: read_only\nread_only_routes: [POST /search]":          "read_only_routes",
		"worker: true\ntimeout: 10s\nheartbeat_timeout: 20s":                         "heartbeat_timeout",
	} {
		if err := load(target); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want something about %s", target, err, want)
		}
	}
}

func TestWorkerTargetVersion2(t *testing.T) {
	const head = "version: 2\nproject: p\nagents:\n  a: {token: env:A, targets: [db]}\ntargets:\n  db:\n    policy: {default: allow}\n    designate: {worker: "
	c, err := loadText(t, head+"{actions: [transfer, refund]}}\n")
	if err != nil {
		t.Fatal(err)
	}
	if db := c.Targets["db"]; !db.Worker || db.BaseURL != "" || !db.AllowsTool("refund") || db.AllowsTool("drop") || db.AllowsRoute("POST", "/x") {
		t.Errorf("the target: %+v", db)
	}
	for _, bad := range []string{"{}}\n", "{actions: [a, a]}}\n", "{actions: [a], url: x}}\n", "{actions: [a]}, http: {url: https://example.com}}\n"} {
		if _, err := loadText(t, head+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}
