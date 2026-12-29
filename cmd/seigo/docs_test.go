package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// What the documents tell people and their agents to write and to run has to
// work.
func TestDocumentsAreTrue(t *testing.T) {
	block := regexp.MustCompile("(?s)```(yaml|bash)\n(.*?)```")
	files, commandsSeen := 0, 0
	for _, doc := range []string{"PLAYBOOK.md", "README.md", "docs/cli.md", "docs/config-v2.md", "docs/effects-api.md"} {
		raw, err := os.ReadFile(filepath.Join("../..", doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range block.FindAllStringSubmatch(string(raw), -1) {
			if m[1] == "yaml" {
				if !strings.HasPrefix(m[2], "version: 2") {
					continue
				}
				path := filepath.Join(t.TempDir(), "seigo.yaml")
				if err := os.WriteFile(path, []byte(m[2]), 0o600); err != nil {
					t.Fatal(err)
				}
				cfg, err := config.Load(path)
				if err != nil {
					t.Errorf("%s: %v\n%s", doc, err, m[2])
					continue
				}
				if e, err := config.Explain(path); err != nil || !e.DefaultDeny || len(cfg.AgentTargets) == 0 {
					t.Errorf("%s: %+v %v", doc, e, err)
				}
				files++
				continue
			}
			for _, line := range strings.Split(m[2], "\n") {
				for _, part := range strings.Split(line, " | ") {
					words := strings.Fields(part)
					if len(words) < 2 || words[0] != "seigo" || strings.HasPrefix(words[1], "-") {
						continue
					}
					name := words[1]
					if (name == "admin" || name == "x") && len(words) > 2 {
						name = words[2]
					}
					if _, ok := findCommand(name); !ok {
						t.Errorf("%s: there is no seigo %s", doc, name)
					}
					commandsSeen++
				}
			}
		}
	}
	if files < 2 || commandsSeen < 30 {
		t.Errorf("found only %d files and %d commands", files, commandsSeen)
	}
	raw, _ := os.ReadFile("../../PLAYBOOK.md")
	if strings.Contains(string(raw), "auto_approve_if:") {
		t.Error("the playbook tells an agent to loosen the rules")
	}
	// What a step of the agent runs neither makes nor names an operator token.
	agents := 0
	for _, step := range strings.Split(string(raw), "\n## ")[1:] {
		title, body, _ := strings.Cut(step, "\n")
		if !strings.Contains(title, "Agent:") {
			continue
		}
		agents++
		for _, m := range block.FindAllStringSubmatch(body, -1) {
			for _, bad := range []string{"OPERATOR_TOKEN", "--init-tokens", "seigo up\n", "seigo approve", "sudo", "seigo/env", "insecure", "allow-unverified"} {
				if strings.Contains(m[2], bad) {
					t.Errorf("step %q makes the agent use %q", title, bad)
				}
			}
		}
	}
	if agents < 5 {
		t.Errorf("found only %d steps of the agent", agents)
	}
}
