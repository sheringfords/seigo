package main

import (
	"crypto/sha256"
	"encoding/hex"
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

// GitHub names a license only if every license file in the root is the same one, and has
// the exact text. So the MIT license is in docs.
func TestLicenseIsTheOfficialText(t *testing.T) {
	// Of https://www.apache.org/licenses/LICENSE-2.0.txt.
	const apache = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
	for _, name := range []string{"LICENSE", "packages/once/LICENSE"} {
		raw, err := os.ReadFile(filepath.Join("../..", name))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != apache {
			t.Errorf("%s is not the official text", name)
		}
	}
	entries, err := os.ReadDir("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "LICENSE" && regexp.MustCompile(`(?i)licen[sc]e|copying|copyright`).MatchString(entry.Name()) {
			t.Errorf("GitHub reads %s in the root too, and then names no license", entry.Name())
		}
	}
}

// The README starts with the library, and what it links to is there.
func TestFrontDoor(t *testing.T) {
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("../..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	readme := read("README.md")
	top, _, _ := strings.Cut(readme, "\n## ")
	_, code, _ := strings.Cut(read("packages/once/README.md"), "```js\n")
	code, _, _ = strings.Cut(code, "```")
	if !strings.Contains(top, "once(pool, {") || !strings.Contains(top, "```js\n"+code+"```") {
		t.Error("the README does not start with the example of seigo-once")
	}
	if regexp.MustCompile(`\|\s*(ba)?sh\b`).MatchString(readme) {
		t.Error("the README pipes a download into a shell")
	}
	code = `(?s)` + "```.*?```"
	heading := regexp.MustCompile(`(?m)^#+ (.+)$`)
	anchors := func(text string) map[string]bool {
		found := map[string]bool{}
		for _, m := range heading.FindAllStringSubmatch(regexp.MustCompile(code).ReplaceAllString(text, ""), -1) {
			slug := regexp.MustCompile(`[^\p{L}\p{N}_ -]`).ReplaceAllString(strings.ToLower(m[1]), "")
			found[strings.ReplaceAll(slug, " ", "-")] = true
		}
		return found
	}
	links := 0
	for _, doc := range []string{"README.md", "docs/advanced.md", "packages/once/README.md"} {
		for _, m := range regexp.MustCompile(`\]\(([^)\s]+)\)`).FindAllStringSubmatch(regexp.MustCompile(code).ReplaceAllString(read(doc), ""), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			links++
			path, anchor, _ := strings.Cut(m[1], "#")
			target := doc
			if path != "" {
				target = filepath.Join(filepath.Dir(doc), path)
			}
			if _, err := os.Stat(filepath.Join("../..", target)); err != nil {
				t.Errorf("%s links to %s, which is not there", doc, m[1])
			} else if anchor != "" && !anchors(read(target))[anchor] {
				t.Errorf("%s links to %s, and no heading has that name", doc, m[1])
			}
		}
	}
	if links < 40 {
		t.Errorf("found only %d links", links)
	}
}
