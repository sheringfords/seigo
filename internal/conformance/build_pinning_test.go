package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWorkflowsAndContainersArePinned(t *testing.T) {
	root := filepath.Join("..", "..")
	shaPin := regexp.MustCompile(`@[0-9a-f]{40}$`)
	digestPin := regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

	workflows, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.yml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflow files found: %v", err)
	}
	for _, wf := range workflows {
		raw, err := os.ReadFile(wf)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Jobs map[string]struct {
				Services map[string]struct {
					Image string `yaml:"image"`
				} `yaml:"services"`
				Steps []struct {
					Uses string `yaml:"uses"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: invalid YAML: %v", wf, err)
		}
		for jobName, job := range doc.Jobs {
			for svcName, svc := range job.Services {
				if svc.Image != "" && !digestPin.MatchString(svc.Image) {
					t.Errorf("%s job %s service %s image %q is not pinned by @sha256 digest", filepath.Base(wf), jobName, svcName, svc.Image)
				}
			}
			for _, step := range job.Steps {
				if step.Uses != "" && !shaPin.MatchString(step.Uses) {
					t.Errorf("%s job %s uses %q is not pinned by 40-hex commit SHA", filepath.Base(wf), jobName, step.Uses)
				}
			}
		}
	}

	// Dockerfile FROM statements and # syntax= directives must be pinned by @sha256 digest.
	dockerRaw, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(dockerRaw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			directive := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if strings.HasPrefix(strings.ToLower(directive), "syntax=") {
				val := strings.TrimSpace(directive[len("syntax="):])
				if !digestPin.MatchString(val) {
					t.Errorf("Dockerfile syntax frontend %q is not pinned by @sha256 digest", trimmed)
				}
			}
			continue
		}
		if strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			fields := strings.Fields(trimmed)
			if len(fields) < 2 || !digestPin.MatchString(fields[1]) {
				t.Errorf("Dockerfile FROM %q is not pinned by @sha256 digest", trimmed)
			}
		}
	}

	// docker-compose.yml service images must be pinned by @sha256 digest.
	composeRaw, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(composeRaw, &compose); err != nil {
		t.Fatalf("docker-compose.yml: invalid YAML: %v", err)
	}
	for name, svc := range compose.Services {
		if svc.Image != "" && !digestPin.MatchString(svc.Image) {
			t.Errorf("docker-compose.yml service %s image %q is not pinned by @sha256 digest", name, svc.Image)
		}
	}
}
