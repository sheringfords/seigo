package config_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestShellInjectionPrevention(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "pwned")

	payloads := []string{
		"; touch " + canary,
		"$(touch " + canary + ")",
		"`touch " + canary + "`",
		`api" ; touch ` + canary + ` #`,
		`api' ; touch ` + canary + ` #`,
		`api && touch ` + canary + ` || true`,
	}

	templates := []string{
		`printf "%s" {{.service}}`,
		`printf "%s" "Deploying {{.service}}"`,
	}

	for _, tmpl := range templates {
		for _, payload := range payloads {
			rendered, err := config.RenderCommand(tmpl, map[string]string{"service": payload})
			if err != nil {
				t.Fatalf("RenderCommand(%q, %q): %v", tmpl, payload, err)
			}

			cmd := exec.Command("sh", "-c", rendered.Command)
			cmd.Env = append(os.Environ(), rendered.Env...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("exec failed for payload %q: %v (out=%q)", payload, err, string(out))
			}

			if _, statErr := os.Stat(canary); statErr == nil {
				t.Fatalf("SHELL INJECTION SUCCEEDED! Canary created for tmpl=%q payload=%q", tmpl, payload)
			}
			if !strings.Contains(string(out), payload) {
				t.Fatalf("expected literal payload %q in output, got %q", payload, string(out))
			}
		}
	}
}

func TestSingleQuotedTemplateRejected(t *testing.T) {
	_, err := config.RenderCommand("echo 'Deploying {{.service}}'", map[string]string{"service": "api"})
	if err == nil {
		t.Fatal("expected single-quoted placeholder to be rejected fail-closed")
	}

	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{
			"deploy.staging": {
				Command: "echo 'Deploying {{.service}}'",
			},
		},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected Config.Validate to reject single-quoted placeholder")
	}
}

func TestTargetTimeoutHasALimit(t *testing.T) {
	for timeout, ok := range map[string]bool{"30s": true, "10m": true, "10m1s": false, "24h": false} {
		c := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"bank": {BaseURL: "http://127.0.0.1:1", Timeout: timeout}}}
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", timeout, err)
		}
	}
}
