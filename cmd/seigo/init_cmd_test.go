package main

import (
	"strings"
	"testing"
)

func TestRenderHarnessSnippetsAndServiceTemplates(t *testing.T) {
	for _, h := range []string{"claude", "codex", "cursor", "openclaw"} {
		out := renderHarnessSnippet(h, "https://seigo.internal:7700", "billing")
		if !strings.Contains(out, "SEIGO_TOKEN") || !strings.Contains(out, "https://seigo.internal:7700") || !strings.Contains(out, "billing") {
			t.Fatalf("unexpected snippet for %s:\n%s", h, out)
		}
	}
	for _, svc := range []string{"systemd", "launchd"} {
		out := renderServiceTemplate(svc, "/var/lib/seigo")
		if !strings.Contains(out, "/var/lib/seigo") || !strings.Contains(out, "seigo") {
			t.Fatalf("unexpected service template for %s:\n%s", svc, out)
		}
	}
	if code := cmdInit([]string{"--harness", "unknown-harness"}); code != 2 {
		t.Fatalf("expected exit 2 for unknown harness, got %d", code)
	}
}
