package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	stateFlag := fs.String("state", "", "shared state directory (defaults to git common dir or .seigo)")
	harnessFlag := fs.String("harness", "", "generate zero-secret wiring for: "+strings.Join(recipeHarnesses, "|"))
	writeFlag := fs.Bool("write", false, "also write the --harness recipe into this directory, if it is a project file (claude, rex, executor); existing files are never changed")
	serverFlag := fs.String("server", "http://127.0.0.1:7700", "Seigo server URL used in generated harness snippets")
	targetFlag := fs.String("target", "default", "configured target name used in generated harness snippets")
	serviceFlag := fs.String("service", "", "optional daemon template to print: launchd|systemd")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	harness := strings.ToLower(strings.TrimSpace(*harnessFlag))
	var wiring recipe
	if harness != "" {
		if !slices.Contains(recipeHarnesses, harness) {
			fmt.Fprintf(os.Stderr, "error: unsupported --harness %q (expected one of %s)\n", harness, strings.Join(recipeHarnesses, ", "))
			return 2
		}
		var err error
		if wiring, err = newRecipe(harness, strings.TrimSpace(*serverFlag), strings.TrimSpace(*targetFlag)); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
	} else if *writeFlag {
		fmt.Fprintln(os.Stderr, "error: --write needs --harness")
		return 2
	}
	service := strings.ToLower(strings.TrimSpace(*serviceFlag))
	if service != "" && service != "launchd" && service != "systemd" {
		fmt.Fprintf(os.Stderr, "error: unsupported --service %q (expected launchd or systemd)\n", service)
		return 2
	}

	wd := workDir()
	res := config.ResolveStateDir(wd, resolveStateFlag(*stateFlag))
	stateDir := res.Dir

	createdCfg, err := config.WriteStarter(wd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	id, createdKey, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	st, err := store.Open(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	_ = st.Close()

	if createdCfg {
		fmt.Printf("Created %s\n", filepath.Join(wd, config.DefaultConfigFile))
	} else {
		fmt.Printf("Kept existing %s\n", filepath.Join(wd, config.DefaultConfigFile))
	}
	if createdKey {
		fmt.Printf("Created Ed25519 signing key (%s) in %s\n", id.KeyID, stateDir)
	} else {
		fmt.Printf("Loaded existing Ed25519 signing key (%s)\n", id.KeyID)
	}
	fmt.Printf("Initialized SQLite store (WAL mode) at %s (source=%s)\n", filepath.Join(stateDir, store.DBFilename), res.Source)

	if harness != "" {
		fmt.Println()
		fmt.Print(wiring.text)
		if *writeFlag {
			fmt.Println()
			if err := wiring.write(wd, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
		}
		fmt.Println("\nNext:")
		for i, step := range wiring.next {
			fmt.Printf("  %d. %s\n", i+1, step)
		}
	}
	if service != "" {
		fmt.Println()
		fmt.Print(renderServiceTemplate(service, stateDir))
	}
	return 0
}

func renderHarnessSnippet(harness, serverURL, target string) string {
	if serverURL == "" {
		serverURL = "http://127.0.0.1:7700"
	}
	if target == "" {
		target = "default"
	}
	switch harness {
	case "claude":
		return fmt.Sprintf(`# Claude Code (~/.claude.json or .mcp.json) — zero local target secrets:
{
  "mcpServers": {
    "seigo-%s": {
      "command": "seigo",
      "args": ["connect", "--stdio", "--server", "%s", "--target", "%s"],
      "env": {
        "SEIGO_TOKEN": "${SEIGO_TOKEN}"
      }
    }
  }
}
`, target, serverURL, target)
	case "codex":
		return fmt.Sprintf(`# Codex CLI (~/.codex/config.toml) — zero local target secrets:
[mcp_servers.seigo_%s]
command = "seigo"
args = ["connect", "--stdio", "--server", "%s", "--target", "%s"]
env_vars = ["SEIGO_TOKEN"]
`, target, serverURL, target)
	case "cursor":
		return fmt.Sprintf(`# Cursor (.cursor/mcp.json) — zero local target secrets:
{
  "mcpServers": {
    "seigo-%s": {
      "command": "seigo",
      "args": ["connect", "--stdio", "--server", "%s", "--target", "%s"],
      "env": {
        "SEIGO_TOKEN": "${env:SEIGO_TOKEN}"
      }
    }
  }
}
`, target, serverURL, target)
	case "openclaw":
		return fmt.Sprintf(`# OpenClaw (openclaw.json) — zero local target secrets:
{
  "tools": {
    "mcp": {
      "seigo-%s": {
        "transport": "streamable-http",
        "url": "%s/mcp/%s",
        "headers": {
          "Authorization": "Bearer ${SEIGO_TOKEN}"
        }
      }
    }
  }
}
`, target, serverURL, target)
	case "t3code":
		return t3Recipe(serverURL, target)
	case "rex":
		return rexRecipe(serverURL)
	default:
		return ""
	}
}

func renderServiceTemplate(kind, stateDir string) string {
	switch kind {
	case "systemd":
		return fmt.Sprintf(`# /etc/systemd/system/seigo.service
[Unit]
Description=Seigo Execution Substrate Control Plane
After=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/seigo/seigo.env
ExecStart=/usr/local/bin/seigo serve --listen 127.0.0.1:7700 --state %s
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=%s

[Install]
WantedBy=multi-user.target
`, stateDir, stateDir)
	case "launchd":
		return fmt.Sprintf(`<!-- ~/Library/LaunchAgents/dev.seigo.serve.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.seigo.serve</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/seigo</string>
    <string>serve</string>
    <string>--listen</string>
    <string>127.0.0.1:7700</string>
    <string>--state</string>
    <string>%s</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>SEIGO_AGENT_TOKEN</key>
    <string>REPLACE_WITH_AGENT_TOKEN</string>
    <key>SEIGO_OPERATOR_TOKEN</key>
    <string>REPLACE_WITH_OPERATOR_TOKEN</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
`, stateDir)
	default:
		return ""
	}
}
