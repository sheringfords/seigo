package main

import (
	"bytes"
	"encoding/xml"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/statedir"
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
	res := statedir.Resolve(wd, resolveStateFlag(*stateFlag))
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

	next := []string{
		"See the whole path work, with a server and a target of its own: seigo doctor --verify-first-op",
		"Give agents and operators a token each: export SEIGO_AGENT_TOKEN=$(openssl rand -hex 24) SEIGO_OPERATOR_TOKEN=$(openssl rand -hex 24)",
	}
	if createdCfg {
		next = append(next, "Start the harmless target that seigo.yaml points to, in a terminal of its own: seigo example-target")
	}
	next = append(next, "Start the server, here: seigo serve --state "+shellQuote(stateDir))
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
		next = append(next, wiring.next...)
		warnMissingTarget(wd, *serverFlag, *targetFlag)
	}
	if service != "" {
		text, steps := renderServiceTemplate(service, seigoProgram(), wd, stateDir)
		fmt.Printf("\n%s", text)
		next = append(next, steps...)
	}
	fmt.Println("\nNext:")
	for i, step := range next {
		fmt.Printf("  %d. %s\n", i+1, step)
	}
	return 0
}

// warnMissingTarget says when the server on this machine would answer the
// harness with 404.
func warnMissingTarget(wd, server, target string) {
	u, err := url.Parse(server)
	if err != nil || !config.LoopbackHost(u.Hostname()) {
		return // another machine's seigo.yaml decides
	}
	cfg, err := config.Load(filepath.Join(wd, config.DefaultConfigFile))
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nwarning: %v\n", err)
		return
	}
	if _, ok := cfg.Targets[target]; !ok {
		fmt.Fprintf(os.Stderr, "\nwarning: seigo.yaml has no target %q, so every call of the harness would fail. Add it under targets:, or choose one with --target.\n", target)
	}
}

// seigoProgram is where a service finds seigo.
func seigoProgram() string {
	if p, err := exec.LookPath("seigo"); err == nil {
		if p, err = filepath.Abs(p); err == nil {
			return p
		}
	}
	return "/usr/local/bin/seigo"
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
		return fmt.Sprintf(`# Claude Code (~/.claude.json or .mcp.json): zero local target secrets:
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
		return fmt.Sprintf(`# Codex CLI (~/.codex/config.toml): zero local target secrets:
[mcp_servers.seigo_%s]
command = "seigo"
args = ["connect", "--stdio", "--server", "%s", "--target", "%s"]
env_vars = ["SEIGO_TOKEN"]
`, target, serverURL, target)
	case "cursor":
		return fmt.Sprintf(`# Cursor (.cursor/mcp.json): zero local target secrets:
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
		return fmt.Sprintf(`# OpenClaw (openclaw.json): zero local target secrets:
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

// renderServiceTemplate prints a service that runs seigo serve in wd, where its
// seigo.yaml is. No token goes into it: both kinds read a file that only the
// service's user can read, and do not start without it.
func renderServiceTemplate(kind, program, wd, stateDir string) (text string, next []string) {
	tokens := func(file, sudo string) string {
		return fmt.Sprintf(`Make the tokens: %ssh -c 'umask 077; mkdir -p "$(dirname "$0")"; printf "SEIGO_AGENT_TOKEN=%%s\nSEIGO_OPERATOR_TOKEN=%%s\n" "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > "$0"' %s`, sudo, file)
	}
	switch kind {
	case "systemd":
		unit := fmt.Sprintf(`# /etc/systemd/system/seigo.service
[Unit]
Description=Seigo Execution Substrate Control Plane
After=network-online.target

[Service]
Type=simple
# Without this file, or without both tokens in it, the service does not start.
EnvironmentFile=/etc/seigo/seigo.env
ExecStartPre=/bin/sh -c 'test -n "$$SEIGO_AGENT_TOKEN" && test -n "$$SEIGO_OPERATOR_TOKEN"'
WorkingDirectory=%s
ExecStart="%s" serve --listen 127.0.0.1:7700 --state "%s"
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths="%s"

[Install]
WantedBy=multi-user.target
`, strings.ReplaceAll(wd, "%", "%%"), systemdArg(program), systemdArg(stateDir), systemdEscape(stateDir))
		return unit, []string{
			tokens("/etc/seigo/seigo.env", "sudo "),
			"Save the unit above, add User= with an account that owns the state directory, and run: sudo systemctl enable --now seigo",
		}
	case "launchd":
		x := func(s string) string {
			var b bytes.Buffer
			_ = xml.EscapeText(&b, []byte(s))
			return b.String()
		}
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!-- ~/Library/LaunchAgents/dev.seigo.serve.plist -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.seigo.serve</string>
  <!-- The tokens come from ~/.config/seigo/server.env. Without both, it does not start. -->
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>%s</string>
    <string>%s</string>
    <string>%s</string>
  </array>
  <key>WorkingDirectory</key>
  <string>%s</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>30</integer>
</dict>
</plist>
`, x(launchdScript), x(program), x(stateDir), x(wd))
		return plist, []string{
			tokens("~/.config/seigo/server.env", ""),
			"Save the plist above and run: launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.seigo.serve.plist",
		}
	default:
		return "", nil
	}
}

const launchdScript = `set -eu; . "$HOME/.config/seigo/server.env"; : "${SEIGO_AGENT_TOKEN:?}" "${SEIGO_OPERATOR_TOKEN:?}"; export SEIGO_AGENT_TOKEN SEIGO_OPERATOR_TOKEN; exec "$0" serve --listen 127.0.0.1:7700 --state "$1"`

// systemdEscape keeps a path from being read as a specifier or an escape.
func systemdEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%").Replace(s)
}

func systemdArg(s string) string { return strings.ReplaceAll(systemdEscape(s), "$", "$$") }
