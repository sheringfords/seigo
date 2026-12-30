package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/server"
)

const configUsage = `usage: seigo config explain [--json] [--yaml] [<file>]
   or: seigo config check [<file>]

explain compiles seigo.yaml and shows who reaches what, which defaults apply and
where secrets are expected. It never shows the value of a secret field, or the
user, password, query values and fragment of a URL. It cannot recognize a secret
in free text, such as a URL path or a command. Exit codes: 0 the file is valid, 1
it is not, 2 usage.`

func cmdConfig(args []string) int {
	// seigo up reads this file too, so what it sets counts as set.
	if err := loadDefaultEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	return runConfigCmd(args, os.Stdout, os.Stderr)
}

func runConfigCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int { fmt.Fprintln(stderr, configUsage); return 2 }
	if len(args) == 0 || args[0] != "explain" && args[0] != "check" {
		return usage()
	}
	fs := flag.NewFlagSet("config "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON (explain)")
	asYAML := fs.Bool("yaml", false, "print only the compiled file, as version 1 without secrets (explain)")
	files, err := parseAround(fs, args[1:])
	if err != nil {
		return 2
	}
	if len(files) > 1 || args[0] == "check" && (*asJSON || *asYAML) || *asJSON && *asYAML {
		return usage()
	}
	path := filepath.Join(workDir(), config.DefaultConfigFile)
	if len(files) == 1 {
		path = files[0]
	}
	e, err := config.Explain(path)
	var loaded *config.Config
	if err == nil {
		// What seigo serve checks besides.
		if loaded, err = config.Load(path); err == nil {
			err = server.CheckLabels(loaded)
		}
	}
	if err != nil {
		why := config.RedactText(err.Error())
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"ok": false, "error": why})
		}
		fmt.Fprintf(stderr, "error: %s\n", why)
		return 1
	}
	switch {
	case args[0] == "check":
		fmt.Fprintf(stdout, "OK    %s (version %d, %d targets, %d agents)\n", path, e.Version, len(e.Targets), len(e.Agents))
		noteKeys(loaded, stdout)
	case *asYAML:
		fmt.Fprint(stdout, e.Effective)
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			OK bool `json:"ok"`
			*config.Explanation
		}{true, e})
	default:
		explain(stdout, e)
	}
	return 0
}

func explain(w io.Writer, e *config.Explanation) {
	p := func(format string, args ...any) {
		for i, a := range args {
			if s, ok := a.(string); ok {
				args[i] = change.Text(s)
			}
		}
		fmt.Fprintf(w, format, args...)
	}
	list := func(names []string, none string) string {
		if len(names) == 0 {
			return none
		}
		return strings.Join(names, ", ")
	}
	p("%s (version %d)\n", e.File, e.Version)
	if e.Project != "" {
		p("Project: %s\n", e.Project)
	}
	if e.DefaultDeny {
		p("Access:  an agent reaches only what is granted to it\n")
	} else {
		p("Access:  every agent reaches every target\n")
	}
	p("\nAgents\n")
	for _, a := range e.Agents {
		p("  %-18s -> %s", a.Name, list(a.Targets, "nothing"))
		if len(a.Apps) > 0 {
			p("; shadow apps: %s", list(a.Apps, ""))
		}
		if a.Tenant != "" {
			p("; tenant %s", a.Tenant)
		}
		p("\n")
	}
	if len(e.Agents) == 0 {
		p("  none in the file\n")
	}
	p("\nOperators\n  %s\n", list(names(e.Operators), "none in the file"))
	p("\nTargets\n")
	for _, t := range e.Targets {
		p("  %s", t.Name)
		if t.Template != "" {
			p(" (%s)", t.Template)
		}
		if t.Worker {
			p(", carried out by workers through /v1/effects\n")
		} else {
			p(" at %s\n", t.BaseURL)
		}
		p("    agents:    %s\n", list(t.Agents, "none"))
		if t.Writes == nil {
			p("    writes:    all routes\n")
		} else {
			p("    writes:    %s\n", list(t.Writes, "none"))
		}
		if t.Tools == nil {
			p("    MCP tools: all\n")
		} else if len(t.Tools) > 0 {
			p("    MCP tools: %s\n", list(t.Tools, ""))
		}
		p("    approval:  %s\n", t.Approval)
		p("    intent:    %s\n", t.Intent)
		if len(t.DenyIf) > 0 {
			p("    denied if: %s\n", strings.Join(t.DenyIf, " or "))
		}
		p("    probe:     %s\n", t.Probe)
		if t.ShadowOnly {
			p("    writes only through a promoted shadow session\n")
		}
	}
	if len(e.Targets) == 0 {
		p("  none\n")
	}
	if len(e.ShadowApps) > 0 {
		p("\nShadow apps\n")
	}
	for _, a := range e.ShadowApps {
		p("  %s (tenant %s)\n", a.Name, a.Tenant)
		p("    stewards:            %s\n", list(a.Stewards, "none"))
		if len(a.Command) > 0 {
			p("    verified by:         %s\n", strings.Join(a.Command, " "))
			p("    verifier_test_paths: %s\n", list(a.TestPaths, "none"))
			if len(a.AbsentTestPaths) > 0 {
				p("    verifier_absent_test_paths: %s\n", list(a.AbsentTestPaths, "none"))
			}
		}
	}
	p("\nSecrets (where they are expected; values are never shown)\n")
	for _, s := range e.Secrets {
		p("  %-34s %-12s %s\n", s.Source, s.Status, s.For)
	}
	if len(e.Secrets) == 0 {
		p("  none\n")
	}
	if len(e.Defaults) > 0 {
		p("\nFilled in\n")
		for _, n := range e.Defaults {
			p("  %s = %s\n      %s\n", n.Path, n.Value, n.Why)
		}
	}
	for _, x := range e.Warnings {
		p("\nwarning: %s", x)
	}
	if len(e.Warnings) > 0 {
		p("\n")
	}
	p("\nThe compiled file: seigo config explain --yaml\n")
}

func names(ps []config.PrincipalAccess) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return out
}
