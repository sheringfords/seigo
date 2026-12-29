package main

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// The commands are in three tiers. The first is what most people need, and
// follows one change from the agent's request to its evidence. The others are
// under seigo admin (running Seigo) and seigo x (building on it).
//
// Every command also works without its tier, as it always did: scripts, CI jobs
// and harness configurations call seigo serve, seigo proxy and the like.

type tier int

const (
	core tier = iota
	admin
	extra
)

func (t tier) String() string { return [...]string{"", "admin", "x"}[t] }

type command struct {
	name    string
	tier    tier
	summary string
	usage   []string
	run     func([]string) int
}

// commands is a function, because help and the commands refer to each other.
func commands() []command {
	return []command{
		{"up", core, "start Seigo here, or see it work with --demo", []string{
			"seigo up --demo [--keep] [--port <n>]   (the whole way on this machine: no account, no Docker, nothing left behind)",
			"seigo up --init-tokens [--env-file <file>]   (make the tokens that seigo.yaml names, and end)",
			"seigo up [--env-file <file>] [serve flags]   (check seigo.yaml, read the tokens and serve)"}, cmdUp},
		{"connect", core, "print the configuration that connects an agent harness", []string{
			"seigo connect [--target <name>] [--harness claude|codex|cursor|mcp|http] [--server <url>] [--stdio]"}, cmdConnect},
		{"changes", core, "list what waits for you, and what happened lately", []string{
			"seigo changes [--all] [--json] [--limit 10] [--server <url> | --state <dir>]"}, cmdChanges},
		{"show", core, "show one change: what it does, why it waits, what is known", []string{
			"seigo show <id> [--json] [--server <url> | --state <dir>]"}, cmdShow},
		{"approve", core, "let a held call through, or promote a shadow session", []string{
			`seigo approve <run-id> [--actor "..."] [--state <dir>]   (a call that seigo proxy or seigo wrap holds; asks at a terminal)`,
			"seigo approve <run-id> --server <url>   (a call that a server holds; operator token in SEIGO_TOKEN)",
			"seigo approve <session> [--witness <signature>] [--server <url>]   (promote a verified shadow session; its stewards only; asks at a terminal, or names the witness that you looked at)"}, cmdApprove},
		{"deny", core, "refuse a held call, or discard a shadow session", []string{
			`seigo deny <id> [--reason "..."] [--server <url> | --state <dir>]`}, cmdDeny},
		{"verify", core, "check evidence offline, or verify a shadow session", []string{
			"seigo verify <proof.json> [--key signing.pub]... [--merkle attestation.json] [--merkle-head <hex>]",
			"seigo verify <proof.json> --key-history <keys.json> --anchor <log> --anchor-proof <file>   (every event is in the anchor log)",
			"seigo verify <witness.json> --key <signing.pub | key_id=base64>",
			"seigo verify <run-id>   (the signed record of a run in the local state directory)",
			"seigo verify <session>   (run a shadow session's checks on its server; operators only, if the app has a verify command)"}, cmdVerify},
		{"doctor", core, "check this installation", []string{
			"seigo doctor [--state <dir>]",
			"seigo doctor --verify-first-op   (send one operation the whole way: gate, approval, retry, evidence; --target and --tool use a running server)",
			"seigo doctor --remote [--server http://127.0.0.1:7700]   (check a running server for unattended agents; token in SEIGO_TOKEN)"}, cmdDoctor},
		{"policy", core, "test policy rules against fixtures", []string{
			"seigo policy test [--json] [--allow-blind-spots] <policy.yaml> <fixtures.json>"}, cmdPolicy},
		{"config", core, "explain what seigo.yaml means", []string{
			"seigo config explain [--json] [--yaml] [<file>]   (who reaches what, which defaults apply, where secrets are expected)",
			"seigo config check [<file>]"}, cmdConfig},

		{"serve", admin, "run the control plane and proxy", []string{
			"seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--tls-cert <pem> --tls-key <pem> [--mtls-client-ca <pem>]] [--trust-upstream-tls] [--agent-uid <uid|name>] [--authority-checkpoint <file>] [--anchor-file <log>] [--anchor-url <url>] [--anchor-interval 5m]   (tokens in SEIGO_AGENT_TOKEN and SEIGO_OPERATOR_TOKEN, or as seigo.yaml names them)",
			"seigo serve --insecure-local-dev   (no tokens: everybody on this machine is an operator; loopback IP address only)"}, cmdServe},
		{"init", admin, "write a starter seigo.yaml, a harness recipe or a service", []string{
			"seigo init [--harness claude|codex|cursor|openclaw|t3code|rex|executor [--write]] [--service launchd|systemd] [--state <dir>]"}, cmdInit},
		{"run", admin, "run an action of seigo.yaml", []string{
			"seigo run <action> [--key <idempotency-key>] [--input k=v ...] [--approve] [--state <dir>] [--webhook <url>]"}, cmdRun},
		{"status", admin, "print one run", []string{"seigo status <run-id> [--state <dir>]"}, cmdStatus},
		{"list", admin, "list runs", []string{"seigo list [--limit N] [--state <dir>]"}, cmdList},
		{"reconcile", admin, "settle a run whose outcome is unknown", []string{
			`seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]`,
			"seigo reconcile --auto <run-id>"}, cmdReconcile},
		{"watch", admin, "follow events", []string{
			"seigo watch [--interval 500ms] [--json] [--from-start] [--state <dir>]",
			"seigo watch --osc7501 [--server http://127.0.0.1:7700]   (show runs as terminal status; token in SEIGO_TOKEN)"}, cmdWatch},
		{"tx", admin, "transactions of several steps", []string{
			"seigo tx <begin|step|attach|commit-step|commit|compensate|status|list> <tx-id> [flags]",
			`seigo tx repair <tx-id> --step <failed-step> --reason "..." [--plan] [--allow-unverified] [--accept-orphans]`,
			`seigo tx resolve <tx-id> --step <held-step> --outcome <applied|not_applied> --reason "..."`}, cmdTx},
		{"quarantine", admin, "stop an agent or a run", []string{
			`seigo quarantine <agent-or-run-id> [--reason "..."] [--state <dir>] [--dsn <dsn>]`}, cmdQuarantine},
		{"proof", admin, "export the signed record of a run", []string{
			"seigo proof <run-id> [--format terminal|markdown|json] [--state <dir>]"}, cmdProof},
		{"witness", admin, "export or verify an Execution Witness", []string{
			"seigo witness export --run <id> [--session <id>] [--format standalone|in-toto] [--out <file>]",
			"seigo witness verify <file> --key <key_id>=<base64> [--mod-proof]",
			"seigo witness key"}, cmdWitness},
		{"key", admin, "encrypt or change the signing key, and keep its history", []string{
			"seigo key show",
			"seigo key encrypt --passphrase-file <file>",
			"seigo key rotate",
			"seigo key compromised <key-id> --at <time> [--anchor <log>]...",
			"seigo key history"}, cmdKey},
		{"anchor", admin, "keep signed roots of the event log outside of the server", []string{
			"seigo anchor publish [--file <log>] [--url <https://...>] [--new-log]",
			"seigo anchor prove <run-id>",
			"seigo anchor check <log>... --key-history <keys.json>"}, cmdAnchor},
		{"probe", admin, "check a probe pack against lying answers, and sign it", []string{
			"seigo probe verify <pack.yaml> [--json] [--attest <file>] [--state <dir>]"}, cmdProbe},
		{"receipt", admin, "verify an execution receipt", []string{
			"seigo receipt verify <receipt.json> --trusted-key <pub.pem> [--require-terminal]"}, cmdReceipt},
		{"manifest", admin, "review and pin the tools of an MCP target", []string{
			"seigo manifest <show|diff|approve> <target> [--digest <tm1:digest>] [--server <url> | --state <dir>]"}, cmdManifest},
		{"memory", admin, "revoke a memory origin, or see its influence", []string{
			"seigo memory <revoke|influence> <origin> [--server <url>]"}, cmdMemory},

		{"proxy", extra, "gate a stdio MCP server", []string{
			"seigo proxy [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--trust-tool-annotations] [--passthrough-methods m1,m2] [--policy-default deny|require_approval|allow] [--timeout 60s] [--principal <name>] [--session-id <id> --epoch <n> [--branch-id main]] [--resource-key <key>] [--webhook <url>] -- <downstream-mcp-cmd> [args...]"}, cmdProxy},
		{"wrap", extra, "the harness entry for seigo proxy", []string{
			"seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] [--policy-default deny|require_approval|allow] -- <mcp-cmd> [args...]"}, cmdWrap},
		{"mcp", extra, "offer the actions of seigo.yaml as MCP tools", []string{"seigo mcp [--state <dir>]"}, cmdMCP},
		{"shadow", extra, "rehearse a change on copies of production", []string{
			"seigo shadow <create|changes|verify|promote|status|discard|check-receipt|...>"}, cmdShadow},
		{"verifier", extra, "run shadow verification on another host", []string{"seigo verifier <keygen|serve|enroll|revoke>"}, cmdVerifier},
		{"evidence", extra, "sign an external test engine's result", []string{"seigo evidence <keygen|sign>"}, cmdEvidence},
		{"codemode", extra, "gate each tool call of model-written programs", []string{"seigo codemode serve"}, cmdCodemode},
		{"inference", extra, "vLLM and SGLang priorities and drafted reads", []string{"seigo inference serve"}, cmdInference},
		{"example-target", extra, "the harmless target of a new seigo.yaml", []string{"seigo example-target [--listen 127.0.0.1:7701]"}, cmdExampleTarget},
	}
}

func findCommand(name string) (command, bool) {
	all := commands()
	i := slices.IndexFunc(all, func(c command) bool { return c.name == name })
	if i < 0 {
		return command{}, false
	}
	return all[i], true
}

func dispatch(args []string) int {
	name, rest := args[0], args[1:]
	switch name {
	case "-h", "--help", "help":
		return helpFor(rest)
	case "--version", "version":
		fmt.Printf("seigo %s\n", version)
		return 0
	case demoAppCommand: // the demo's billing app, see demo_app.go
		return cmdDemoApp(rest)
	case admin.String(), extra.String():
		t := admin
		if name == extra.String() {
			t = extra
		}
		if len(rest) == 0 || slices.Contains([]string{"-h", "--help", "help"}, rest[0]) {
			printTier(os.Stdout, t)
			if len(rest) == 0 {
				return 2
			}
			return 0
		}
		c, ok := findCommand(rest[0])
		if ok && c.tier == t {
			return c.run(rest[1:])
		}
		fmt.Fprintf(os.Stderr, "unknown command: %s %s\n", name, rest[0])
		if ok {
			fmt.Fprintf(os.Stderr, "it is %s\n", c.path())
		}
		return 2
	}
	if c, ok := findCommand(name); ok {
		return c.run(rest)
	}
	fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", name)
	printHelp(os.Stderr)
	return 2
}

func (c command) path() string {
	return strings.Join(strings.Fields("seigo "+c.tier.String()+" "+c.name), " ")
}

func helpFor(args []string) int {
	switch {
	case len(args) == 0:
		printHelp(os.Stdout)
		return 0
	case args[0] == "--all" || args[0] == "all":
		fmt.Println("All commands. Those of admin and x also work without that word.")
		for _, c := range commands() {
			printUsage(os.Stdout, c)
		}
		return 0
	case args[0] == admin.String():
		printTier(os.Stdout, admin)
		return 0
	case args[0] == extra.String():
		printTier(os.Stdout, extra)
		return 0
	}
	if c, ok := findCommand(args[0]); ok {
		fmt.Printf("%s: %s\n", c.path(), c.summary)
		printUsage(os.Stdout, c)
		fmt.Printf("\nFlags: seigo %s --help\n", c.name)
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown command: %s\n", args[0])
	return 2
}

func printUsage(w io.Writer, c command) {
	for _, u := range c.usage {
		fmt.Fprintf(w, "  %s\n", u)
	}
}

func printSummaries(w io.Writer, t tier) {
	for _, c := range commands() {
		if c.tier == t {
			fmt.Fprintf(w, "  %-15s %s\n", c.name, c.summary)
		}
	}
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `Seigo stands between your agents and production. Every call is a change that
you can hold, decide, repeat safely and prove.

Usage: seigo [--state <dir>] [--webhook <url>] [--dsn <dsn>] <command> [args...]

`)
	printSummaries(w, core)
	fmt.Fprint(w, `
Start with:  seigo up --demo
More:        seigo help <command>, seigo help admin, seigo help x, seigo help --all
`)
}

func printTier(w io.Writer, t tier) {
	about := "running Seigo"
	if t == extra {
		about = "building on Seigo"
	}
	fmt.Fprintf(w, "seigo %s: commands for %s. Each also works without \"%s\".\n\n", t, about, t)
	printSummaries(w, t)
	fmt.Fprint(w, "\nMore: seigo help <command>\n")
}
