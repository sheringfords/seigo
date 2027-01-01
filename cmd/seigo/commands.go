package main

import (
	"fmt"
	"io"
	"os"
	"slices"
)

// The first help page has six lines, which follow one change from the setup to its
// evidence. Everything else is under seigo admin, in three groups: running Seigo,
// building on it, and what is kept for older setups.
//
// Every command also works without a word in front, as it always did: scripts, CI jobs
// and harness configurations call seigo serve, seigo proxy and the like. Up to
// version 1.4 seigo x had a part of the commands, and it still takes them.

type tier int

const (
	core tier = iota
	admin
	extra
	legacy
)

const (
	adminWord = "admin"
	extraWord = "x"
)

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
		{"init", core, "write a starter seigo.yaml, and connect a harness", []string{
			"seigo init [--harness claude|codex|cursor|openclaw|t3code|rex|executor [--write]] [--service launchd|systemd] [--state <dir>]"}, cmdInit},
		{"up", core, "start Seigo here, or see it work with --demo", []string{
			"seigo up --demo [--keep] [--port <n>]   (the whole way on this machine: no account, no Docker, nothing left behind)",
			"seigo up --init-tokens [--env-file <file>]   (make the tokens that seigo.yaml names, and end)",
			"seigo up [--json] [--env-file <file>] [serve flags]   (check seigo.yaml, read the tokens and serve)"}, cmdUp},
		{"connect", core, "connect an agent harness to seigo serve", []string{
			"seigo connect [--target <name>] [--harness claude|codex|cursor|mcp-http|generic] [--server <url>] [--stdio]"}, cmdConnect},
		{"approve", core, "let a held call through, or promote a shadow session", []string{
			`seigo approve <run-id> [--actor "..."] [--state <dir>]   (a call that seigo proxy or seigo wrap holds; asks at a terminal)`,
			"seigo approve <run-id> --server <url>   (a call that a server holds; operator token in SEIGO_TOKEN)",
			"seigo approve <session> [--witness <signature>] [--server <url>]   (promote a verified shadow session; its stewards only; asks at a terminal, or names the witness that you looked at)",
			"seigo approve ... --json   (never asks: what needs a person is refused)"}, cmdApprove},
		{"deny", core, "refuse a held call, or discard a shadow session", []string{
			`seigo deny <id> [--json] [--reason "..."] [--server <url> | --state <dir>]`}, cmdDeny},
		{"changes", core, "list what waits for you, and what happened lately", []string{
			"seigo changes [--all] [--json] [--limit 10] [--server <url> | --state <dir>]"}, cmdChanges},
		{"verify", core, "check any evidence offline, or verify a shadow session", []string{
			"seigo verify <proof.json> [--key signing.pub]... [--merkle attestation.json] [--merkle-head <hex>]",
			"seigo verify <proof.json> --key-history <keys.json> --anchor <log> --anchor-proof <file>   (every event is in the anchor log)",
			"seigo verify <witness.json> --key <signing.pub | key_id=base64>",
			"seigo verify <receipt.json> --key <signing.pub> [--require-terminal]   (an execution receipt or a shadow receipt)",
			"seigo verify <anchor.log> --key-history <keys.json>",
			"seigo verify <probe-pack.yaml>   (against lying answers; seigo probe verify --attest signs it)",
			"seigo verify <run-id>   (the signed record of a run in the local state directory)",
			"seigo verify <session>   (run a shadow session's checks on its server; operators only, if the app has a verify command)",
			"seigo verify ... --json   (the verdict as one JSON value)"}, cmdVerify},
		{"shadow", core, "rehearse a change on copies of production", []string{
			"seigo shadow <create|changes|verify|promote|status|discard|check-receipt|...>"}, cmdShadow},

		{"serve", admin, "run the control plane and proxy", []string{
			"seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--tls-cert <pem> --tls-key <pem> [--mtls-client-ca <pem>]] [--trust-upstream-tls] [--agent-uid <uid|name>] [--authority-checkpoint <file>] [--unsafe-allow-fsync-off] [--anchor-file <log>] [--anchor-url <url>] [--anchor-interval 5m]   (tokens in SEIGO_AGENT_TOKEN and SEIGO_OPERATOR_TOKEN, or as seigo.yaml names them)",
			"seigo serve --insecure-local-dev   (no tokens: everybody on this machine is an operator; loopback IP address only)"}, cmdServe},
		{"show", admin, "show one change: what it does, why it waits, what is known", []string{
			"seigo show <id> [--json] [--server <url> | --state <dir>]"}, cmdShow},
		{"doctor", admin, "check this installation", []string{
			"seigo doctor [--state <dir>]",
			"seigo doctor --verify-first-op   (send one operation the whole way: gate, approval, retry, evidence; --target and --tool use a running server)",
			"seigo doctor --remote [--server http://127.0.0.1:7700]   (check a running server for unattended agents; token in SEIGO_TOKEN)"}, cmdDoctor},
		{"policy", admin, "test policy rules against fixtures", []string{
			"seigo policy test [--json] [--allow-blind-spots] <policy.yaml> <fixtures.json>"}, cmdPolicy},
		{"config", admin, "explain what seigo.yaml means", []string{
			"seigo config explain [--json] [--yaml] [<file>]   (who reaches what, which defaults apply, where secrets are expected)",
			"seigo config check [<file>]"}, cmdConfig},
		{"run", admin, "run an action of seigo.yaml", []string{
			"seigo run <action> --key <idempotency-key> [--input k=v ...] [--approve] [--json] [--state <dir>] [--webhook <url>]"}, cmdRun},
		{"status", admin, "print one run", []string{"seigo status <run-id> [--json] [--state <dir>]"}, cmdStatus},
		{"list", admin, "list runs", []string{"seigo list [--json] [--limit N] [--state <dir>]"}, cmdList},
		{"reconcile", admin, "settle a run whose outcome is unknown", []string{
			`seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."] [--generation N] [--json]`,
			"seigo reconcile --auto <run-id> [--json]"}, cmdReconcile},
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
			"seigo anchor check <log>... --key-history <keys.json>",
			"seigo anchor export --file <log> --out <dir> [--older-than 720h]",
			"seigo anchor prune <bundle>... --file <log> [--older-than 720h] [--dry-run]"}, cmdAnchor},
		{"probe", admin, "check a probe pack against lying answers, and sign it", []string{
			"seigo probe verify <pack.yaml> [--json] [--attest <file>] [--state <dir>]"}, cmdProbe},
		{"receipt", admin, "verify an execution receipt", []string{
			"seigo receipt verify <receipt.json> --trusted-key <pub.pem> [--require-terminal]"}, cmdReceipt},
		{"target", admin, "check that a target applies a key only once", []string{
			"seigo target verify-idempotency <target> (--tool <name> | --path </path>) --allow-effects [--json] [--read-tool <name> | --read-path </path>] [-- <server command>]   (REAL writes: use a test account)"}, cmdTarget},
		{"manifest", admin, "review and pin the tools of an MCP target", []string{
			"seigo manifest <show|diff|approve> <target> [--digest <tm1:digest>] [--server <url> | --state <dir>]"}, cmdManifest},
		{"memory", admin, "revoke a memory origin, or see its influence", []string{
			"seigo memory <revoke|influence> <origin> [--server <url>]"}, cmdMemory},

		{"mcp", extra, "offer the actions of seigo.yaml as MCP tools", []string{"seigo mcp [--state <dir>]"}, cmdMCP},
		{"verifier", extra, "run shadow verification on another host", []string{"seigo verifier <keygen|serve|enroll|revoke>"}, cmdVerifier},
		{"evidence", extra, "sign an external test engine's result", []string{"seigo evidence <keygen|sign>"}, cmdEvidence},
		{"codemode", extra, "gate each tool call of model-written programs", []string{"seigo codemode serve"}, cmdCodemode},
		{"inference", extra, "vLLM and SGLang priorities and drafted reads", []string{"seigo inference serve"}, cmdInference},
		{"example-target", extra, "the harmless target of a new seigo.yaml", []string{"seigo example-target [--listen 127.0.0.1:7701]"}, cmdExampleTarget},

		{"proxy", legacy, "gate a stdio MCP server, without seigo serve", []string{
			"seigo proxy [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--trust-tool-annotations] [--passthrough-methods m1,m2] [--policy-default deny|require_approval|allow] [--timeout 60s] [--principal <name>] [--session-id <id> --epoch <n> [--branch-id main]] [--resource-key <key>] [--webhook <url>] -- <downstream-mcp-cmd> [args...]"}, cmdProxy},
		{"wrap", legacy, "the harness entry for seigo proxy", []string{
			"seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] [--policy-default deny|require_approval|allow] -- <mcp-cmd> [args...]"}, cmdWrap},
	}
}

// startAlias is another name of seigo up.
const startAlias = "start"

func findCommand(name string) (command, bool) {
	if name == startAlias {
		name = "up"
	}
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
	case adminWord, extraWord:
		if len(rest) == 0 || slices.Contains([]string{"-h", "--help", "help"}, rest[0]) {
			printAdmin(os.Stdout)
			if len(rest) == 0 {
				return 2
			}
			return 0
		}
		c, ok := findCommand(rest[0])
		if ok && c.under(name) {
			return c.run(rest[1:])
		}
		if wantsJSON(args) {
			return unknownCommand(name + " " + rest[0])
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
	if wantsJSON(args) {
		return unknownCommand(name)
	}
	fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", name)
	printHelp(os.Stderr)
	return 2
}

// unknownCommand is the answer with --json.
func unknownCommand(name string) int {
	a := newReply(name, "", []string{"--json"})
	return a.fail(problem{Code: codeUsage, Error: "unknown command: " + name, ExitCode: 2, NextAction: &nextAction{By: byAgent, Command: "seigo help --all"}})
}

func (c command) path() string {
	if c.tier == core {
		return "seigo " + c.name
	}
	return "seigo " + adminWord + " " + c.name
}

// under reports whether the command also goes with the word in front of it. init and
// shadow had one before they came to the first page.
func (c command) under(word string) bool {
	if word == extraWord {
		return c.tier == extra || c.tier == legacy || c.name == "shadow"
	}
	return c.tier != core || c.name == "init"
}

func helpFor(args []string) int {
	switch {
	case len(args) == 0:
		printHelp(os.Stdout)
		return 0
	case args[0] == "--all" || args[0] == "all":
		fmt.Println("All commands. Those of admin also work without that word.")
		for _, c := range commands() {
			printUsage(os.Stdout, c)
		}
		return 0
	case args[0] == adminWord || args[0] == extraWord:
		printAdmin(os.Stdout)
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
you can hold, rehearse, send once and prove.

Usage: seigo [--state <dir>] [--webhook <url>] [--dsn <dsn>] <command> [args...]

  init      write a starter seigo.yaml, and connect a harness
  up        start Seigo here, or see it work with --demo   (also: start)
  connect   connect an agent harness to seigo serve
  approve   decide about what waits                        (also: deny, changes)
  verify    check any evidence offline: proof, receipt, witness, anchor log, probe pack
  shadow    rehearse a change on copies of production

Start with:        seigo up --demo
Running Seigo:     seigo admin
One command, all:  seigo help <command>, seigo help --all
`)
}

func printAdmin(w io.Writer) {
	fmt.Fprint(w, "seigo admin: every other command. Each also works without \"admin\".\n")
	for _, g := range []struct {
		title string
		tier
	}{{"Running Seigo", admin}, {"Building on it", extra}, {"For older setups (use seigo serve and seigo connect --stdio instead)", legacy}} {
		fmt.Fprintf(w, "\n%s:\n", g.title)
		printSummaries(w, g.tier)
	}
	fmt.Fprint(w, "\nMore: seigo help <command>\n")
}
