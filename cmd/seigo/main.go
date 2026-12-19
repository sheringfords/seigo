package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/mcp"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
)

const version = "0.2.0-alpha.1"

type inputList []string

func (l *inputList) String() string { return strings.Join(*l, ",") }
func (l *inputList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage()
		return 0
	case "--version", "version":
		fmt.Printf("seigo %s\n", version)
		return 0
	case "init":
		return cmdInit(args[1:])
	case "run":
		return cmdRun(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "list":
		return cmdList(args[1:])
	case "reconcile":
		return cmdReconcile(args[1:])
	case "proof":
		return cmdProof(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Print(`Seigo — Safe execution boundary for consequential actions (Action -> Run -> Proof)

Usage:
  seigo init
  seigo run <action> [--key <idempotency-key>] [--input k=v ...] [--approve]
  seigo status <run-id>
  seigo list [--limit N]
  seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
  seigo reconcile --auto <run-id>
  seigo proof <run-id> [--format terminal|markdown|json]
  seigo verify <proof.json>
  seigo mcp
  seigo proxy [--scope <name>] [--read-only-tools t1,t2] [--timeout 60s] -- <downstream-mcp-cmd> [args...]
`)
}

func workDir() string {
	if d := strings.TrimSpace(os.Getenv("SEIGO_WORKDIR")); d != "" {
		return d
	}
	wd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return wd
}

func openEngine() (*engine.Engine, func(), error) {
	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%w (run `seigo init` first)", err)
	}
	stateDir := filepath.Join(wd, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(stateDir)
	if err != nil {
		return nil, nil, err
	}
	eng := engine.New(cfg, st, id, wd)
	return eng, func() { _ = st.Close() }, nil
}

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	wd := workDir()
	stateDir := filepath.Join(wd, config.DefaultStateDir)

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
	fmt.Printf("Initialized SQLite store (WAL mode) at %s\n", filepath.Join(stateDir, store.DBFilename))
	return 0
}

func cmdRun(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: seigo run <action> [--key <idempotency-key>] [--input k=v ...] [--approve]")
		return 2
	}
	actionName := args[0]

	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	key := fs.String("key", "", "stable business idempotency key (optional; auto-derived from action+inputs if omitted)")
	approve := fs.Bool("approve", false, "explicitly approve an action requiring approval")
	actor := fs.String("actor", "", "actor name recorded in signed proof events")
	var rawInputs inputList
	fs.Var(&rawInputs, "input", "action input as key=value (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	inputs := make(map[string]string, len(rawInputs))
	for _, item := range rawInputs {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			fmt.Fprintf(os.Stderr, "error: invalid --input %q (expected key=value)\n", item)
			return 2
		}
		inputs[strings.TrimSpace(k)] = v
	}

	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	res, err := eng.Run(context.Background(), engine.RunRequest{
		ActionName:     actionName,
		IdempotencyKey: *key,
		Inputs:         inputs,
		Approve:        *approve,
		Actor:          *actor,
	})
	if err != nil {
		if errors.Is(err, engine.ErrBlindReplayBlocked) && res != nil {
			fmt.Fprintf(os.Stderr, "BLOCKED: %v\n", err)
			return 3
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	r := res.Run
	if res.Deduplicated {
		fmt.Printf("Deduplicated existing Run %s (no re-execution)\n", r.ID)
	}
	fmt.Printf("Run ID:          %s\n", r.ID)
	fmt.Printf("Action:          %s\n", r.ActionName)
	fmt.Printf("Idempotency Key: %s\n", r.IdempotencyKey)
	fmt.Printf("State:           %s\n", r.State)
	if r.ExitCode != nil {
		fmt.Printf("Exit Code:       %d\n", *r.ExitCode)
	}
	if r.TargetOutput != "" {
		fmt.Printf("Target Output:   %s\n", r.TargetOutput)
	}
	if r.VerifyOutput != "" {
		fmt.Printf("Verify Output:   %s\n", r.VerifyOutput)
	}
	if r.ErrorSummary != "" {
		fmt.Printf("Detail:          %s\n", r.ErrorSummary)
	}

	switch r.State {
	case engine.StatePending, engine.StateDispatched:
		return 4
	case engine.StateAwaitingApproval:
		fmt.Printf("\nApproval required. Re-run with `--approve` and the same `--key %s` to dispatch.\n", r.IdempotencyKey)
		return 4
	case engine.StateUncertain:
		fmt.Printf("\nExternal effect is UNCERTAIN. Blind replay is blocked.\nInspect external state, then run:\n  seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"\n", r.ID)
		return 3
	default:
		if res.Succeeded() {
			return 0
		}
		return 1
	}
}

func cmdStatus(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo status <run-id>")
		return 2
	}
	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	r, err := eng.GetRun(context.Background(), args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("Run ID:          %s\n", r.ID)
	fmt.Printf("Action:          %s\n", r.ActionName)
	fmt.Printf("Idempotency Key: %s\n", r.IdempotencyKey)
	fmt.Printf("State:           %s\n", r.State)
	fmt.Printf("Created At:      %s\n", r.CreatedAt)
	fmt.Printf("Updated At:      %s\n", r.UpdatedAt)
	if r.ExitCode != nil {
		fmt.Printf("Exit Code:       %d\n", *r.ExitCode)
	}
	if r.ErrorSummary != "" {
		fmt.Printf("Error Summary:   %s\n", r.ErrorSummary)
	}
	if r.ReconciliationDisposition != "" {
		fmt.Printf("Reconciliation:  %s by %s at %s (%s)\n", r.ReconciliationDisposition, r.ReconciliationActor, r.ReconciledAt, r.ReconciliationReason)
	}
	return 0
}

func cmdList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("limit", 25, "maximum runs to display")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	runs, err := eng.Store.ListRuns(context.Background(), *limit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if len(runs) == 0 {
		fmt.Println("No runs recorded yet.")
		return 0
	}
	fmt.Printf("%-22s %-20s %-18s %-28s %s\n", "RUN ID", "ACTION", "STATE", "IDEMPOTENCY KEY", "UPDATED (UTC)")
	for _, r := range runs {
		fmt.Printf("%-22s %-20s %-18s %-28s %s\n", r.ID, r.ActionName, r.State, r.IdempotencyKey, r.UpdatedAt)
	}
	return 0
}

func cmdReconcile(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason \"...\" [--actor \"...\"]")
		fmt.Fprintln(os.Stderr, "   or: seigo reconcile --auto <run-id>")
		return 2
	}

	// Support both `seigo reconcile --auto <run-id>` and `seigo reconcile <run-id> --auto`
	// as well as `seigo reconcile <run-id> --disposition ... --reason ...`.
	var runID string
	var flagArgs []string
	if !strings.HasPrefix(args[0], "-") {
		runID = args[0]
		flagArgs = args[1:]
	} else {
		flagArgs = args
	}

	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	auto := fs.Bool("auto", false, "probe configured authoritative reconciliation driver instead of human disposition")
	disposition := fs.String("disposition", "", "human disposition: succeeded, failed, or rolled_back")
	reason := fs.String("reason", "", "audit reason explaining how external state was verified")
	actor := fs.String("actor", "", "operator label (defaults to local-operator)")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if runID == "" && fs.NArg() > 0 {
		runID = fs.Arg(0)
	}
	if runID == "" {
		fmt.Fprintln(os.Stderr, "usage: seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason \"...\" [--actor \"...\"]")
		fmt.Fprintln(os.Stderr, "   or: seigo reconcile --auto <run-id>")
		return 2
	}

	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	if *auto {
		res, err := eng.AutoReconcile(context.Background(), runID)
		if err != nil {
			if errors.Is(err, engine.ErrProbeInconclusive) && res != nil {
				fmt.Fprintf(os.Stderr, "INCONCLUSIVE (%s): %s\n", res.Probe.Driver, res.Probe.Reason)
				fmt.Fprintf(os.Stderr, "Run %s remains UNCERTAIN; human reconciliation required.\n", res.Run.ID)
				return 3
			}
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Auto-Reconciled Run %s\n", res.Run.ID)
		fmt.Printf("Verdict:     %s (%s)\n", res.Probe.Verdict, res.Probe.Driver)
		fmt.Printf("State:       %s\n", res.Run.State)
		fmt.Printf("Disposition: %s\n", res.Run.ReconciliationDisposition)
		fmt.Printf("Actor:       %s\n", res.Run.ReconciliationActor)
		fmt.Printf("Reason:      %s\n", res.Run.ReconciliationReason)
		return 0
	}

	r, err := eng.Reconcile(context.Background(), engine.ReconcileRequest{
		RunID:       runID,
		Disposition: *disposition,
		Reason:      *reason,
		Actor:       *actor,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	fmt.Printf("Reconciled Run %s\n", r.ID)
	fmt.Printf("State:       %s\n", r.State)
	fmt.Printf("Disposition: %s\n", r.ReconciliationDisposition)
	fmt.Printf("Actor:       %s\n", r.ReconciliationActor)
	fmt.Printf("Reason:      %s\n", r.ReconciliationReason)
	return 0
}

func cmdProof(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: seigo proof <run-id> [--format terminal|markdown|json]")
		return 2
	}
	runID := args[0]
	fs := flag.NewFlagSet("proof", flag.ContinueOnError)
	format := fs.String("format", "terminal", "output format: terminal, markdown, or json")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	bundle, err := eng.BuildProof(context.Background(), runID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "terminal":
		fmt.Print(proof.FormatTerminal(*bundle))
	case "markdown", "md":
		fmt.Print(proof.FormatMarkdown(*bundle))
	case "json":
		out, err := proof.FormatJSON(*bundle)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Print(out)
	default:
		fmt.Fprintf(os.Stderr, "error: unsupported format %q (expected terminal, markdown, or json)\n", *format)
		return 2
	}
	return 0
}

func cmdVerify(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo verify <proof.json>")
		return 2
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: read %s: %v\n", args[0], err)
		return 1
	}
	var bundle proof.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: invalid proof JSON: %v\n", err)
		return 1
	}
	res, err := proof.VerifyBundle(bundle)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Printf("EVENT SIGNATURES VERIFIED (bundled key only, excludes summary and claims)\n")
	fmt.Printf("  Run ID:          %s\n", res.RunID)
	fmt.Printf("  Action:          %s\n", res.ActionName)
	fmt.Printf("  Events Verified: %d\n", res.EventsVerified)
	fmt.Printf("  Signing Key:     %s\n", res.KeyID)
	fmt.Printf("  Root Hash:       %s\n", res.RootHash)
	return 0
}

func cmdMCP(args []string) int {
	eng, cleanup, err := openEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	srv := mcp.NewServer(eng)
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "mcp server error: %v\n", err)
		return 1
	}
	return 0
}

func cmdProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	scope := fs.String("scope", "", "logical server scope for canonical operation identity (defaults to downstream command basename)")
	readOnlyCSV := fs.String("read-only-tools", "", "comma-separated tool names treated as read-only")
	mutatingCSV := fs.String("mutating-tools", "", "comma-separated tool names forced to be treated as mutating")
	timeoutStr := fs.String("timeout", "60s", "per-call timeout waiting for downstream MCP response")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo proxy [--scope <name>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--timeout 60s] -- <downstream-mcp-cmd> [args...]")
		return 2
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(*timeoutStr))
	if err != nil || timeout <= 0 {
		fmt.Fprintf(os.Stderr, "error: invalid --timeout %q\n", *timeoutStr)
		return 2
	}

	wd := workDir()
	stateDir := filepath.Join(wd, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	st, err := store.Open(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	resolvedScope := strings.TrimSpace(*scope)
	if resolvedScope == "" {
		resolvedScope = filepath.Base(cmdArgs[0])
	}

	p, err := proxy.New(proxy.Options{
		Scope:         resolvedScope,
		ReadOnlyTools: splitCSV(*readOnlyCSV),
		MutatingTools: splitCSV(*mutatingCSV),
		CallTimeout:   timeout,
		WorkDir:       wd,
		Store:         st,
		Identity:      id,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if err := p.RunCommand(context.Background(), os.Stdin, os.Stdout, os.Stderr, cmdArgs[0], cmdArgs[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
		return 1
	}
	return 0
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
