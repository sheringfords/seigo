package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/mcp"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// version is overridable at build time via -ldflags "-X main.version=..."
var version = "1.2.0-dev"

var (
	globalStateDir   string
	globalWebhookURL string
	globalDSN        string
)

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
	globalStateDir = ""
	globalWebhookURL = ""
	globalDSN = ""
	args = parseLeadingGlobalFlags(args)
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
	case "approve":
		return cmdApprove(args[1:])
	case "proof":
		return cmdProof(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	case "watch":
		return cmdWatch(args[1:])
	case "manifest":
		return cmdManifest(args[1:])
	case "memory":
		return cmdMemory(args[1:])
	case "doctor":
		return cmdDoctor(args[1:])
	case "wrap":
		return cmdWrap(args[1:])
	case "example-target":
		return cmdExampleTarget(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "tx":
		return cmdTx(args[1:])
	case "quarantine":
		return cmdQuarantine(args[1:])
	case "connect":
		return cmdConnect(args[1:])
	case "receipt":
		return cmdReceipt(args[1:])
	case "witness":
		return cmdWitness(args[1:])
	case "policy":
		return cmdPolicy(args[1:])
	case "shadow":
		return cmdShadow(args[1:])
	case "evidence":
		return cmdEvidence(args[1:])
	case "codemode":
		return cmdCodemode(args[1:])
	case "inference":
		return cmdInference(args[1:])
	case "verifier":
		return cmdVerifier(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", args[0])
		printUsage()
		return 2
	}
}

func parseLeadingGlobalFlags(args []string) []string {
	for len(args) > 0 {
		switch {
		case args[0] == "--state" && len(args) >= 2:
			globalStateDir = args[1]
			args = args[2:]
		case strings.HasPrefix(args[0], "--state="):
			globalStateDir = strings.TrimPrefix(args[0], "--state=")
			args = args[1:]
		case args[0] == "--webhook" && len(args) >= 2:
			globalWebhookURL = args[1]
			args = args[2:]
		case strings.HasPrefix(args[0], "--webhook="):
			globalWebhookURL = strings.TrimPrefix(args[0], "--webhook=")
			args = args[1:]
		case args[0] == "--dsn" && len(args) >= 2:
			globalDSN = args[1]
			args = args[2:]
		case strings.HasPrefix(args[0], "--dsn="):
			globalDSN = strings.TrimPrefix(args[0], "--dsn=")
			args = args[1:]
		default:
			return args
		}
	}
	return args
}

func resolveDSNFlag(subFlag string) string {
	if strings.TrimSpace(subFlag) != "" {
		return subFlag
	}
	return globalDSN
}

func resolveStateFlag(subFlag string) string {
	if strings.TrimSpace(subFlag) != "" {
		return subFlag
	}
	return globalStateDir
}

func resolveWebhookFlag(subFlag string) string {
	if strings.TrimSpace(subFlag) != "" {
		return subFlag
	}
	return globalWebhookURL
}

func printUsage() {
	fmt.Print(`Seigo: Crash-safe execution, MCP effect proxy, and reconciliation kernel

Usage:
  seigo [--state <dir>] [--webhook <url>] <command> [args...]

Commands:
  seigo init [--harness claude|codex|cursor|openclaw|t3code|rex|executor [--write]] [--service launchd|systemd] [--state <dir>]
  seigo run <action> [--key <idempotency-key>] [--input k=v ...] [--approve] [--state <dir>] [--webhook <url>]
  seigo status <run-id> [--state <dir>]
  seigo list [--limit N] [--state <dir>]
  seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
  seigo reconcile --auto <run-id>
  seigo approve <run-id> [--actor "..."] [--state <dir>]   (let the next identical call of a held run through seigo proxy or seigo wrap)
  seigo approve <run-id> --server <url>   (approve on a server; operator token in SEIGO_TOKEN)
  seigo proof <run-id> [--format terminal|markdown|json] [--state <dir>]
  seigo verify <proof.json> [--key signing.pub]
  seigo witness export --run <id> [--session <id>] [--format standalone|in-toto] [--out <file>]
  seigo witness verify <file> --key <key_id>=<base64>
  seigo mcp [--state <dir>]
  seigo proxy [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--trust-tool-annotations] [--passthrough-methods m1,m2] [--timeout 60s] [--principal <name>] [--session-id <id> --epoch <n> [--branch-id main]] [--resource-key <key>] [--webhook <url>] -- <downstream-mcp-cmd> [args...]
  seigo watch [--interval 500ms] [--json] [--from-start] [--state <dir>]
  seigo watch --osc7501 [--server http://127.0.0.1:7700]   (show runs as terminal status; token in SEIGO_TOKEN)
  seigo shadow <create|changes|verify|promote|status|discard|check-receipt>   (rehearse a change on copies of production, then promote it)
  seigo verifier <keygen|serve|enroll|revoke>   (run shadow verification on another host)
  seigo evidence <keygen|sign>           (sign an external test engine's result for a shadow session)
  seigo codemode serve                    (gate each tool call of model-written programs)
  seigo inference serve                   (opt-in: vLLM/SGLang priorities and drafted reads)
  seigo example-target [--listen 127.0.0.1:7701]   (the harmless target of a new seigo.yaml)
  seigo manifest <show|diff|approve> <target> [--digest <tm1:digest>] [--server <url> | --state <dir>]
  seigo memory <revoke|influence> <origin> [--server <url>]
  seigo doctor [--state <dir>]
  seigo doctor --verify-first-op          (send one operation the whole way: gate, approval, retry, evidence; --target and --tool use a running server)
  seigo doctor --remote [--server http://127.0.0.1:7700]   (check a running server for unattended agents; token in SEIGO_TOKEN)
  seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] -- <mcp-cmd> [args...]
  seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--agent-token <tok>] [--agent-tokens name:tok,...] [--operator-token <tok>] [--authority-checkpoint <file>] [--allow-insecure-no-auth]
  seigo tx <begin|step|attach|commit-step|commit|compensate|status|list> <tx-id> [flags]
  seigo tx repair <tx-id> --step <failed-step> --reason "..." [--plan] [--allow-unverified] [--accept-orphans]
  seigo tx resolve <tx-id> --step <held-step> --outcome <applied|not_applied> --reason "..."
  seigo quarantine <agent-or-run-id> [--reason "..."] [--state <dir>] [--dsn <dsn>]
  seigo policy test [--json] [--allow-blind-spots] <policy.yaml> <fixtures.json>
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

func openEngineWithOptions(requireConfig bool, stateFlag, webhookFlag string) (*engine.Engine, func(), error) {
	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if requireConfig || !errors.Is(err, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("%w (run `seigo init` first)", err)
		}
		cfg = &config.Config{Version: 1, Actions: map[string]config.Action{}}
	}
	res := config.ResolveStateDir(wd, resolveStateFlag(stateFlag))
	id, _, err := proof.LoadOrCreateIdentity(res.Dir)
	if err != nil {
		return nil, nil, err
	}
	st, _, err := store.OpenBackend(context.Background(), res.Dir, resolveDSNFlag(""))
	if err != nil {
		return nil, nil, err
	}
	eng := engine.New(cfg, st, id, wd)
	eng.Notifier = alert.New(resolveWebhookFlag(webhookFlag))
	return eng, func() {
		if eng.Notifier != nil {
			eng.Notifier.Flush(2 * time.Second)
		}
		_ = st.Close()
	}, nil
}

func openEngine() (*engine.Engine, func(), error) {
	return openEngineWithOptions(true, "", "")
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
	stateFlag := fs.String("state", "", "shared state directory")
	webhookFlag := fs.String("webhook", "", "webhook URL for UNCERTAIN/blocked replay alerts")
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

	eng, cleanup, err := openEngineWithOptions(true, *stateFlag, *webhookFlag)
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
		fmt.Fprintln(os.Stderr, "usage: seigo status <run-id> [--state <dir>]")
		return 2
	}
	var runID string
	var flagArgs []string
	if !strings.HasPrefix(args[0], "-") {
		runID = args[0]
		flagArgs = args[1:]
	} else {
		flagArgs = args
	}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateFlag := fs.String("state", "", "shared state directory")
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if runID == "" && fs.NArg() > 0 {
		runID = fs.Arg(0)
	}
	if runID == "" {
		fmt.Fprintln(os.Stderr, "usage: seigo status <run-id> [--state <dir>]")
		return 2
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()

	r, err := eng.GetRun(context.Background(), runID)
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
	stateFlag := fs.String("state", "", "shared state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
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
	stateFlag := fs.String("state", "", "shared state directory")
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

	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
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
	stateFlag := fs.String("state", "", "shared state directory")
	merkleBatch := fs.Int("merkle-batch", 0, "also write a signed Merkle epoch-root attestation with this batch size (needs --merkle-out)")
	merkleOut := fs.String("merkle-out", "", "path for the Merkle attestation JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if (*merkleBatch > 0) != (*merkleOut != "") {
		fmt.Fprintln(os.Stderr, "error: --merkle-batch and --merkle-out go together")
		return 2
	}

	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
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
	if *merkleBatch > 0 {
		if err := writeMerkleAttestation(eng.Identity, *bundle, *merkleBatch, *merkleOut); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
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

// keyFiles is a repeatable flag of Ed25519 public key files, by key ID.
type keyFiles map[string]ed25519.PublicKey

func (k *keyFiles) String() string { return "" }

func (k *keyFiles) Set(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	pub, err := proof.ParsePublicKeyPEM(string(data))
	if err != nil {
		return err
	}
	if *k == nil {
		*k = keyFiles{}
	}
	(*k)[proof.KeyIDFor(pub)] = pub
	return nil
}

func cmdVerify(args []string) int {
	usage := func() int {
		fmt.Fprintln(os.Stderr, "usage: seigo verify <proof.json> [--key signing.pub]... [--merkle attestation.json] [--merkle-head <hex>]")
		return 2
	}
	vfs := flag.NewFlagSet("verify", flag.ContinueOnError)
	merklePath := vfs.String("merkle", "", "Merkle epoch-root attestation to verify against the bundle")
	var trusted keyFiles
	vfs.Var(&trusted, "key", "public key file of a server that you trust, e.g. its signing.pub (repeat for a run that was open while the key changed)")
	merkleHead := vfs.String("merkle-head", "", "expected digest of the last epoch root (detects a truncated tail)")
	files, err := parseAround(vfs, args)
	if err != nil {
		return 2
	}
	if len(files) != 1 {
		return usage()
	}
	if *merkleHead != "" && *merklePath == "" {
		fmt.Fprintln(os.Stderr, "error: --merkle-head needs --merkle: without an attestation the head is not checked")
		return 2
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: read %s: %v\n", files[0], err)
		return 1
	}
	var bundle proof.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: invalid proof JSON: %v\n", err)
		return 1
	}
	verify, by := proof.VerifyBundle, "bundled key only"
	if len(trusted) > 0 {
		by = "trusted keys"
		verify = func(b proof.Bundle) (*proof.VerifyResult, error) { return proof.VerifyBundleWithKeys(b, trusted) }
	}
	res, err := verify(bundle)
	if err != nil {
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Printf("EVENT SIGNATURES VERIFIED (%s, excludes summary and claims)\n", by)
	fmt.Printf("  Run ID:          %s\n", res.RunID)
	fmt.Printf("  Action:          %s\n", res.ActionName)
	fmt.Printf("  Events Verified: %d\n", res.EventsVerified)
	fmt.Printf("  Signing Key:     %s\n", res.KeyID)
	fmt.Printf("  Root Hash:       %s\n", res.RootHash)
	if *merklePath != "" {
		chain, err := verifyMerkleAttestationFile(bundle, *merklePath, *merkleHead)
		if err != nil {
			fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		fmt.Printf("MERKLE EPOCH ROOTS VERIFIED (offline, no external anchor)\n")
		fmt.Printf("  Epochs:          %d\n", chain.Epochs)
		fmt.Printf("  Leaves:          %d\n", chain.Leaves)
		fmt.Printf("  Head:            %s\n", chain.Head)
	}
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
	stateFlag := fs.String("state", "", "shared state directory (defaults to git common dir or .seigo)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	webhookFlag := fs.String("webhook", "", "webhook URL for UNCERTAIN/blocked replay alerts")
	readOnlyCSV := fs.String("read-only-tools", "", "comma-separated tool names treated as read-only")
	trustHints := fs.Bool("trust-tool-annotations", false, "let the downstream server's readOnlyHint classify unconfigured tools as read-only (off: unconfigured tools are effectful)")
	mutatingCSV := fs.String("mutating-tools", "", "comma-separated tool names forced to be treated as mutating")
	passthroughCSV := fs.String("passthrough-methods", "", "comma-separated exact MCP method names to forward without admission in addition to the default allowlist (e.g. resources/read,prompts/get); tools/call cannot be listed")
	timeoutStr := fs.String("timeout", "60s", "per-call timeout waiting for downstream MCP response")
	agentIDFlag := fs.String("agent-id", "", "agent identity for Airlock quarantine & provenance tracking")
	principalFlag := fs.String("principal", "", "principal bound into derived operation keys; use the principal an HTTP server authenticates to share its keys (default: that of a server without authentication)")
	sessionFlag := fs.String("session-id", "", "checkpoint session every call belongs to (with --epoch)")
	epochFlag := fs.Uint64("epoch", 0, "active epoch of --session-id; calls are refused once it is superseded or abandoned")
	branchFlag := fs.String("branch-id", "main", "active branch of --session-id")
	resourceFlag := fs.String("resource-key", "", "resource every call writes: calls take its lock, and its frontier with --session-id")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	session := strings.TrimSpace(*sessionFlag)
	if (session == "") != (*epochFlag == 0) {
		fmt.Fprintln(os.Stderr, "error: --session-id and --epoch go together")
		return 2
	}
	branch := strings.TrimSpace(*branchFlag)
	if session == "" {
		branch = ""
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo proxy [--scope <name>] [--agent-id <id>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--trust-tool-annotations] [--passthrough-methods m1,m2] [--timeout 60s] [--principal <name>] [--session-id <id> --epoch <n> [--branch-id main]] [--resource-key <key>] [--webhook <url>] -- <downstream-mcp-cmd> [args...]")
		return 2
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(*timeoutStr))
	if err != nil || timeout <= 0 {
		fmt.Fprintf(os.Stderr, "error: invalid --timeout %q\n", *timeoutStr)
		return 2
	}

	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, cfgErr := config.Load(cfgPath)
	if cfgErr != nil && !errors.Is(cfgErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "error: %v\n", cfgErr)
		return 1
	}
	res := config.ResolveStateDir(wd, resolveStateFlag(*stateFlag))
	id, _, err := proof.LoadOrCreateIdentity(res.Dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	st, _, err := store.OpenBackend(context.Background(), res.Dir, resolveDSNFlag(*dsnFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	resolvedScope := strings.TrimSpace(*scope)
	if resolvedScope == "" {
		resolvedScope = filepath.Base(cmdArgs[0])
	}
	resolvedAgentID := strings.TrimSpace(*agentIDFlag)
	if resolvedAgentID == "" {
		resolvedAgentID = "mcp-proxy:" + resolvedScope
	}

	notifier := alert.New(resolveWebhookFlag(*webhookFlag))
	p, err := proxy.New(proxy.Options{
		Scope:         resolvedScope,
		ReadOnlyTools: splitCSV(*readOnlyCSV),
		MutatingTools: splitCSV(*mutatingCSV),
		// The downstream server is untrusted unless the operator opts in.
		TrustToolAnnotations: *trustHints,
		PassthroughMethods:   splitCSV(*passthroughCSV),
		CallTimeout:          timeout,
		WorkDir:              wd,
		Config:               cfg,
		Guard:                guard.Request{AgentID: resolvedAgentID, SessionID: session, Epoch: *epochFlag, BranchID: branch, ResourceKey: strings.TrimSpace(*resourceFlag)},
		Principal:            *principalFlag,
		Notifier:             notifier,
		Store:                st,
		Identity:             id,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := p.RunCommand(ctx, os.Stdin, os.Stdout, os.Stderr, cmdArgs[0], cmdArgs[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "proxy error: %v\n", err)
		return 1
	}
	return 0
}

func cmdWatch(args []string) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	intervalStr := fs.String("interval", "500ms", "polling interval for new events")
	asJSON := fs.Bool("json", false, "emit newline-delimited JSON events")
	fromStart := fs.Bool("from-start", false, "replay existing events from the beginning before tailing")
	osc := fs.Bool("osc7501", false, "read a server's event stream and write OSC 7501 terminal status sequences (advisory, read-only)")
	base := fs.String("server", defaultServer(), "Seigo server URL for --osc7501 (or set SEIGO_SERVER)")
	stateFlag := fs.String("state", "", "shared state directory")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *osc {
		return watchOSC(*base)
	}
	interval, err := time.ParseDuration(strings.TrimSpace(*intervalStr))
	if err != nil || interval <= 0 {
		fmt.Fprintf(os.Stderr, "error: invalid --interval %q\n", *intervalStr)
		return 2
	}

	res := config.ResolveStateDir(workDir(), resolveStateFlag(*stateFlag))
	st, _, err := store.OpenBackend(context.Background(), res.Dir, resolveDSNFlag(*dsnFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var cursor int64
	if !*fromStart {
		cursor, err = st.LatestEventID(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
	}

	if !*asJSON {
		fmt.Fprintf(os.Stderr, "Watching Seigo events in %s (source=%s, interval=%s)...\n", res.Dir, res.Source, interval)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	emitBatch := func() error {
		events, err := st.ListEventsSince(ctx, cursor, 200)
		if err != nil {
			return err
		}
		for _, se := range events {
			cursor = se.ID
			if *asJSON {
				_ = enc.Encode(se)
				continue
			}
			fmt.Printf("[%s] %-16s %-22s %-24s %-22s %s\n",
				se.Event.TimestampUTC,
				se.RunState,
				se.Event.RunID,
				se.Event.ActionName,
				se.Event.EventType,
				se.Event.Summary,
			)
		}
		return nil
	}

	if err := emitBatch(); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
		return 1
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			if err := emitBatch(); err != nil && !errors.Is(err, context.Canceled) {
				fmt.Fprintf(os.Stderr, "watch error: %v\n", err)
				return 1
			}
		}
	}
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	stateFlag := fs.String("state", "", "shared state directory")
	remote := fs.Bool("remote", false, "check that a running server fits the unattended remote worker profile")
	base := fs.String("server", defaultServer(), "Seigo server URL for --remote and --target (or set SEIGO_SERVER)")
	first := fs.Bool("verify-first-op", false, "send one operation the whole way and check gate, retry and evidence; without --target on a server of its own with a stand-in target")
	target := fs.String("target", "", "verify-first-op: use this target of the server at --server. The operation is REAL; SEIGO_TOKEN is the agent's token")
	tool := fs.String("tool", "", "verify-first-op: the MCP tool to call on --target")
	toolArgs := fs.String("arguments", "{}", "verify-first-op: JSON arguments of --tool")
	key := fs.String("key", "", "verify-first-op: the key of an earlier attempt, to continue it")
	authority := fs.String("authority-key", "", "verify-first-op: the server's signing.pub, to check the evidence against")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *remote {
		return doctorRemote(*base, os.Stdout)
	}
	if *first {
		serverGiven := false
		fs.Visit(func(f *flag.Flag) { serverGiven = serverGiven || f.Name == "server" })
		if (*target == "") != (*tool == "") || *target == "" && (serverGiven || *key != "" || *authority != "") {
			fmt.Fprintln(os.Stderr, "error: a running server needs --target and --tool: the operation is real, so you choose it")
			return 2
		}
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		check := &firstOp{out: os.Stdout, bin: self}
		fmt.Printf("Seigo Doctor (v%s): first operation\n", version)
		if *target == "" {
			return check.own(context.Background())
		}
		if *key == "" {
			*key = "first-op-" + randomToken()[:16]
		}
		return check.running(context.Background(), *base, os.Getenv("SEIGO_TOKEN"), *key, *authority,
			effect.Call{Target: *target, Tool: *tool, Arguments: json.RawMessage(*toolArgs)})
	}

	wd := workDir()
	res := config.ResolveStateDir(wd, resolveStateFlag(*stateFlag))
	fmt.Printf("Seigo Doctor (v%s)\n", version)
	fmt.Printf("============================================================\n")
	fmt.Printf("Work Dir:        %s\n", wd)
	fmt.Printf("State Dir:       %s (source: %s)\n", res.Dir, res.Source)

	okAll := true

	// Check Ed25519 signing key presence & permissions.
	privPath := filepath.Join(res.Dir, proof.PrivateKeyFilename)
	if info, err := os.Stat(privPath); err != nil {
		if os.IsNotExist(err) {
			fmt.Printf("Signing Key:     NOT INITIALIZED (%s; will be created on first run/proxy)\n", privPath)
		} else {
			fmt.Printf("Signing Key:     ERROR (%v)\n", err)
			okAll = false
		}
	} else {
		perm := info.Mode().Perm()
		if perm&0o077 != 0 {
			fmt.Printf("Signing Key:     WARN %s has permissions %04o (expected 0600)\n", privPath, perm)
			okAll = false
		} else {
			id, _, err := proof.LoadOrCreateIdentity(res.Dir)
			if err != nil {
				fmt.Printf("Signing Key:     ERROR (%v)\n", err)
				okAll = false
			} else {
				fmt.Printf("Signing Key:     OK (%s, mode %04o)\n", id.KeyID, perm)
			}
		}
	}

	// Check SQLite WAL health.
	dbPath := filepath.Join(res.Dir, store.DBFilename)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		fmt.Printf("SQLite Store:    NOT INITIALIZED (%s; run `seigo init` or `seigo proxy`)\n", dbPath)
	} else {
		st, err := store.Open(res.Dir)
		if err != nil {
			fmt.Printf("SQLite Store:    ERROR (%v)\n", err)
			okAll = false
		} else {
			health, herr := st.CheckHealth(context.Background())
			_ = st.Close()
			if herr != nil {
				fmt.Printf("SQLite Store:    ERROR (%v)\n", herr)
				okAll = false
			} else {
				walOK := strings.EqualFold(health.JournalMode, "wal") && strings.EqualFold(health.QuickCheck, "ok")
				status := "OK"
				if !walOK {
					status = "WARN"
					okAll = false
				}
				fmt.Printf("SQLite Store:    %s (journal=%s, quick_check=%s, runs=%d, events=%d)\n",
					status, health.JournalMode, health.QuickCheck, health.RunCount, health.EventCount)
			}
		}
	}

	// Check optional seigo.yaml config.
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	if cfg, err := config.Load(cfgPath); err == nil {
		fmt.Printf("Config File:     OK (%s, %d actions)\n", cfgPath, len(cfg.Actions))
		for target := range cfg.Targets {
			pinned := false
			if _, err := os.Stat(dbPath); err == nil {
				if be, _, err := store.OpenBackend(context.Background(), res.Dir, ""); err == nil {
					st, err := admission.ReadManifest(context.Background(), be, target)
					pinned = err == nil && st.Approved != nil
					_ = be.Close()
				}
			}
			if !pinned {
				fmt.Printf("Tool Manifest:   WARN target %s has no pinned MCP manifest; review with seigo manifest show %s\n", target, target)
			}
		}

		// Not a fault of the installation, so it does not change the exit code.
		if open := cfg.LeaselessTargets(); len(open) > 0 {
			fmt.Printf("Agent Authority: WARN every agent token can write to: %s (set guards.require_lease: true to ask for a lease)\n", strings.Join(open, ", "))
		}
	} else if errors.Is(err, os.ErrNotExist) {
		fmt.Printf("Config File:     none (%s not required for `seigo proxy`)\n", config.DefaultConfigFile)
	} else {
		fmt.Printf("Config File:     ERROR (%v)\n", err)
		okAll = false
	}

	if wh := resolveWebhookFlag(""); wh != "" {
		fmt.Printf("Webhook Alert:   configured (%s)\n", wh)
	} else if envWH := strings.TrimSpace(os.Getenv("SEIGO_WEBHOOK_URL")); envWH != "" {
		fmt.Printf("Webhook Alert:   configured via SEIGO_WEBHOOK_URL (%s)\n", envWH)
	} else {
		fmt.Printf("Webhook Alert:   not configured (set --webhook or SEIGO_WEBHOOK_URL)\n")
	}

	if okAll {
		fmt.Printf("Overall:         HEALTHY\n")
		return 0
	}
	fmt.Printf("Overall:         ISSUES DETECTED\n")
	return 1
}

func cmdWrap(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] -- <mcp-cmd> [args...]")
		return 2
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	scope := fs.String("scope", "", "logical server scope (defaults to derived server name)")
	stateFlag := fs.String("state", "", "explicit shared state directory")
	readOnly := fs.String("read-only-tools", "", "comma-separated read-only tool names")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] -- <mcp-cmd> [args...]")
		return 2
	}

	serverName := strings.TrimSpace(*scope)
	if serverName == "" {
		serverName = deriveMCPServerName(cmdArgs)
	}

	proxyArgs := []string{"proxy", "--scope", serverName}
	if st := resolveStateFlag(*stateFlag); strings.TrimSpace(st) != "" {
		proxyArgs = append(proxyArgs, "--state", st)
	}
	if ro := strings.TrimSpace(*readOnly); ro != "" {
		proxyArgs = append(proxyArgs, "--read-only-tools", ro)
	}
	proxyArgs = append(proxyArgs, "--")
	proxyArgs = append(proxyArgs, cmdArgs...)

	switch target {
	case "claude":
		var parts []string
		parts = append(parts, "claude", "mcp", "add", serverName, "--", "seigo")
		for _, a := range proxyArgs {
			parts = append(parts, shellQuote(a))
		}
		fmt.Println(strings.Join(parts, " "))
		return 0

	case "codex":
		fmt.Printf("[mcp_servers.%s]\n", serverName)
		fmt.Printf("command = \"seigo\"\n")
		quoted := make([]string, len(proxyArgs))
		for i, a := range proxyArgs {
			b, _ := json.Marshal(a)
			quoted[i] = string(b)
		}
		fmt.Printf("args = [%s]\n", strings.Join(quoted, ", "))
		return 0

	case "cursor", "generic":
		snippet := map[string]any{
			"mcpServers": map[string]any{
				serverName: map[string]any{
					"command": "seigo",
					"args":    proxyArgs,
				},
			},
		}
		out, _ := json.MarshalIndent(snippet, "", "  ")
		fmt.Println(string(out))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "error: unknown wrap target %q (expected claude, codex, cursor, or generic)\n", target)
		return 2
	}
}

func deriveMCPServerName(cmdArgs []string) string {
	for i := len(cmdArgs) - 1; i >= 0; i-- {
		arg := cmdArgs[i]
		if strings.HasPrefix(arg, "-") {
			continue
		}
		base := filepath.Base(arg)
		base = strings.TrimPrefix(base, "server-")
		base = strings.TrimSuffix(base, ".js")
		base = strings.TrimSuffix(base, ".py")
		if base != "" && base != "npx" && base != "uvx" && base != "node" && base != "python3" {
			return base
		}
	}
	return filepath.Base(cmdArgs[0])
}

func isLoopbackListen(addr string) bool {
	host := addr
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		host = addr[:idx]
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n'\"\\$`!#&*()[]{}|;<>?") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7700", "HTTP listen address")
	stateFlag := fs.String("state", "", "shared state directory (for SQLite backend)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	webhookFlag := fs.String("webhook", "", "webhook URL for UNCERTAIN/blocked replay alerts")
	agentToken := fs.String("agent-token", "", "Bearer token for agent role (or set SEIGO_AGENT_TOKEN)")
	agentTokens := fs.String("agent-tokens", "", "named agent tokens as principal:token,principal2:token2")
	operatorToken := fs.String("operator-token", "", "Bearer token for operator role (or set SEIGO_OPERATOR_TOKEN)")
	operatorTokens := fs.String("operator-tokens", "", "named operator tokens as principal:token,principal2:token2")
	allowInsecure := fs.Bool("allow-insecure-no-auth", false, "allow binding non-loopback address without auth tokens")
	checkpointPath := fs.String("authority-checkpoint", "", "file outside the database, and outside its backups, that shows when the database was restored from a backup")
	acceptRestored := fs.Uint64("accept-restored-database", 0, "start once with a database that is behind its --authority-checkpoint; the value is in the error message")
	allowShell := fs.Bool("allow-shell-actions", false, "let the HTTP approve, probe, repair and compensate routes execute configured shell actions on this host (NOT sandboxed; no credential isolation)")
	appaBits := fs.Int64("appa-default-budget-bits", ifc.DefaultBudgetBits, "bits that one principal's child scopes may let through, for good, without an operator's grant (overrides appa_budget_bits; 0: none)")
	allowShadowVerify := fs.Bool("allow-local-shadow-verify", false, "let authenticated operators run a shadow session's verify command on this host (runs agent-written code, NOT sandboxed)")
	tlsCert := fs.String("tls-cert", "", "server certificate PEM (requires --tls-key and --mtls-client-ca)")
	tlsKey := fs.String("tls-key", "", "server private key PEM")
	clientCA := fs.String("mtls-client-ca", "", "trusted client CA PEM; enables required mTLS")
	mtlsOperators := fs.String("mtls-operators", "", "comma-separated namespaced workload IDs granted operator role")
	publicURL := fs.String("public-url", "", "trusted external HTTPS origin for DPoP verification")
	requireDPoP := fs.Bool("require-dpop", false, "require enrolled device-bound tokens and DPoP proofs (requires mTLS)")
	notifyURL := fs.String("notify-url", "", "operator-configured HTTPS signed notification endpoint")
	notifySecret := fs.String("notify-secret", "", "outbound signing key (or SEIGO_NOTIFY_SECRET); at least 32 bytes")
	notifyInboundSecret := fs.String("notify-inbound-secret", "", "distinct inbound callback key (or SEIGO_NOTIFY_INBOUND_SECRET)")
	notifyFormat := fs.String("notify-format", "generic", "signed notification format: generic, slack, telegram, discord")
	notifyChatID := fs.String("notify-chat-id", "", "Telegram notification chat ID")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *appaBits < 0 || *appaBits > ifc.MaxGrantBits {
		fmt.Fprintf(os.Stderr, "error: --appa-default-budget-bits must be 0..%d\n", ifc.MaxGrantBits)
		return 2
	}
	var appaOverride *int64 // only a flag that was given overrides seigo.yaml
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "appa-default-budget-bits" {
			appaOverride = appaBits
		}
	})

	tlsEnabled := *tlsCert != "" || *tlsKey != "" || *clientCA != ""
	var tlsConfig *tls.Config
	if tlsEnabled {
		if *tlsCert == "" || *tlsKey == "" || *clientCA == "" {
			fmt.Fprintln(os.Stderr, "error: --tls-cert, --tls-key and --mtls-client-ca must be supplied together")
			return 2
		}
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: cannot load TLS certificate/key")
			return 2
		}
		caPEM, err := os.ReadFile(*clientCA)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(caPEM) {
			fmt.Fprintln(os.Stderr, "error: cannot load client CA pool")
			return 2
		}
		tlsConfig, err = server.TLSConfig(cert, pool)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid mTLS configuration")
			return 2
		}
	}
	if *requireDPoP && !tlsEnabled {
		fmt.Fprintln(os.Stderr, "error: --require-dpop requires mTLS for trusted device enrollment")
		return 2
	}
	if *requireDPoP {
		origin, err := url.Parse(*publicURL)
		if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.ForceQuery || origin.Opaque != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
			fmt.Fprintln(os.Stderr, "error: --require-dpop requires --public-url with the trusted external HTTPS origin")
			return 2
		}
	}
	if *mtlsOperators != "" && !tlsEnabled {
		fmt.Fprintln(os.Stderr, "error: --mtls-operators requires mTLS")
		return 2
	}
	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		cfg = &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{}}
	}

	authCfg := server.AuthConfig{
		AgentTokens:    map[string]string{},
		OperatorTokens: map[string]string{},
	}
	for name, tok := range cfg.AgentTokens {
		if strings.TrimSpace(tok) != "" {
			authCfg.AgentTokens[strings.TrimSpace(tok)] = strings.TrimSpace(name)
		}
	}
	for name, tok := range cfg.OperatorTokens {
		if strings.TrimSpace(tok) != "" {
			authCfg.OperatorTokens[strings.TrimSpace(tok)] = strings.TrimSpace(name)
		}
	}
	if tok := strings.TrimSpace(*agentToken); tok != "" {
		authCfg.AgentTokens[tok] = "agent"
	} else if envTok := strings.TrimSpace(os.Getenv("SEIGO_AGENT_TOKEN")); envTok != "" {
		authCfg.AgentTokens[envTok] = "agent"
	}
	for _, entry := range splitCSV(*agentTokens) {
		if name, tok, ok := strings.Cut(entry, ":"); ok && strings.TrimSpace(tok) != "" {
			authCfg.AgentTokens[strings.TrimSpace(tok)] = strings.TrimSpace(name)
		}
	}
	if tok := strings.TrimSpace(*operatorToken); tok != "" {
		authCfg.OperatorTokens[tok] = "operator"
	} else if envTok := strings.TrimSpace(os.Getenv("SEIGO_OPERATOR_TOKEN")); envTok != "" {
		authCfg.OperatorTokens[envTok] = "operator"
	}
	for _, entry := range splitCSV(*operatorTokens) {
		if name, tok, ok := strings.Cut(entry, ":"); ok && strings.TrimSpace(tok) != "" {
			authCfg.OperatorTokens[strings.TrimSpace(tok)] = strings.TrimSpace(name)
		}
	}

	for _, tokens := range []map[string]string{authCfg.AgentTokens, authCfg.OperatorTokens} {
		for tok, name := range tokens {
			if strings.HasPrefix(tok, "REPLACE_WITH_") {
				fmt.Fprintf(os.Stderr, "error: the token of %s is the placeholder of a template, which anybody can guess: make one with openssl rand -hex 24\n", name)
				return 2
			}
		}
	}

	authCfg.PrincipalTenants = map[string]string{}
	for principal, tenant := range cfg.PrincipalTenants {
		authCfg.PrincipalTenants[strings.TrimSpace(principal)] = strings.TrimSpace(tenant)
	}
	authCfg.GlobalOperators = map[string]bool{}
	for _, principal := range cfg.GlobalOperators {
		if p := strings.TrimSpace(principal); p != "" {
			authCfg.GlobalOperators[p] = true
		}
	}
	authCfg.MTLS = tlsEnabled
	authCfg.MTLSOperators = map[string]bool{}
	for _, workload := range splitCSV(*mtlsOperators) {
		authCfg.MTLSOperators[workload] = true
	}
	if err := authCfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if err := server.CheckLabels(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", cfgPath, err)
		return 2
	}
	if unbound := authCfg.UnboundPrincipals(); len(unbound) > 0 {
		fmt.Fprintf(os.Stderr, "warning: principal_tenants does not list %s; every request from them will be refused (403 tenant_unbound)\n", strings.Join(unbound, ", "))
	}
	if *requireDPoP && len(authCfg.MTLSOperators) == 0 {
		fmt.Fprintln(os.Stderr, "error: DPoP enrollment requires --mtls-operators with an explicit supervisor workload ID")
		return 2
	}
	// Refuse non-loopback bind without auth tokens unless --allow-insecure-no-auth is explicitly set.
	if !isLoopbackListen(*listen) && !authCfg.Enabled() && !*allowInsecure {
		fmt.Fprintf(os.Stderr, "error: refusing to bind non-loopback address %q without --agent-token/--operator-token (pass --allow-insecure-no-auth to override)\n", *listen)
		return 2
	}

	res := config.ResolveStateDir(wd, resolveStateFlag(*stateFlag))
	id, _, err := proof.LoadOrCreateIdentity(res.Dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	be, backendKind, err := store.OpenBackend(ctx, res.Dir, resolveDSNFlag(*dsnFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = be.Close() }()

	if *checkpointPath != "" {
		if err := outsideOf(res.Dir, *checkpointPath); err != nil {
			fmt.Fprintf(os.Stderr, "error: --authority-checkpoint: %v\n", err)
			return 2
		}
	}

	notifier := alert.New(resolveWebhookFlag(*webhookFlag))
	defer func() {
		if notifier != nil {
			notifier.Flush(2 * time.Second)
		}
	}()

	var signedWebhook *notify.Webhook
	outboundKey := *notifySecret
	if outboundKey == "" {
		outboundKey = os.Getenv("SEIGO_NOTIFY_SECRET")
	}
	inboundKey := *notifyInboundSecret
	if inboundKey == "" {
		inboundKey = os.Getenv("SEIGO_NOTIFY_INBOUND_SECRET")
	}
	if *notifyURL != "" || outboundKey != "" || inboundKey != "" {
		signedWebhook, err = notify.NewWebhook(be, []byte(outboundKey), []byte(inboundKey))
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: signed notifications require distinct inbound/outbound keys of at least 32 bytes")
			return 2
		}
		endpoint, parseErr := url.Parse(*notifyURL)
		if parseErr != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			fmt.Fprintln(os.Stderr, "error: --notify-url must be an HTTPS endpoint")
			return 2
		}
		if _, err = notify.FormatEvent(notify.Format(*notifyFormat), notify.Event{}, *notifyChatID); err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid notification format or missing chat ID")
			return 2
		}
	}
	// Leases and approval tokens from before this start end here.
	auth := authority.New(be, *checkpointPath, nil)
	if err := auth.Start(ctx, *acceptRestored); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	srv := server.New(server.Options{
		Authority:     auth,
		RequireDPoP:   *requireDPoP,
		PublicURL:     *publicURL,
		NotifyWebhook: signedWebhook,
		WebhookURL:    *notifyURL,
		WebhookFormat: notify.Format(*notifyFormat),
		WebhookChatID: *notifyChatID,
		Config:        cfg,
		Store:         be,
		Identity:      id,
		Notifier:      notifier,
		Auth:          authCfg,
		WorkDir:       wd,
		StateDir:      res.Dir,
		BackendKind:   backendKind,
		Version:       version,
		// Shell actions are unsandboxed; server.New prints a loud warning when on.
		AllowShellActions: *allowShell,
		APPABudgetBits:    appaOverride,

		AllowLocalShadowVerify: *allowShadowVerify,
	})

	leader, err := store.NewLeader(be, "serve-maintenance", 30*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot initialize maintenance leader")
		return 1
	}
	maintenanceCtx, cancelMaintenance := context.WithCancel(ctx)
	maintenanceDone := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		for maintenanceCtx.Err() == nil {
			err := store.LeaderLoop(maintenanceCtx, leader, 5*time.Second, srv.Sweep)
			if maintenanceCtx.Err() != nil {
				return
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "maintenance sweep interrupted; retrying")
			}
			timer := time.NewTimer(time.Second)
			select {
			case <-maintenanceCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	defer func() { cancelMaintenance(); <-maintenanceDone }()
	httpSrv := &http.Server{
		TLSConfig:         tlsConfig,
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	// Before the store closes: the last answers may still wait to be recorded.
	defer func() {
		stop()
		<-stopped
		drainCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Drain(drainCtx)
	}()

	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	fmt.Fprintf(os.Stderr, "Seigo Control Plane & Proxy listening on %s://%s (backend=%s)\n", scheme, *listen, backendKind)
	var serveErr error
	if tlsEnabled {
		serveErr = httpSrv.ListenAndServeTLS("", "")
	} else {
		serveErr = httpSrv.ListenAndServe()
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "server error: listener stopped unexpectedly")
		return 1
	}
	return 0
}

func cmdTx(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo tx <begin|step|attach|commit-step|commit|compensate|repair|resolve|status|list> [args...]")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("tx "+sub, flag.ContinueOnError)
	stateFlag := fs.String("state", "", "shared state directory")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (overrides SEIGO_DSN)")
	stepID := fs.String("step", "", "step ID")
	action := fs.String("action", "", "step action name")
	depends := fs.String("depends-on", "", "comma-separated dependency step IDs")
	compensate := fs.String("compensate", "", "inverse compensation action name")
	effect := fs.String("effect", "", "RFC-002 effect class of the step (default: the action's effect in seigo.yaml)")
	runID := fs.String("run", "", "associated Seigo run ID")
	reason := fs.String("reason", "", "failure/compensation reason")
	allowUnverified := fs.Bool("allow-unverified", false, "allow compensation actions without verify_cmd/reconcile")
	acceptOrphans := fs.Bool("accept-orphans", false, "repair: undo a step although a retained step depends on it")
	opKey := fs.String("key", "", "step: operation key that the step's run has or will have")
	planOnly := fs.Bool("plan", false, "repair: print the plan and change nothing")
	outcome := fs.String("outcome", "", "resolve: applied or not_applied, as checked on the target")
	attemptID := fs.String("attempt", "", "resolve: refuse unless this is still the step's current attempt")
	txActor := fs.String("actor", "local-operator", "repair/resolve: operator label recorded in the signed events")

	var posID string
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		posID = rest[0]
		rest = rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if posID == "" && fs.NArg() > 0 {
		posID = fs.Arg(0)
	}

	res := config.ResolveStateDir(workDir(), resolveStateFlag(*stateFlag))
	id, _, err := proof.LoadOrCreateIdentity(res.Dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	dsn := strings.TrimSpace(*dsnFlag)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SEIGO_DSN"))
	}
	be, _, err := store.OpenBackend(context.Background(), res.Dir, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = be.Close() }()
	coord := tx.NewCoordinatorWithBackend(id, be)
	if txCfg, cfgErr := config.Load(filepath.Join(workDir(), config.DefaultConfigFile)); cfgErr == nil && txCfg != nil {
		coord.SetEffectResolver(func(action string) string { return txCfg.Actions[action].Effect })
	}

	switch sub {
	case "begin":
		s, err := coord.Begin(posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Started saga %s (state=%s)\n", s.TxID, s.State)
		return 0
	case "step":
		err := coord.AddStep(posID, tx.Step{
			ID:               *stepID,
			Action:           *action,
			DependsOn:        splitCSV(*depends),
			CompensateAction: *compensate,
			Effect:           *effect,
			OperationKey:     *opKey,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Added step %s to saga %s\n", *stepID, posID)
		return 0
	case "attach":
		if err := coord.AttachRun(context.Background(), posID, *stepID, *runID); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Attached run %s to step %s of saga %s\n", *runID, *stepID, posID)
		return 0
	case "commit-step":
		if err := coord.CommitStep(posID, *stepID, *runID); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Committed step %s in saga %s\n", *stepID, posID)
		return 0
	case "commit":
		if err := coord.CommitTx(posID); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Committed saga %s\n", posID)
		return 0
	case "compensate":
		wd := workDir()
		cfg, err := config.Load(filepath.Join(wd, config.DefaultConfigFile))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		eng := engine.New(cfg, be, id, wd)
		rep, err := coord.FailStepAndCompensate(context.Background(), posID, *stepID, *reason, tx.EngineCompensatorWithOptions(eng, posID, *allowUnverified), tx.WithIdempotentCompensate())
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Compensated saga %s (state=%s, order=%v, orphaned=%d)\n", rep.TxID, rep.FinalState, rep.CompensatedOrder, rep.OrphanedDependents)
		if len(rep.Unlinked) > 0 {
			fmt.Fprintf(os.Stderr, "note: no run is known for %s; whether these steps had an effect was not checked\n", strings.Join(rep.Unlinked, ", "))
		}
		return 0
	case "repair":
		return txRepair(coord, be, id, posID, *stepID, *reason, *txActor, *allowUnverified, *acceptOrphans, *planOnly)
	case "resolve":
		return txResolve(coord, be, id, posID, *stepID, *outcome, *reason, *txActor, *attemptID)
	case "status":
		s, err := coord.Get(posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		b, _ := json.MarshalIndent(s, "", "  ")
		fmt.Println(string(b))
		return 0
	case "list":
		for _, s := range coord.List() {
			fmt.Printf("%-24s %-14s steps=%d events=%d\n", s.TxID, s.State, len(s.StepOrder), len(s.Events))
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown tx subcommand %q\n", sub)
		return 2
	}
}

func cmdQuarantine(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo quarantine <agent-or-run-id> [--reason \"...\"] [--state <dir>]")
		return 2
	}
	var target string
	rest := args
	if !strings.HasPrefix(args[0], "-") {
		target = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("quarantine", flag.ContinueOnError)
	reason := fs.String("reason", "operator quarantine", "reason for surgical quarantine")
	stateFlag := fs.String("state", "", "shared state directory")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (overrides SEIGO_DSN)")
	isTx := fs.Bool("tx", false, "explicitly quarantine target as a transaction ID")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "usage: seigo quarantine <agent-or-run-id> [--tx] [--reason \"...\"] [--state <dir>]")
		return 2
	}

	res := config.ResolveStateDir(workDir(), resolveStateFlag(*stateFlag))
	dsn := strings.TrimSpace(*dsnFlag)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SEIGO_DSN"))
	}
	be, _, err := store.OpenBackend(context.Background(), res.Dir, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = be.Close() }()
	al := airlock.NewWithBackend(be)
	var rep *airlock.QuarantineReport
	if *isTx {
		rep, err = al.QuarantineTx(target, *reason)
	} else {
		rep, err = al.Quarantine(target, *reason)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("Quarantined target: %s\n", rep.Target)
	fmt.Printf("Agents fenced:      %v\n", rep.QuarantinedAgents)
	fmt.Printf("Runs fenced:        %v\n", rep.QuarantinedRuns)
	fmt.Printf("Reason:             %s\n", rep.Reason)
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

// outsideOf refuses a path inside dir: a backup of the state directory would
// restore the checkpoint together with the database it is there to check.
func outsideOf(dir, path string) error {
	real := func(p string) (string, error) {
		p, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	in, err := real(dir)
	if err != nil {
		return err
	}
	at, err := real(filepath.Dir(path))
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(in, at); err == nil && filepath.IsLocal(rel) {
		return fmt.Errorf("%s is inside the state directory %s, whose backups it must not be part of", path, dir)
	}
	return nil
}
