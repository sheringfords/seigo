package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/mcp"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// version is overridable at build time via -ldflags "-X main.version=..."
var version = "1.5.0-dev"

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
		printHelp(os.Stdout)
		return 2
	}
	return dispatch(args)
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
	res := statedir.Resolve(wd, resolveStateFlag(stateFlag))
	id, _, err := openIdentity(res.Dir)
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
	a := newReply("run", "usage: seigo run <action> --key <idempotency-key> [--input k=v ...] [--approve] [--json]", args)
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	key := fs.String("key", "", "name of this one intent: the same key never runs twice. An action without effect_identity needs it")
	approve := fs.Bool("approve", false, "explicitly approve an action requiring approval")
	actor := fs.String("actor", "", "actor name recorded in signed proof events")
	stateFlag := fs.String("state", "", "shared state directory")
	webhookFlag := fs.String("webhook", "", "webhook URL for UNCERTAIN/blocked replay alerts")
	var rawInputs inputList
	fs.Var(&rawInputs, "input", "action input as key=value (repeatable)")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(rest) == 0 {
		return a.missing(&nextAction{By: byAgent, Command: "seigo config explain --json", Why: "It lists the actions of seigo.yaml."}, "<action>")
	}
	if len(rest) > 1 {
		return a.wrong(fmt.Sprintf("seigo run takes one action, and %q is one more argument", rest[1]))
	}
	actionName := rest[0]

	inputs := make(map[string]string, len(rawInputs))
	for _, item := range rawInputs {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return a.wrong(fmt.Sprintf("invalid --input %q (expected key=value)", item))
		}
		inputs[strings.TrimSpace(k)] = v
	}

	eng, cleanup, err := openEngineWithOptions(true, *stateFlag, *webhookFlag)
	if err != nil {
		return a.failed(err, "")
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
			if a.json {
				return a.fail(problem{Code: codeUncertain, Error: err.Error(), ExitCode: 3, Run: showRun(res.Run), NextAction: nextFor(res.Run)})
			}
			fmt.Fprintf(os.Stderr, "BLOCKED: %v\n", err)
			return 3
		}
		if errors.Is(err, engine.ErrIntentKeyRequired) {
			return a.fail(problem{Code: codeMissing, Error: err.Error(), Missing: []string{"--key"},
				NextAction: &nextAction{By: byAgent, Command: "seigo run " + shellQuote(actionName) + " --key <name-of-this-intent> --json", Why: "Use the same key for a repeat, and another one for a second effect."}})
		}
		return a.failed(err, "")
	}

	r := res.Run
	if res.LockWarning != nil {
		fmt.Fprintf(os.Stderr, "warning: the action ran, but the lock of its resource could not be committed: %v\n", res.LockWarning)
	}
	if res.RecordWarning != nil {
		fmt.Fprintf(os.Stderr, "warning: the action succeeded, but that could not be recorded: %v\n", res.RecordWarning)
	}
	code, p := runExit(res)
	if a.json {
		if code != 0 {
			p.ExitCode, p.Run = code, showRun(r)
			return a.fail(p)
		}
		a.print(struct {
			OK           bool      `json:"ok"`
			Deduplicated bool      `json:"deduplicated"`
			Run          *shownRun `json:"run"`
		}{true, res.Deduplicated, showRun(r)})
		return 0
	}
	if res.Duplicate {
		fmt.Printf("Duplicate of Run %s, which was made with the same inputs. Nothing was executed. For a second effect give it a --key of its own.\n", r.ID)
	} else if res.Deduplicated {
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
		fmt.Printf("Target Output:   %s\n", shownOutput(r.TargetOutput))
	}
	if r.VerifyOutput != "" {
		fmt.Printf("Verify Output:   %s\n", r.VerifyOutput)
	}
	if r.ErrorSummary != "" {
		fmt.Printf("Detail:          %s\n", r.ErrorSummary)
	}
	if !res.Duplicate {
		switch r.State {
		case engine.StateAwaitingApproval:
			fmt.Printf("\nApproval required. Re-run with `--approve` and the same `--key %s` to dispatch.\n", r.IdempotencyKey)
		case engine.StateUncertain:
			fmt.Printf("\nExternal effect is UNCERTAIN. Blind replay is blocked.\nInspect external state, then run:\n  seigo reconcile %s --disposition <succeeded|failed|rolled_back> --reason \"...\"\n", r.ID)
		}
	}
	return code
}

// runExit is the exit code of seigo run, and what --json says if it is not 0.
func runExit(res *engine.RunResult) (int, problem) {
	r := res.Run
	if res.Duplicate {
		return 5, problem{Code: codeDuplicate, Error: "an equal call was made before as run " + r.ID + ", and nothing was executed now",
			NextAction: &nextAction{By: byAgent, Command: "seigo status " + shellQuote(r.ID) + " --json", Why: "Use the result of that run. A second effect needs a --key of its own."}}
	}
	switch r.State {
	case engine.StatePending, engine.StateDispatched:
		return 4, problem{Code: codeRunning, Error: "the run has not ended", NextAction: &nextAction{By: byAgent, Command: "seigo status " + shellQuote(r.ID) + " --json"}}
	case engine.StateAwaitingApproval:
		return 4, problem{Code: codeHeld, Error: "the run waits for an approval, and nothing was executed",
			NextAction: &nextAction{By: byPerson, Command: "seigo run " + shellQuote(r.ActionName) + " --key " + shellQuote(r.IdempotencyKey) + " --approve", Why: "A person decides, and runs it with the same inputs."}}
	case engine.StateUncertain:
		return 3, problem{Code: codeUncertain, Error: "the outcome is unknown: the action may have taken effect", NextAction: nextFor(r)}
	}
	if res.Succeeded() {
		return 0, problem{}
	}
	return 1, problem{Code: codeFailed, Error: cmp.Or(r.ErrorSummary, "the run ended as "+r.State)}
}

func cmdStatus(args []string) int {
	a := newReply("status", "usage: seigo status <run-id> [--json] [--state <dir>]", args)
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateFlag := fs.String("state", "", "shared state directory")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(rest) != 1 {
		return a.needsOne(rest, &nextAction{By: byAgent, Command: "seigo list --json", Why: "It lists the runs and their IDs."}, "<run-id>")
	}
	runID := rest[0]
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		return a.failed(err, runID)
	}
	defer cleanup()

	r, err := eng.GetRun(context.Background(), runID)
	if err != nil {
		return a.failed(err, runID)
	}
	attributes, err := eng.Store.RunAttributes(context.Background(), r.ID)
	if err != nil {
		return a.failed(err, runID)
	}
	shown := map[string]any{}
	for name, attribute := range attributes {
		shown[name] = attribute.Value()
		if text, ok := shown[name].(string); ok {
			shown[name] = proof.RedactTextSecrets(text)
		}
	}
	out := struct {
		OK         bool        `json:"ok"`
		Run        *shownRun   `json:"run"`
		NextAction *nextAction `json:"next_action,omitempty"`
	}{true, showRun(*r), nextFor(*r)}
	out.Run.Attributes = shown
	return a.done(out, func(w io.Writer) {
		fmt.Fprintf(w, "Run ID:          %s\n", r.ID)
		fmt.Fprintf(w, "Action:          %s\n", r.ActionName)
		fmt.Fprintf(w, "Idempotency Key: %s\n", r.IdempotencyKey)
		fmt.Fprintf(w, "State:           %s\n", r.State)
		fmt.Fprintf(w, "Created At:      %s\n", r.CreatedAt)
		fmt.Fprintf(w, "Updated At:      %s\n", r.UpdatedAt)
		fmt.Fprintf(w, "Generation:      %d\n", r.DispatchGeneration)
		if r.ExitCode != nil {
			fmt.Fprintf(w, "Exit Code:       %d\n", *r.ExitCode)
		}
		if r.ErrorSummary != "" {
			fmt.Fprintf(w, "Error Summary:   %s\n", r.ErrorSummary)
		}
		for _, name := range slices.Sorted(maps.Keys(shown)) {
			fmt.Fprintf(w, "Attribute:       %s=%v\n", name, shown[name])
		}
		if r.ReconciliationDisposition != "" {
			fmt.Fprintf(w, "Reconciliation:  %s by %s at %s (%s)\n", r.ReconciliationDisposition, r.ReconciliationActor, r.ReconciledAt, r.ReconciliationReason)
		}
	})
}

func cmdList(args []string) int {
	a := newReply("list", "usage: seigo list [--limit N] [--json] [--state <dir>]", args)
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	limit := fs.Int("limit", 25, "maximum runs to display")
	stateFlag := fs.String("state", "", "shared state directory")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(rest) > 0 {
		return a.wrong(fmt.Sprintf("seigo list takes no argument %q", rest[0]))
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		return a.failed(err, "")
	}
	defer cleanup()

	runs, err := eng.Store.ListRuns(context.Background(), *limit)
	if err != nil {
		return a.failed(err, "")
	}
	out := struct {
		OK   bool        `json:"ok"`
		Runs []*shownRun `json:"runs"`
	}{true, []*shownRun{}}
	for _, r := range runs {
		out.Runs = append(out.Runs, showRun(r))
	}
	return a.done(out, func(w io.Writer) {
		if len(runs) == 0 {
			fmt.Fprintln(w, "No runs recorded yet.")
			return
		}
		fmt.Fprintf(w, "%-22s %-20s %-18s %-28s %s\n", "RUN ID", "ACTION", "STATE", "IDEMPOTENCY KEY", "UPDATED (UTC)")
		for _, r := range runs {
			fmt.Fprintf(w, "%-22s %-20s %-18s %-28s %s\n", r.ID, r.ActionName, r.State, r.IdempotencyKey, r.UpdatedAt)
		}
	})
}

// shownProbe is what the target's probe said, as --json prints it.
type shownProbe struct {
	Verdict string `json:"verdict"`
	Driver  string `json:"driver"`
	Reason  string `json:"reason"`
}

func cmdReconcile(args []string) int {
	a := newReply("reconcile", "usage: seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason \"...\" [--actor \"...\"] [--json]\n   or: seigo reconcile --auto <run-id> [--json]", args)
	fs := flag.NewFlagSet("reconcile", flag.ContinueOnError)
	auto := fs.Bool("auto", false, "probe configured authoritative reconciliation driver instead of human disposition")
	disposition := fs.String("disposition", "", "human disposition: succeeded, failed, or rolled_back")
	reason := fs.String("reason", "", "audit reason explaining how external state was verified")
	actor := fs.String("actor", "", "operator label (defaults to local-operator)")
	generation := fs.Int64("generation", 0, "dispatch_generation of the run that you looked at; refuse if it was sent again since")
	stateFlag := fs.String("state", "", "shared state directory")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(rest) != 1 {
		return a.needsOne(rest, &nextAction{By: byAgent, Command: "seigo changes --json", Why: "It lists the runs whose outcome is unknown."}, "<run-id>")
	}
	runID := rest[0]
	var lacks []string
	for _, f := range []struct{ name, value string }{{"--disposition", *disposition}, {"--reason", *reason}} {
		if strings.TrimSpace(f.value) == "" {
			lacks = append(lacks, f.name)
		}
	}
	switch {
	case *auto && len(lacks) < 2:
		return a.wrong("--auto asks the probe, so it goes with neither --disposition nor --reason")
	case !*auto && len(lacks) > 0:
		return a.missing(&nextAction{By: byAgent, Command: "seigo reconcile --auto " + shellQuote(runID) + " --json", Why: "It asks the read-only probe. Only a person who looked at the target gives a disposition."}, lacks...)
	}

	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		return a.failed(err, runID)
	}
	defer cleanup()

	type settled struct {
		OK    bool        `json:"ok"`
		Run   *shownRun   `json:"run"`
		Probe *shownProbe `json:"probe,omitempty"`
	}
	if *auto {
		res, err := eng.AutoReconcile(context.Background(), runID)
		if err != nil {
			if errors.Is(err, engine.ErrProbeInconclusive) && res != nil {
				if a.json {
					return a.fail(problem{Code: codeInconclusive, Error: err.Error(), ExitCode: 3, Run: showRun(res.Run), NextAction: settleByPerson(runID)})
				}
				fmt.Fprintf(os.Stderr, "INCONCLUSIVE (%s): %s\n", res.Probe.Driver, res.Probe.Reason)
				fmt.Fprintf(os.Stderr, "Run %s remains UNCERTAIN; human reconciliation required.\n", res.Run.ID)
				return 3
			}
			return a.failed(err, runID)
		}
		return a.done(settled{true, showRun(res.Run), &shownProbe{string(res.Probe.Verdict), res.Probe.Driver, res.Probe.Reason}}, func(w io.Writer) {
			fmt.Fprintf(w, "Auto-Reconciled Run %s\n", res.Run.ID)
			fmt.Fprintf(w, "Verdict:     %s (%s)\n", res.Probe.Verdict, res.Probe.Driver)
			fmt.Fprintf(w, "State:       %s\n", res.Run.State)
			fmt.Fprintf(w, "Disposition: %s\n", res.Run.ReconciliationDisposition)
			fmt.Fprintf(w, "Actor:       %s\n", res.Run.ReconciliationActor)
			fmt.Fprintf(w, "Reason:      %s\n", res.Run.ReconciliationReason)
		})
	}

	r, err := eng.Reconcile(context.Background(), engine.ReconcileRequest{
		RunID:       runID,
		Disposition: *disposition,
		Reason:      *reason,
		Actor:       *actor,
		Generation:  *generation,
	})
	if err != nil {
		return a.failed(err, runID)
	}
	return a.done(settled{OK: true, Run: showRun(*r)}, func(w io.Writer) {
		fmt.Fprintf(w, "Reconciled Run %s\n", r.ID)
		fmt.Fprintf(w, "State:       %s\n", r.State)
		fmt.Fprintf(w, "Disposition: %s\n", r.ReconciliationDisposition)
		fmt.Fprintf(w, "Actor:       %s\n", r.ReconciliationActor)
		fmt.Fprintf(w, "Reason:      %s\n", r.ReconciliationReason)
	})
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

// cmdVerify checks any evidence offline: a proof bundle, an Execution Witness, a
// shadow or an execution receipt, an anchor log, an epoch bundle or a probe pack. A run's ID stands for its record in the local state directory, and a
// session's ID runs the session's checks on its server.
func cmdVerify(args []string) int {
	a := newReply("verify", "", args)
	if !a.json {
		return (&verification{stdout: os.Stdout, stderr: os.Stderr}).run(args)
	}
	var out, errs bytes.Buffer
	v := &verification{json: true, stdout: &out, stderr: &errs}
	return a.verified(v, v.run(args), out.Bytes(), errs.String())
}

func (v *verification) run(args []string) int {
	usage := func() int {
		v.missing = []string{"<file | run-id | session>"}
		fmt.Fprintln(v.stderr, "usage: seigo verify <proof.json | witness.json | receipt.json | anchor.log | epoch-bundle.json | probe-pack.yaml | run-id | session> [--key <signing.pub | key_id=base64>]... [--key-history <keys.json>] [--merkle attestation.json] [--merkle-head <hex>] [--anchor <log>]... [--anchor-proof <file>] [--bundle <proof.json>] [--require-terminal] [--json]")
		return 2
	}
	vfs := flag.NewFlagSet("verify", flag.ContinueOnError)
	vfs.SetOutput(v.stderr)
	vfs.Bool("json", false, "print one JSON value, also for an error")
	merklePath := vfs.String("merkle", "", "Merkle epoch-root attestation to verify against the bundle")
	var trusted verifyKeys
	vfs.Var(&trusted, "key", "public key of a server that you trust: its signing.pub, or <key_id>=<base64> as seigo witness key prints it (repeat for a run that was open while the key changed)")
	serverFlag := vfs.String("server", "", "server of a shadow session (or set SEIGO_SERVER)")
	stateFlag := vfs.String("state", "", "local state directory of a run")
	merkleHead := vfs.String("merkle-head", "", "expected digest of the last epoch root (detects a truncated tail)")
	historyFile := vfs.String("key-history", "", "key history of a server that you trust (its keys.json), in place of --key")
	var anchorLogs inputList
	vfs.Var(&anchorLogs, "anchor", "anchor log that must have every event (repeat for copies from several places)")
	anchorProof := vfs.String("anchor-proof", "", "what seigo anchor prove printed for the run")
	requireTerminal := vfs.Bool("require-terminal", false, "refuse an execution receipt of a run that has not ended")
	bundleFile := vfs.String("bundle", "", "proof bundle of the run, to check a witness against --anchor")
	files, err := parseAround(vfs, args)
	if err != nil {
		return 2
	}
	if len(files) != 1 {
		return usage()
	}
	v.subject = files[0]
	if isEpochBundle(files[0]) {
		v.kind = "epoch bundle"
		if *merklePath != "" || *merkleHead != "" || *anchorProof != "" || *bundleFile != "" || *requireTerminal {
			fmt.Fprintln(v.stderr, "error: an epoch bundle takes --key or --key-history, and --anchor")
			return 2
		}
		ring, err := trusted.keyring(*historyFile)
		if err != nil {
			fmt.Fprintf(v.stderr, "error: %v\n", err)
			return 2
		}
		if ring == nil {
			v.missing = []string{"--key"}
		}
		return verifyEpochBundle(files[0], ring, anchorLogs, v.stdout, v.stderr)
	}
	if (len(anchorLogs) > 0) != (*anchorProof != "") || *bundleFile != "" && len(anchorLogs) == 0 {
		fmt.Fprintln(v.stderr, "error: --anchor and --anchor-proof go together, and --bundle needs both")
		return 2
	}
	ring, err := trusted.keyring(*historyFile)
	if err != nil {
		fmt.Fprintf(v.stderr, "error: %v\n", err)
		return 2
	}
	v.keys = "bundled"
	if ring != nil {
		v.keys = "trusted"
	}
	if ring == nil && (*merklePath != "" || len(anchorLogs) > 0) {
		v.missing = []string{"--key"}
		fmt.Fprintln(v.stderr, "error: --merkle and --anchor need a --key or --key-history that you got from the operator: the key inside the file proves nothing about who signed it")
		return 2
	}
	if *merkleHead != "" && *merklePath == "" {
		fmt.Fprintln(v.stderr, "error: --merkle-head needs --merkle: without an attestation the head is not checked")
		return 2
	}
	data, err := os.ReadFile(files[0])
	if errors.Is(err, os.ErrNotExist) && !strings.ContainsAny(files[0], `./\`) {
		// No file has this name, so it is an ID. The checks below need the file.
		if ring != nil {
			fmt.Fprintf(v.stderr, "error: there is no file %s; --key, --key-history, --merkle and --anchor need one (seigo proof %s --format json)\n", files[0], files[0])
			return 2
		}
		if *requireTerminal {
			fmt.Fprintf(v.stderr, "error: there is no file %s; --require-terminal needs the execution receipt, which GET /v1/runs/<run-id>/receipt answers\n", files[0])
			return 2
		}
		if change.IsSessionID(files[0]) {
			if *serverFlag == "" {
				*serverFlag = defaultServer()
			}
			return v.verifySession(*serverFlag, files[0])
		}
		return v.verifyRun(*stateFlag, files[0])
	}
	if err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: read %s: %v\n", files[0], err)
		return 1
	}
	var anchored *proof.Anchored
	if len(anchorLogs) > 0 {
		if anchored, err = openAnchored(anchorLogs, *anchorProof, ring, v.stderr); err != nil {
			fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
	}
	kind := evidenceKind(data)
	if kind == kindExecutionReceipt && ring == nil && !*requireTerminal {
		kind = "proof" // its events, against the key that it brings along
	}
	v.kind = kind
	if *requireTerminal && kind != kindExecutionReceipt {
		fmt.Fprintln(v.stderr, "error: --require-terminal is for an execution receipt")
		return 2
	}
	if kind != "proof" {
		if *merklePath != "" {
			fmt.Fprintln(v.stderr, "error: --merkle is for a proof bundle")
			return 2
		}
		if anchored != nil {
			if kind != "witness" || *bundleFile == "" {
				fmt.Fprintln(v.stderr, "error: --anchor is for a proof bundle, or for the witness of a run with --bundle <proof.json>")
				return 2
			}
			return trusted.verifyAnchored(v, data, *bundleFile, ring, anchored)
		}
		return trusted.verify(v, kind, files[0], ring, *requireTerminal)
	}
	var bundle proof.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: invalid proof JSON: %v\n", err)
		return 1
	}
	verify, by := proof.VerifyBundle, "bundled key only"
	if ring != nil {
		by = "trusted keys"
		verify = func(b proof.Bundle) (*proof.VerifyResult, error) { return ring.VerifyBundle(b, anchored) }
	}
	res, err := verify(bundle)
	if err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(v.stdout, "EVENT SIGNATURES VERIFIED (%s, excludes summary and claims)\n", by)
	fmt.Fprintf(v.stdout, "  Run ID:          %s\n", oneLine(res.RunID))
	fmt.Fprintf(v.stdout, "  Action:          %s\n", oneLine(res.ActionName))
	fmt.Fprintf(v.stdout, "  Events Verified: %d\n", res.EventsVerified)
	fmt.Fprintf(v.stdout, "  Signing Key:     %s\n", res.KeyID)
	fmt.Fprintf(v.stdout, "  Root Hash:       %s\n", res.RootHash)
	if anchored != nil {
		var hashes []string
		for _, ev := range bundle.Events {
			hashes = append(hashes, ev.EventHash)
		}
		epoch, err := anchored.Require(hashes)
		if err != nil {
			fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		fmt.Fprintf(v.stdout, "ANCHORED (every event is in the anchor log)\n")
		fmt.Fprintf(v.stdout, "  Last Epoch:      %d\n", epoch)
	}
	if *merklePath != "" {
		chain, err := verifyMerkleAttestationFile(bundle, *merklePath, *merkleHead, ring, anchored)
		if err != nil {
			fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
			return 1
		}
		fmt.Fprintf(v.stdout, "MERKLE EPOCH ROOTS VERIFIED (trusted keys; signed at export, not anchored)\n")
		fmt.Fprintf(v.stdout, "  Epochs:          %d\n", chain.Epochs)
		fmt.Fprintf(v.stdout, "  Leaves:          %d\n", chain.Leaves)
		fmt.Fprintf(v.stdout, "  Head:            %s\n", chain.Head)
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
	policyDefault := fs.String("policy-default", "", "what happens to a mutating call for which seigo.yaml says nothing: deny (the default), require_approval or allow")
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
		fmt.Fprintln(os.Stderr, "usage: seigo proxy [--scope <name>] [--agent-id <id>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--trust-tool-annotations] [--policy-default deny|require_approval|allow] [--passthrough-methods m1,m2] [--timeout 60s] [--principal <name>] [--session-id <id> --epoch <n> [--branch-id main]] [--resource-key <key>] [--webhook <url>] -- <downstream-mcp-cmd> [args...]")
		return 2
	}
	timeout, err := time.ParseDuration(strings.TrimSpace(*timeoutStr))
	if err != nil || timeout <= 0 {
		fmt.Fprintf(os.Stderr, "error: invalid --timeout %q\n", *timeoutStr)
		return 2
	}
	fmt.Fprintln(os.Stderr, legacyStdio)

	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, cfgErr := config.Load(cfgPath)
	if cfgErr != nil && !errors.Is(cfgErr, os.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "error: %v\n", cfgErr)
		return 1
	}
	res := statedir.Resolve(wd, resolveStateFlag(*stateFlag))
	id, _, err := openIdentity(res.Dir)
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

	if *policyDefault == "" {
		if cfg == nil {
			fmt.Fprintln(os.Stderr, "warning: there is no seigo.yaml and no --policy-default, so every mutating call is refused (--policy-default require_approval holds each one for seigo approve). Without a target in seigo.yaml that declares effect_identity, a call also needs a key in its _meta")
		} else {
			warnUndecided(cfg, os.Stderr)
			noteKeys(cfg, os.Stderr)
		}
	}
	notifier := alert.New(resolveWebhookFlag(*webhookFlag))
	p, err := proxy.New(proxy.Options{
		Scope:         resolvedScope,
		ReadOnlyTools: splitCSV(*readOnlyCSV),
		MutatingTools: splitCSV(*mutatingCSV),
		// The downstream server is untrusted unless the operator opts in.
		TrustToolAnnotations: *trustHints,
		PassthroughMethods:   splitCSV(*passthroughCSV),
		PolicyDefault:        *policyDefault,
		CallTimeout:          timeout,
		WorkDir:              wd,
		Config:               cfg,
		Guard:                guard.Request{AgentID: resolvedAgentID, SessionID: session, Epoch: *epochFlag, BranchID: branch, ResourceKey: strings.TrimSpace(*resourceFlag)},
		Principal:            *principalFlag,
		Notifier:             notifier,
		Warnings:             os.Stderr,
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

	res := statedir.Resolve(workDir(), resolveStateFlag(*stateFlag))
	st, _, err := store.OpenBackend(context.Background(), res.Dir, resolveDSNFlag(*dsnFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var cursor store.EventCursor
	if !*fromStart {
		cursor, err = st.LatestEvent(ctx)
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
			cursor = se.Cursor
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
	res := statedir.Resolve(wd, resolveStateFlag(*stateFlag))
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
			id, _, err := openIdentity(res.Dir)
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
		if cfg.AgentTargets != nil {
			fmt.Printf("Agent Grants:    OK default deny, %d agents listed (who reaches what: seigo config explain)\n", len(cfg.AgentTargets))
		}
		if err := loadDefaultEnv(); err != nil {
			fmt.Printf("Secrets File:    ERROR (%v)\n", err)
			okAll = false
		}
		// Not a fault: another user or host may run the server.
		if _, _, err := cfg.Resolve(os.Getenv); err != nil {
			fmt.Printf("Tokens:          WARN %s (seigo up --init-tokens makes them)\n", strings.ReplaceAll(err.Error(), "\n", "; "))
		}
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
		fmt.Printf("Next:            seigo up --demo shows it work; your coding agent can write %s by %s\n", config.DefaultConfigFile, playbookURL)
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

// legacyStdio is said by seigo proxy and seigo wrap, on standard error.
const legacyStdio = "note: seigo proxy and seigo wrap are kept for older setups: they run as the agent's user and know no grants. For new ones use seigo serve, and seigo connect --stdio in the harness"

func cmdWrap(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(os.Stderr, "usage: seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] [--policy-default deny|require_approval|allow] -- <mcp-cmd> [args...]")
		return 2
	}
	target := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	scope := fs.String("scope", "", "logical server scope (defaults to derived server name)")
	stateFlag := fs.String("state", "", "explicit shared state directory")
	readOnly := fs.String("read-only-tools", "", "comma-separated read-only tool names")
	policyDefault := fs.String("policy-default", "", "passed to seigo proxy: deny, require_approval or allow")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] -- <mcp-cmd> [args...]")
		return 2
	}
	fmt.Fprintln(os.Stderr, legacyStdio)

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
	switch *policyDefault {
	case "":
		fmt.Fprintln(os.Stderr, "note: a mutating call for which seigo.yaml says nothing will be refused; --policy-default require_approval holds it for seigo approve instead")
		fmt.Fprintln(os.Stderr, "note: the target "+serverName+" in seigo.yaml needs effect_identity, because this client sends no key with a write")
	case config.DefaultDeny, config.DefaultRequireApproval, config.DefaultAllow:
		proxyArgs = append(proxyArgs, "--policy-default", *policyDefault)
	default:
		fmt.Fprintf(os.Stderr, "error: --policy-default %q must be deny, require_approval or allow\n", *policyDefault)
		return 2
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

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " \t\n'\"\\$`!#&*()[]{}|;<>?") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// maxFreeDiskMiB is an exbibyte: more is a mistake, and far more does not fit in bytes.
const maxFreeDiskMiB = 1 << 40

func cmdServe(args []string) int { return serve(args, os.Stderr, nil) }

// serve runs the server until it is told to stop. ready, if set, gets its address as soon
// as it takes calls.
func serve(args []string, stderr io.Writer, ready func(url string)) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:7700", "HTTP listen address")
	stateFlag := fs.String("state", "", "shared state directory (for SQLite backend)")
	dsnFlag := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	webhookFlag := fs.String("webhook", "", "webhook URL for UNCERTAIN/blocked replay alerts")
	agentToken := fs.String("agent-token", "", "Bearer token for agent role (or set SEIGO_AGENT_TOKEN)")
	agentTokens := fs.String("agent-tokens", "", "named agent tokens as principal:token,principal2:token2")
	operatorToken := fs.String("operator-token", "", "Bearer token for operator role (or set SEIGO_OPERATOR_TOKEN)")
	operatorTokens := fs.String("operator-tokens", "", "named operator tokens as principal:token,principal2:token2")
	insecureLocalDev := fs.Bool("insecure-local-dev", false, "run without tokens: everybody who reaches the port is an operator (loopback IP address only)")
	fs.Bool("allow-insecure-no-auth", false, "removed: see --insecure-local-dev and --trust-upstream-tls")
	trustUpstreamTLS := fs.Bool("trust-upstream-tls", false, "allow plain HTTP on an address that is not loopback: you vouch that a proxy in front ends TLS and that nothing else reaches the address")
	agentUser := fs.String("agent-uid", "", "OS user (uid or name) that agents run as, to refuse shared state directories")
	unsafeSharedStateDir := fs.Bool("unsafe-allow-shared-state-dir", false, "allow starting even when the state directory is inside .git, group/world-writable, or writable by --agent-uid (dev/test only)")
	checkpointPath := fs.String("authority-checkpoint", "", "file outside the database, and outside its backups, that shows when the database was restored from a backup (required when listening on a non-loopback address)")
	unsafeNoCheckpoint := fs.Bool("unsafe-no-authority-checkpoint", false, "allow listening on a non-loopback address without --authority-checkpoint (disables restore detection)")
	unsafeFsyncOff := fs.Bool("unsafe-allow-fsync-off", false, "start on a PostgreSQL server that runs with fsync=off, which can lose the record of calls that were sent (test databases only)")
	rotateIncarnation := fs.Bool("rotate-incarnation", false, "begin a new authority incarnation at this start, also after a clean stop: every lease, approval token and awakeable from before ends")
	acceptRestored := fs.Uint64("accept-restored-database", 0, "start once with a database that is behind its --authority-checkpoint; the value is in the error message")
	allowShell := fs.Bool("allow-shell-actions", false, "let the HTTP approve, probe, repair and compensate routes execute configured shell actions on this host (NOT sandboxed; no credential isolation)")
	appaBits := fs.Int64("appa-default-budget-bits", ifc.DefaultBudgetBits, "bits that one principal's child scopes may let through, for good, without an operator's grant (overrides appa_budget_bits; 0: none)")
	allowShadowVerify := fs.Bool("allow-local-shadow-verify", false, "let authenticated operators run a shadow session's verify command on this host (runs agent-written code, NOT sandboxed)")
	tlsCert := fs.String("tls-cert", "", "server certificate PEM; serves HTTPS (requires --tls-key)")
	tlsKey := fs.String("tls-key", "", "server private key PEM")
	clientCA := fs.String("mtls-client-ca", "", "trusted client CA PEM; every client must then have a certificate (requires --tls-cert and --tls-key)")
	mtlsOperators := fs.String("mtls-operators", "", "comma-separated namespaced workload IDs granted operator role")
	publicURL := fs.String("public-url", "", "trusted external HTTPS origin for DPoP verification")
	requireDPoP := fs.Bool("require-dpop", false, "require enrolled device-bound tokens and DPoP proofs (requires mTLS)")
	notifyURL := fs.String("notify-url", "", "operator-configured HTTPS signed notification endpoint")
	notifySecret := fs.String("notify-secret", "", "outbound signing key (or SEIGO_NOTIFY_SECRET); at least 32 bytes")
	notifyInboundSecret := fs.String("notify-inbound-secret", "", "distinct inbound callback key (or SEIGO_NOTIFY_INBOUND_SECRET)")
	notifyFormat := fs.String("notify-format", "generic", "signed notification format: generic, slack, telegram, discord")
	notifyChatID := fs.String("notify-chat-id", "", "Telegram notification chat ID")
	anchorFile := fs.String("anchor-file", "", "append the signed epoch roots of all events to this file, outside the state directory and best on append-only storage")
	anchorURL := fs.String("anchor-url", "", "post the signed epoch roots of all events to this HTTPS URL")
	anchorEvery := fs.Duration("anchor-interval", 5*time.Minute, "how often new events are anchored (1s to 24h)")
	minFreeDisk := fs.Uint("min-free-disk-mib", 1024, "free MiB that the disk of the state directory needs; with less /v1/health says degraded, and with less than an eighth of it a server with SQLite is unhealthy (0: not checked)")
	logFormat := fs.String("log-format", "text", "how the server writes its log to standard error: text or json, one record per line")
	drainTimeout := fs.Duration("drain-timeout", 15*time.Second, "how long calls in flight may take when the server is stopped, before they are cut off and recorded as UNCERTAIN (0s to 10m); the process ends at most 15 seconds after that")
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if !slices.Contains(logging.Formats, *logFormat) {
		fmt.Fprintf(stderr, "error: --log-format: %v\n", logging.ErrFormat)
		return 2
	}
	if *drainTimeout < 0 || *drainTimeout > config.MaxTargetTimeout {
		fmt.Fprintf(stderr, "error: --drain-timeout must be 0s to %s\n", config.MaxTargetTimeout)
		return 2
	}
	if *anchorEvery < time.Second || *anchorEvery > 24*time.Hour {
		fmt.Fprintln(stderr, "error: --anchor-interval must be 1s to 24h")
		return 2
	}
	if *appaBits < 0 || *appaBits > ifc.MaxGrantBits {
		fmt.Fprintf(stderr, "error: --appa-default-budget-bits must be 0..%d\n", ifc.MaxGrantBits)
		return 2
	}
	var appaOverride *int64 // only a flag that was given overrides seigo.yaml
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "appa-default-budget-bits" {
			appaOverride = appaBits
		}
	})

	retired := false
	fs.Visit(func(f *flag.Flag) { retired = retired || f.Name == "allow-insecure-no-auth" })
	if retired {
		fmt.Fprintln(stderr, "error: --allow-insecure-no-auth was removed. Set SEIGO_AGENT_TOKEN and SEIGO_OPERATOR_TOKEN; behind a proxy that ends TLS add --trust-upstream-tls. To try Seigo out on this machine without tokens: --insecure-local-dev with a loopback --listen")
		return 2
	}

	tlsEnabled := *tlsCert != "" || *tlsKey != ""
	mtlsEnabled := *clientCA != ""
	if mtlsEnabled && !tlsEnabled {
		fmt.Fprintln(stderr, "error: --mtls-client-ca requires --tls-cert and --tls-key")
		return 2
	}
	reach := exposure{listen: *listen, tls: tlsEnabled, mtls: mtlsEnabled, trustUpstreamTLS: *trustUpstreamTLS, insecureLocalDev: *insecureLocalDev}
	if err := reach.check(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := requireAuthorityCheckpoint(*listen, *checkpointPath, *insecureLocalDev, *unsafeNoCheckpoint); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	var tlsConfig *tls.Config
	if tlsEnabled {
		if *tlsCert == "" || *tlsKey == "" {
			fmt.Fprintln(stderr, "error: --tls-cert and --tls-key must be supplied together")
			return 2
		}
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			fmt.Fprintln(stderr, "error: cannot load TLS certificate/key")
			return 2
		}
		tlsConfig = server.ServerTLSConfig(cert)
		if mtlsEnabled {
			caPEM, err := os.ReadFile(*clientCA)
			pool := x509.NewCertPool()
			if err != nil || !pool.AppendCertsFromPEM(caPEM) {
				fmt.Fprintln(stderr, "error: cannot load client CA pool")
				return 2
			}
			tlsConfig, err = server.TLSConfig(cert, pool)
			if err != nil {
				fmt.Fprintln(stderr, "error: invalid mTLS configuration")
				return 2
			}
		}
	}
	if *requireDPoP && !mtlsEnabled {
		fmt.Fprintln(stderr, "error: --require-dpop requires mTLS for trusted device enrollment")
		return 2
	}
	if *requireDPoP {
		origin, err := url.Parse(*publicURL)
		if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil || origin.RawQuery != "" || origin.ForceQuery || origin.Opaque != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
			fmt.Fprintln(stderr, "error: --require-dpop requires --public-url with the trusted external HTTPS origin")
			return 2
		}
	}
	if *minFreeDisk > maxFreeDiskMiB {
		fmt.Fprintf(stderr, "error: --min-free-disk-mib is more than %d\n", maxFreeDiskMiB)
		return 2
	}
	if *mtlsOperators != "" && !mtlsEnabled {
		fmt.Fprintln(stderr, "error: --mtls-operators requires mTLS")
		return 2
	}
	wd := workDir()
	cfgPath := filepath.Join(wd, config.DefaultConfigFile)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		cfg = &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{}}
	}

	authCfg, err := serveTokens(cfg, *agentToken, *agentTokens, *operatorToken, *operatorTokens)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	logger, err := logging.New(stderr, *logFormat, serveSecrets(authCfg, *notifySecret, *notifyInboundSecret)...)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	store.SetAuditWarnings(logging.Lines(logger))
	var notes io.Writer = stderr // for a person who starts the server
	if *logFormat == "json" {
		notes = logging.Lines(logger)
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
	authCfg.MTLS = mtlsEnabled
	authCfg.MTLSOperators = map[string]bool{}
	for _, workload := range splitCSV(*mtlsOperators) {
		authCfg.MTLSOperators[workload] = true
	}
	if err := authCfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := server.CheckLabels(cfg); err != nil {
		fmt.Fprintf(stderr, "error: %s: %v\n", cfgPath, err)
		return 2
	}
	if unbound := authCfg.UnboundPrincipals(); len(unbound) > 0 {
		fmt.Fprintf(notes, "warning: principal_tenants does not list %s; every request from them will be refused (403 tenant_unbound)\n", strings.Join(unbound, ", "))
	}
	if *requireDPoP && len(authCfg.MTLSOperators) == 0 {
		fmt.Fprintln(stderr, "error: DPoP enrollment requires --mtls-operators with an explicit supervisor workload ID")
		return 2
	}
	if err := requireRoles(authCfg, *insecureLocalDev); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if !*insecureLocalDev {
		if err := warnSharedUser(*agentUser, os.Getuid(), notes); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}
	reach.warn(notes)
	warnSecretFlags(fs, resolveDSNFlag(*dsnFlag), notes)
	warnUndecided(cfg, notes)
	noteKeys(cfg, notes)
	if !*insecureLocalDev { // there nobody has a name to grant anything to
		warnOpenGrants(cfg, notes)
	}

	res := statedir.ResolveServe(wd, resolveStateFlag(*stateFlag))
	if err := checkStateDir(res.Dir, *agentUser, os.Getuid(), *insecureLocalDev, *unsafeSharedStateDir); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	id, _, err := openIdentity(res.Dir)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	keys, err := proof.ServerKeyring(res.Dir, id)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	anchors, err := newAnchors(res.Dir, id, *anchorFile, *anchorURL)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	limits, err := cfg.Limits()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	pg := store.PostgresOptions{AllowFsyncOff: *unsafeFsyncOff}
	pg.Connections, pg.OperatorConnections = limits.Connections()
	be, backendKind, err := store.OpenBackendWith(ctx, res.Dir, resolveDSNFlag(*dsnFlag), pg)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = be.Close() }()
	if *unsafeFsyncOff {
		fmt.Fprintln(notes, "warning: --unsafe-allow-fsync-off is on: a crash of the machine of PostgreSQL can lose the record of calls that were sent, and they can be sent again. It is for test databases only.")
	}
	for _, a := range anchors {
		if err := notify.CheckAnchor(ctx, be, a); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}

	if *checkpointPath != "" {
		if err := outsideOf(res.Dir, *checkpointPath); err != nil {
			fmt.Fprintf(stderr, "error: --authority-checkpoint: %v\n", err)
			return 2
		}
	}

	registry := metrics.New()
	notifier := alert.New(resolveWebhookFlag(*webhookFlag))
	if notifier != nil {
		notifier.Log, notifier.Metrics = logger, registry
	}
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
			fmt.Fprintln(stderr, "error: signed notifications require distinct inbound/outbound keys of at least 32 bytes")
			return 2
		}
		endpoint, parseErr := url.Parse(*notifyURL)
		if parseErr != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			fmt.Fprintln(stderr, "error: --notify-url must be an HTTPS endpoint")
			return 2
		}
		if _, err = notify.FormatEvent(notify.Format(*notifyFormat), notify.Event{}, *notifyChatID); err != nil {
			fmt.Fprintln(stderr, "error: invalid notification format or missing chat ID")
			return 2
		}
	}
	if err := shadow.CheckSurfaces(cfg.Shadow); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	// Leases and approval tokens from before this start end here, unless the last stop
	// was clean and the checkpoint shows that the database is as it was left.
	auth := authority.New(be, *checkpointPath, nil)
	auth.Rotate = *rotateIncarnation
	if err := auth.Start(ctx, *acceptRestored); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if life, why := auth.Started(); why == "" {
		logger.Info("the authority incarnation goes on after a clean stop", "incarnation", life.Number)
	} else {
		logger.Warn("the authority incarnation is new: issue leases and approval tokens again", "incarnation", life.Number, "reason", why)
	}
	srv := server.New(server.Options{
		Logger:        logger,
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
		Keys:          keys,
		Notifier:      notifier,
		Auth:          authCfg,
		// Only with a loopback IP address, and never together with tokens.
		InsecureLocalDev: *insecureLocalDev,
		WorkDir:          wd,
		StateDir:         res.Dir,
		Metrics:          registry,
		MinFreeDisk:      uint64(*minFreeDisk) << 20,
		BackendKind:      backendKind,
		Version:          version,
		// Shell actions are unsandboxed; server.New prints a loud warning when on.
		AllowShellActions: *allowShell,
		APPABudgetBits:    appaOverride,

		AllowLocalShadowVerify: *allowShadowVerify,
		StrictShadowMasking:    !*insecureLocalDev && !loopbackIP(*listen),
	})

	leader, err := store.NewLeader(be, "serve-maintenance", 30*time.Second)
	if err != nil {
		fmt.Fprintln(stderr, "error: cannot initialize maintenance leader")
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
				logger.Error("the maintenance sweep was interrupted and is tried again", "error", err)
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
	drained := false // everything that spends has ended, and the database is sound
	defer func() {
		cancelMaintenance()
		select {
		case <-maintenanceDone:
		case <-time.After(3 * time.Second): // a database that does not answer
			logger.Warn("the maintenance sweep did not end in time")
			return
		}
		if !drained {
			return
		}
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := auth.Stop(stopCtx); err != nil {
			logger.Warn("the clean stop is not on record, so the next start ends all leases and approval tokens", "error", err)
		}
	}()
	if len(anchors) > 0 {
		anchorCtx, cancelAnchors := context.WithCancel(context.WithoutCancel(ctx))
		anchorsDone := make(chan struct{})
		go func() {
			defer close(anchorsDone)
			runAnchors(anchorCtx, be, id, anchors, *anchorEvery, logger, registry)
		}()
		defer func() { // after the last calls have ended
			cancelAnchors()
			select {
			case <-anchorsDone:
			case <-time.After(10 * time.Second):
				logger.Warn("the last events are not anchored yet; the next start does it")
			}
		}()
	}
	httpSrv := &http.Server{
		TLSConfig:         tlsConfig,
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	var poisoned <-chan struct{}
	if p, ok := be.(interface{ Poisoned() <-chan struct{} }); ok {
		poisoned = p.Poisoned()
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		sound := true
		select {
		case <-ctx.Done():
			logger.Info("stopping", "drain_timeout", drainTimeout.String())
		case <-poisoned:
			sound = false
			logger.Error("a sync of the database to disk failed; stopping. Check the disk and start again: the next start reads back what is on it")
		}
		stop() // a second signal ends the process at once
		if err := srv.Shutdown(httpSrv, *drainTimeout); err != nil {
			logger.Warn("not everything ended in time", "error", err)
			sound = false
		}
		logger.Info("stopped", "clean", sound)
		drained = sound
	}()
	// Before the store closes: calls in flight and the last records are written.
	defer func() {
		stop()
		<-stopped
	}()

	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Error("the listener stopped unexpectedly", "error", err)
		return 1
	}
	logger.Info("listening on "+scheme+"://"+*listen, "version", version, "backend", backendKind)
	if ready != nil {
		ready(scheme + "://" + listener.Addr().String())
	}
	var serveErr error
	if tlsEnabled {
		serveErr = httpSrv.ServeTLS(listener, "", "")
	} else {
		serveErr = httpSrv.Serve(listener)
	}
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		logger.Error("the listener stopped unexpectedly", "error", serveErr)
		return 1
	}
	select {
	case <-poisoned:
		return 1 // a supervisor starts it again
	default:
		return 0
	}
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

	res := statedir.Resolve(workDir(), resolveStateFlag(*stateFlag))
	id, _, err := openIdentity(res.Dir)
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
		s, err := coord.Begin(context.Background(), posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Started saga %s (state=%s)\n", s.TxID, s.State)
		return 0
	case "step":
		err := coord.AddStep(context.Background(), posID, tx.Step{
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
		if err := coord.CommitStep(context.Background(), posID, *stepID, *runID); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("Committed step %s in saga %s\n", *stepID, posID)
		return 0
	case "commit":
		if err := coord.CommitTx(context.Background(), posID); err != nil {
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
		s, err := coord.Get(context.Background(), posID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		b, _ := json.MarshalIndent(s, "", "  ")
		fmt.Println(string(b))
		return 0
	case "list":
		sagas, err := coord.List(context.Background())
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		for _, s := range sagas {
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

	res := statedir.Resolve(workDir(), resolveStateFlag(*stateFlag))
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
		rep, err = al.QuarantineTx(context.Background(), target, *reason)
	} else {
		rep, err = al.Quarantine(context.Background(), target, *reason)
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

// warnUndecided tells an operator whose file is from before policy.default what
// it now means.
func warnOpenGrants(cfg *config.Config, w io.Writer) {
	if open := cfg.OpenToEveryAgent(); len(open) > 0 {
		fmt.Fprintf(w, "warning: seigo.yaml grants nothing, so every agent token reaches %s. List who may reach what under agent_targets: and agent_apps:, or use a version 2 file (seigo config explain)\n", strings.Join(open, ", "))
	}
}

func warnUndecided(cfg *config.Config, w io.Writer) {
	if open := cfg.UndecidedDefaults(); len(open) > 0 {
		fmt.Fprintf(w, "warning: no policy.default for %s: a write there that no rule allows is refused. Set policy.default to deny to confirm that, to require_approval, or to allow\n", strings.Join(open, ", "))
	}
}

// noteKeys names the targets that refuse a call without a key, which earlier versions
// took.
func noteKeys(cfg *config.Config, w io.Writer) {
	if names := cfg.CallersNeedKeys(); len(names) > 0 {
		fmt.Fprintf(w, "note: a write to %s without a key of its own (X-Seigo-Key, or %s in _meta of a tools/call) is refused. For clients that cannot send one, name the arguments that identify the write under effect_identity\n", strings.Join(names, ", "), protocol.MetaIntentKey)
	}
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
