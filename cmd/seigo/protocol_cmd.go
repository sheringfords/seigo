package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
)

func cmdConnect(args []string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	harness := fs.String("harness", protocol.HarnessClaude, "target harness: "+strings.Join(protocol.SupportedHarnesses, ", "))
	serverURL := fs.String("server", defaultServer(), "Seigo server base URL (or set SEIGO_SERVER)")
	target := fs.String("target", "", "configured target name on the Seigo server (default: the only one in ./seigo.yaml)")
	tokenEnv := fs.String("token-env", protocol.DefaultTokenEnvVar, "environment variable holding bearer token (token is never printed)")
	serverName := fs.String("server-name", "", "MCP server name in harness config (defaults to seigo-<target>)")
	agentID := fs.String("agent-id", "", "optional X-Seigo-Agent-Id header value")
	allowHTTP := fs.Bool("allow-insecure-http", false, "allow plain http:// for non-loopback servers")
	stdioMode := fs.Bool("stdio", false, "run live stdio JSON-RPC bridge to <server>/mcp/<target> using token from --token-env")
	timeout := fs.Duration("timeout", defaultBridgeTimeout, "with --stdio: how long to wait for the server's answer to one message")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(os.Stderr, "error: --timeout must be positive")
		return 2
	}
	if strings.TrimSpace(*target) == "" {
		only, err := onlyTarget()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: --target is required: %v\n", err)
			return 2
		}
		*target = only
	}
	cfg := protocol.ConnectConfig{
		Harness:           strings.TrimSpace(*harness),
		ServerURL:         strings.TrimSpace(*serverURL),
		Target:            strings.TrimSpace(*target),
		TokenEnvVar:       strings.TrimSpace(*tokenEnv),
		ServerName:        strings.TrimSpace(*serverName),
		AgentID:           strings.TrimSpace(*agentID),
		AllowInsecureHTTP: *allowHTTP,
	}
	if *stdioMode {
		envName := cfg.TokenEnvVar
		if envName == "" {
			envName = protocol.DefaultTokenEnvVar
		}
		cfg.Token = strings.TrimSpace(os.Getenv(envName))
		client, err := protocol.NewConnectClient(cfg, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if err := newBridge(client, os.Stdout, os.Stderr, *timeout).run(os.Stdin); err != nil {
			fmt.Fprintf(os.Stderr, "stdin error: %v\n", err)
			return 1
		}
		return 0
	}
	rendered, err := protocol.Render(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println(rendered)
	return 0
}

// onlyTarget returns the target of ./seigo.yaml, if there is just one.
func onlyTarget() (string, error) {
	cfg, err := config.Load(filepath.Join(workDir(), config.DefaultConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("there is no seigo.yaml here to take it from")
	}
	if err != nil {
		return "", err
	}
	names := slices.Sorted(maps.Keys(cfg.Targets))
	if len(names) != 1 {
		return "", fmt.Errorf("seigo.yaml has %d targets (%s)", len(names), strings.Join(names, ", "))
	}
	return names[0], nil
}

// parseAround parses flags before and after the other arguments, which it
// returns. The flag package alone stops at the first of those.
func parseAround(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
}

func cmdReceipt(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: seigo receipt verify <receipt.json> --trusted-key <pub.pem> [--require-terminal]")
		return 2
	}
	fs := flag.NewFlagSet("receipt verify", flag.ContinueOnError)
	var keyPaths inputList
	fs.Var(&keyPaths, "trusted-key", "path to pinned Ed25519 public key PEM (repeatable, required)")
	requireTerminal := fs.Bool("require-terminal", false, "reject non-terminal execution receipts")
	files, err := parseAround(fs, args[1:])
	if err != nil {
		return 2
	}
	if len(files) != 1 {
		fmt.Fprintln(os.Stderr, "error: receipt file path is required")
		return 2
	}
	if len(keyPaths) == 0 {
		fmt.Fprintln(os.Stderr, "error: at least one --trusted-key <pub.pem> is required")
		return 2
	}
	var pems []string
	for _, p := range keyPaths {
		b, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading trusted key %q: %v\n", p, err)
			return 1
		}
		pems = append(pems, string(b))
	}
	keys, err := protocol.ParseTrustedKeys(pems...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing trusted keys: %v\n", err)
		return 1
	}
	return verifyReceipt(files[0], keys, *requireTerminal, os.Stdout, os.Stderr)
}

// verifyReceipt checks an execution receipt. keys are by the ID that events carry.
func verifyReceipt(file string, keys map[string]ed25519.PublicKey, requireTerminal bool, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintf(stderr, "error reading receipt: %v\n", err)
		return 1
	}
	bundle, err := protocol.ParseReceipt(raw)
	if err != nil {
		fmt.Fprintf(stderr, "error parsing receipt: %v\n", err)
		return 1
	}
	ver, err := protocol.VerifyReceipt(bundle, protocol.VerifyOptions{
		TrustedKeys:     keys,
		RequireTerminal: requireTerminal,
	})
	out, _ := json.MarshalIndent(ver, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "INVALID RECEIPT: %v\n", err)
		if len(out) > 0 && string(out) != "null" {
			fmt.Fprintln(stdout, string(out))
		}
		return 1
	}
	fmt.Fprintln(stdout, string(out))
	return 0
}
