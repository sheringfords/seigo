package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/protocol"
)

func cmdConnect(args []string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	harness := fs.String("harness", protocol.HarnessClaude, "target harness: claude, codex, cursor, mcp, http")
	serverURL := fs.String("server", "http://127.0.0.1:8787", "Seigo server base URL")
	target := fs.String("target", "", "configured target name on the Seigo server (required)")
	tokenEnv := fs.String("token-env", protocol.DefaultTokenEnvVar, "environment variable holding bearer token (token is never printed)")
	serverName := fs.String("server-name", "", "MCP server name in harness config (defaults to seigo-<target>)")
	agentID := fs.String("agent-id", "", "optional X-Seigo-Agent-Id header value")
	allowHTTP := fs.Bool("allow-insecure-http", false, "allow plain http:// for non-loopback servers")
	stdioMode := fs.Bool("stdio", false, "run live stdio JSON-RPC bridge to <server>/mcp/<target> using token from --token-env")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*target) == "" {
		fmt.Fprintln(os.Stderr, "error: --target is required")
		return 2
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
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
		sessionHdrs := make(http.Header)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			resp, err := client.Send(context.Background(), []byte(line), sessionHdrs)
			if err != nil {
				fmt.Fprintf(os.Stderr, "bridge error: %v\n", err)
				continue
			}
			protocol.CopyMCPHeaders(sessionHdrs, resp.Header)
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
			ct := resp.Header.Get("Content-Type")
			_ = resp.Body.Close()
			writeBridgeResponse(os.Stdout, ct, body)
		}
		if err := scanner.Err(); err != nil {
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

// writeBridgeResponse writes an HTTP MCP response to a stdio JSON-RPC stream.
// When the upstream returns text/event-stream (SSE), it parses SSE event blocks
// (stripping event:/id:/retry:/comment lines and joining multi-line data: blocks)
// and emits one compact JSON-RPC message per line.
func writeBridgeResponse(w io.Writer, contentType string, body []byte) {
	if len(bytes.TrimSpace(body)) == 0 {
		return
	}
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "text/event-stream") {
		_, _ = fmt.Fprintln(w, strings.TrimSpace(string(body)))
		return
	}
	var dataLines []string
	flush := func() {
		if len(dataLines) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if joined == "" {
			return
		}
		// Compact multi-line JSON onto a single line for NDJSON stdio framing.
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(joined)) == nil {
			_, _ = fmt.Fprintln(w, compact.String())
			return
		}
		_, _ = fmt.Fprintln(w, strings.ReplaceAll(joined, "\n", " "))
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			if strings.HasPrefix(val, " ") {
				val = val[1:]
			}
			dataLines = append(dataLines, val)
		}
	}
	flush()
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
	raw, err := os.ReadFile(files[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error reading receipt: %v\n", err)
		return 1
	}
	bundle, err := protocol.ParseReceipt(raw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error parsing receipt: %v\n", err)
		return 1
	}
	ver, err := protocol.VerifyReceipt(bundle, protocol.VerifyOptions{
		TrustedKeys:     keys,
		RequireTerminal: *requireTerminal,
	})
	out, _ := json.MarshalIndent(ver, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID RECEIPT: %v\n", err)
		if len(out) > 0 && string(out) != "null" {
			fmt.Println(string(out))
		}
		return 1
	}
	fmt.Println(string(out))
	return 0
}
