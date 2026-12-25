package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sheringfords/seigo/internal/evidence"
	"github.com/sheringfords/seigo/internal/shadow"
)

const evidenceUsage = `usage:
  seigo evidence keygen --key-file <file>
  seigo evidence sign --key-file <file> --session <session.json> --name <requirement> --kind test|property|fuzz|static|agent
                      --engine <name> [--engine-version <v>] --report <file>
                      (--format junit|sarif|go-test-json [--fail-on error|warning|note] | --cases <n> --failures <n>)
                      [--started <RFC 3339>] [--finished <RFC 3339>]

Runs where the test engine runs. <session.json> is what seigo shadow status
<session> printed after verification. The signed bundle goes to standard output;
bring it to the server with seigo shadow evidence. Exit code: 0 the engine passed
the candidate, 1 it did not (the bundle is still written) or signing failed.`

func cmdEvidence(args []string) int { return runEvidenceCmd(args, os.Stdout, os.Stderr) }

func runEvidenceCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int { fmt.Fprintln(stderr, evidenceUsage); return 2 }
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("evidence "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key-file", "", "the engine's own Ed25519 key; keep it from the authors of candidates")
	session := fs.String("session", "", "JSON of the verified session")
	report := fs.String("report", "", "the engine's report")
	format := fs.String("format", "", "junit, sarif or go-test-json: count cases and failures in the report")
	failOn := fs.String("fail-on", "error", "sarif: the lowest level that fails")
	cases := fs.Int64("cases", -1, "how many cases ran (without --format)")
	failures := fs.Int64("failures", -1, "how many failed (without --format)")
	started := fs.String("started", "", "when the engine started (default: finished)")
	finished := fs.String("finished", "", "when it finished (default: the report's modification time)")
	b := evidence.Bundle{}
	fs.StringVar(&b.Name, "name", "", "the requirement in the app's configuration")
	fs.StringVar(&b.Kind, "kind", "", "test, property, fuzz, static or agent")
	fs.StringVar(&b.Engine, "engine", "", "name of the engine")
	fs.StringVar(&b.Version, "engine-version", "", "version of the engine")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintf(stderr, "error: %v\n", err); return 1 }
	switch {
	case fs.NArg() > 0 || *keyFile == "":
		return usage()
	case args[0] == "keygen":
		key, err := newWorkerKey(*keyFile)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		return 0
	case args[0] != "sign" || *session == "" || *report == "" || (*format == "") != (*cases >= 0 && *failures >= 0):
		return usage()
	}
	key, err := readWorkerKey(*keyFile)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(*session)
	if err != nil {
		return fail(err)
	}
	var s shadow.Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return fail(err)
	}
	if s.State != shadow.StateVerified || s.Witness == nil || s.Witness.SessionID != s.ID {
		return fail(errors.New("the session is not verified: evidence is about its witness"))
	}
	b.App, b.SessionID = s.App, s.ID
	if b.Subject, err = s.Witness.Digest(); err != nil {
		return fail(err)
	}
	info, err := os.Stat(*report)
	if err != nil {
		return fail(err)
	}
	if raw, err = os.ReadFile(*report); err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(raw)
	b.ReportSHA256, b.Cases, b.Failures = hex.EncodeToString(sum[:]), *cases, *failures
	if *format != "" {
		if b.Cases, b.Failures, err = evidence.Summarize(*format, raw, *failOn); err != nil {
			return fail(err)
		}
	}
	if b.FinishedAt = *finished; b.FinishedAt == "" {
		b.FinishedAt = info.ModTime().UTC().Format(time.RFC3339)
	}
	if b.StartedAt = *started; b.StartedAt == "" {
		b.StartedAt = b.FinishedAt
	}
	code := 0
	if b.Verdict = evidence.Pass; b.Failures > 0 || b.Cases == 0 {
		b.Verdict, code = evidence.Fail, 1
		fmt.Fprintf(stderr, "%s did not pass the candidate: %d cases, %d failures\n", b.Engine, b.Cases, b.Failures)
	}
	if err := b.Sign(key); err != nil {
		return fail(err)
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return fail(err)
	}
	return code
}
