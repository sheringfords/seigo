package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/statedir"
)

const probeUsage = `usage:
  seigo probe verify <pack.yaml> [--json] [--attest <file>] [--state <dir>]

Checks a probe pack (seigo.probe-pack.v0) and runs it against a server on this
machine that gives ambiguous answers. Nothing is sent to the origin of the pack.
--attest signs the result with this server's key, if every case passed.

Exit code: 0 every case passed, 1 the pack was refused, 2 wrong usage.`

func cmdProbe(args []string) int { return runProbeCmd(args, os.Stdout, os.Stderr) }

func runProbeCmd(args []string, stdout, stderr io.Writer) int {
	a := newReply("probe verify", probeUsage, args)
	a.stdout, a.stderr = stdout, stderr
	if len(args) == 0 || args[0] != "verify" {
		return a.missing(nil, "verify")
	}
	fs := flag.NewFlagSet("probe verify", flag.ContinueOnError)
	attest := fs.String("attest", "", "file for the signed attestation that seigo.yaml needs")
	state := fs.String("state", "", "shared state directory, which holds the key")
	files, ok := a.parse(fs, args[1:])
	if !ok {
		return 2
	}
	if len(files) != 1 {
		return a.missing(nil, "<pack.yaml>")
	}
	if *state != "" && *attest == "" {
		return a.missing(nil, "--attest")
	}
	raw, err := reconcile.ReadPackFile(files[0])
	if err != nil {
		return a.fail(problem{Code: codeUsage, Error: err.Error(), ExitCode: 2, NextAction: a.help()})
	}

	var out struct {
		OK bool `json:"ok"`
		*reconcile.GateReport
		Code        string `json:"code,omitempty"`
		Error       string `json:"error,omitempty"`
		ExitCode    int    `json:"exit_code,omitempty"`
		Attestation string `json:"attestation,omitempty"`
		PackKey     string `json:"pack_key,omitempty"`
	}
	ctx := context.Background()
	if *attest == "" {
		var p *reconcile.ProbePack
		if p, err = reconcile.ParseProbePack(raw); err == nil {
			out.GateReport, err = reconcile.VerifyProbePack(ctx, p)
		}
	} else {
		out.PackKey, out.GateReport, err = attestPack(ctx, raw, *attest, *state)
		if err == nil {
			out.Attestation = *attest
		}
	}
	out.OK = err == nil && out.GateReport.Passed
	if !out.OK {
		if err == nil {
			err = errors.New("the pack did not pass the gate")
		}
		out.Code, out.Error, out.ExitCode = codeNotVerified, err.Error(), 1
	}
	if a.json {
		a.print(out)
	} else {
		if r := out.GateReport; r != nil {
			fmt.Fprintf(stdout, "pack    %s\ndigest  %s\nasks    %s %s\n", r.Pack, r.PackDigest, r.Method, r.Origin)
			for _, c := range r.Cases {
				verdict := "ok"
				if !c.Passed {
					verdict = "FAILED"
				}
				fmt.Fprintf(stdout, "%-6s  %s: %s\n", verdict, c.Name, c.Got)
				if !c.Passed {
					fmt.Fprintf(stdout, "        want %s: %s\n", c.Want, c.Reason)
				}
			}
		}
		if out.Attestation != "" {
			fmt.Fprintf(stdout, "signed  %s\nkey     %s\n", out.Attestation, out.PackKey)
		}
	}
	if !out.OK {
		fmt.Fprintf(stderr, "REFUSED: %v\n", err)
		return 1
	}
	return 0
}

// attestPack signs a pack that passes the gate with the key of the server whose
// state directory this is, and returns that key as pack_key takes it.
func attestPack(ctx context.Context, raw []byte, file, state string) (string, *reconcile.GateReport, error) {
	id, _, err := openIdentity(statedir.Resolve(workDir(), resolveStateFlag(state)).Dir)
	if err != nil {
		return "", nil, err
	}
	a, report, err := reconcile.AttestProbePack(ctx, raw, id, time.Now())
	if err != nil {
		return "", report, err
	}
	signed, err := json.MarshalIndent(a, "", "  ")
	if err == nil {
		err = atomicfile.Write(file, append(signed, '\n'), 0o644)
	}
	return base64.StdEncoding.EncodeToString(id.PublicKey), report, err
}
