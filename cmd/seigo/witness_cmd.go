package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/witness"
)

const witnessUsage = `usage:
  seigo witness export --run <id> [--session <id>] [--format standalone|in-toto] [--out <file>] [--event-key <old signing.pub>]...
  seigo witness export --session <id> [...]        (the promotion of a shadow session)
  seigo witness verify <file> [--key <key_id>=<base64>]... [--mod-proof]
  seigo witness key                                (this server's key, as --key takes it)

verify ends with 0 only if a key that you gave signed the witness, 1 if the
witness is invalid, 2 for wrong usage, and 3 if the witness is intact but no
key that you gave signed it. --mod-proof also requires the one seigo.mod-proof.v1
in the witness, and prints it. docs/witness-v1.md is the specification.`

const (
	exitInvalid   = 1
	exitUsage     = 2
	exitUntrusted = 3
)

func cmdWitness(args []string) int { return runWitnessCmd(args, os.Stdout, os.Stderr) }

func runWitnessCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int { fmt.Fprintln(stderr, witnessUsage); return exitUsage }
	if len(args) == 0 {
		return usage()
	}
	fs := flag.NewFlagSet("witness "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch args[0] {
	case "export":
		run := fs.String("run", "", "run to export")
		session := fs.String("session", "", "shadow session: alone, its promotion; with --run, the session that the run belongs to")
		format := fs.String("format", "standalone", "standalone or in-toto")
		out := fs.String("out", "", "file to write (default standard output)")
		state := fs.String("state", "", "shared state directory")
		var old keyFiles
		fs.Var(&old, "event-key", "public key file that signed older events, after a change of the server's key (repeatable)")
		if rest, err := parseAround(fs, args[1:]); err != nil || len(rest) != 0 || *run == "" && *session == "" || *format != "standalone" && *format != "in-toto" {
			return usage()
		}
		file, err := exportWitness(*state, *run, *session, *format, old)
		if err == nil && *out != "" {
			err = atomicfile.Write(*out, file, 0o644)
		} else if err == nil {
			_, err = stdout.Write(file)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "verify":
		pins := witnessPins{}
		fs.Var(&pins, "key", "key that you trust, as <key_id>=<base64 of the 32-byte public key> (repeatable)")
		mod := fs.Bool("mod-proof", false, "require the seigo.mod-proof.v1 in the witness, and print it")
		files, err := parseAround(fs, args[1:])
		if err != nil || len(files) != 1 {
			return usage()
		}
		return verifyWitness(files[0], pins, *mod, stdout, stderr)
	case "key":
		state := fs.String("state", "", "shared state directory")
		if rest, err := parseAround(fs, args[1:]); err != nil || len(rest) != 0 {
			return usage()
		}
		eng, done, err := openEngineWithOptions(false, *state, "")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer done()
		pub := eng.Identity.PublicKey
		fmt.Fprintln(stdout, pinOf(pub))
		return 0
	}
	return usage()
}

func exportWitness(state, runID, sessionID, format string, eventKeys keyFiles) ([]byte, error) {
	eng, done, err := openEngineWithOptions(false, state, "")
	if err != nil {
		return nil, err
	}
	defer done()
	history, err := proof.ReadKeyHistory(statedir.Resolve(workDir(), resolveStateFlag(state)).Dir)
	if err != nil {
		return nil, err
	}
	for id, pub := range history.SafeKeys() {
		if eventKeys == nil {
			eventKeys = keyFiles{}
		}
		eventKeys[id] = pub
	}
	ctx := context.Background()
	x := witness.Export{Identity: eng.Identity, EventKeys: eventKeys, Config: eng.Config, Now: time.Now()}
	var session *shadow.Session
	if sessionID != "" {
		if session, err = shadow.Stored(ctx, eng.Store, sessionID); err != nil {
			return nil, fmt.Errorf("session %s: %w", sessionID, err)
		}
	}
	var file []byte
	if runID == "" {
		file, err = x.Session(session)
	} else {
		run, rerr := eng.GetRun(ctx, runID)
		if rerr != nil {
			return nil, rerr
		}
		bundle, berr := eng.BuildProof(ctx, run.ID)
		if berr != nil {
			return nil, berr
		}
		file, err = x.Run(*run, *bundle, session)
	}
	if err != nil || format == "standalone" {
		return file, err
	}
	return witness.InToto(eng.Identity.Key(), file)
}

// witnessPins is the repeatable --key flag.
type witnessPins map[string]ed25519.PublicKey

func (p *witnessPins) String() string { return "" }

func (p *witnessPins) Set(v string) error {
	id, text, _ := strings.Cut(v, "=")
	pub, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != text {
		return errors.New("want <key_id>=<base64 of the 32-byte public key>")
	}
	if witness.KeyID(pub) != id {
		return fmt.Errorf("this key's ID is %s", witness.KeyID(pub))
	}
	(*p)[id] = pub
	return nil
}

func verifyWitness(file string, pins witnessPins, mod bool, stdout, stderr io.Writer) int {
	f, err := os.Open(file)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, witness.MaxBytes+1))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitUsage
	}
	enc := json.NewEncoder(stdout)
	var r *witness.Result
	var out struct {
		*witness.Result
		ModProof *witness.ModProof `json:"mod_proof,omitempty"`
	}
	if mod {
		out.ModProof, r, err = witness.VerifyModProof(raw, pins)
	} else {
		r, err = witness.Verify(raw, pins)
	}
	if err != nil {
		var why *witness.Error
		if !errors.As(err, &why) {
			why = &witness.Error{Code: "internal", Detail: err.Error()}
		}
		_ = enc.Encode(map[string]any{"ok": false, "trusted": false, "error": why.Code, "detail": why.Detail})
		fmt.Fprintf(stderr, "INVALID: %v\n", err)
		return exitInvalid
	}
	out.Result = r
	_ = enc.Encode(out)
	if !r.Trusted {
		fmt.Fprintln(stderr, "NOT TRUSTED: the witness is intact, but no key given with --key signed it")
		return exitUntrusted
	}
	return 0
}
