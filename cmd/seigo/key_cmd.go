package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/statedir"
)

func cmdKey(args []string) int { return runKey(args, os.Stdout, os.Stderr) }

func runKey(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, `usage: seigo key show
       seigo key encrypt --passphrase-file <file>
       seigo key rotate
       seigo key compromised <key-id> --at <time> [--anchor <log>]...
       seigo key history
Each takes [--state <dir>]. Stop every server before encrypt and rotate.`)
		return exitUsage
	}
	if len(args) == 0 {
		return usage()
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("key "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "", "shared state directory")
	next := fs.String("passphrase-file", "", "encrypt: file with the new passphrase")
	at := fs.String("at", "", "compromised: earliest time at which somebody else may have had the key (RFC 3339)")
	var anchors inputList
	fs.Var(&anchors, "anchor", "compromised: anchor log, whose last epoch before --at becomes the checkpoint (repeatable)")
	rest, err := parseAround(fs, args[1:])
	if err != nil || (args[0] == "compromised") != (len(rest) == 1) || len(rest) > 1 {
		return usage()
	}
	dir := statedir.Resolve(workDir(), resolveStateFlag(*state)).Dir
	now := time.Now()
	switch args[0] {
	case "show":
		id, _, err := openIdentity(dir)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%s\n%s", id.KeyID, id.PublicPEM)
		return 0
	case "history":
		id, _, err := openIdentity(dir)
		if err != nil && !errors.Is(err, proof.ErrKeyCompromised) {
			return fail(err)
		}
		h, err := proof.UpdateKeyHistory(dir, id, now, nil)
		if err != nil {
			return fail(err)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(h); err != nil {
			return fail(err)
		}
		return 0
	case "encrypt":
		if *next == "" {
			return usage()
		}
		if os.Getenv(signerCommandEnv) != "" {
			return fail(fmt.Errorf("%s is set: that key is not here", signerCommandEnv))
		}
		was, err := readPassphrase(os.Getenv(passphraseFileEnv))
		if err != nil {
			return fail(err)
		}
		to, err := readPassphrase(*next)
		if err != nil {
			return fail(err)
		}
		id, err := proof.EncryptKey(dir, was, to)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Encrypted %s (%s).\nSet %s=%s for every command and server that uses it.\nBackups and old disk blocks can still have the key as it was. If somebody may have read them: seigo key rotate\n",
			filepath.Join(dir, proof.PrivateKeyFilename), id.KeyID, passphraseFileEnv, *next)
		return 0
	case "rotate":
		signer, err := signerFromEnv()
		if err != nil {
			return fail(err)
		}
		pass, err := readPassphrase(os.Getenv(passphraseFileEnv))
		if err != nil {
			return fail(err)
		}
		old, cur, err := proof.RotateKey(dir, pass, signer, now)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Version %d of the signing key is %s.\nVersion %d, %s, is retired: it still verifies what it signed.\n", cur.Version, cur.KeyID, old.Version, old.KeyID)
		if signer == nil {
			fmt.Fprintf(stdout, "Its private key is in %s. Destroy it when no backup needs it.\n", filepath.Join(dir, fmt.Sprintf("signing.v%d.key", old.Version)))
		}
		fmt.Fprintf(stdout, "Give %s to everybody who verifies.\n", filepath.Join(dir, proof.HistoryFilename))
		return 0
	case "compromised":
		since, err := time.Parse(time.RFC3339Nano, *at)
		if err != nil {
			fmt.Fprintln(stderr, "error: --at needs a time such as 2026-12-24T18:00:00Z")
			return exitUsage
		}
		// The key in use may be the one that is marked, a second time.
		id, _, err := openIdentity(dir)
		if err != nil && !errors.Is(err, proof.ErrKeyCompromised) {
			return fail(err)
		}
		var c *proof.Checkpoint
		h, err := proof.UpdateKeyHistory(dir, id, now, func(h proof.KeyHistory) (proof.KeyHistory, error) {
			if len(anchors) > 0 {
				keys, err := h.Keyring()
				if err != nil {
					return h, err
				}
				log, err := openAnchorLog(anchors, keys, stderr)
				if err != nil {
					return h, err
				}
				if c = log.Before(since); c == nil {
					return h, fmt.Errorf("the anchor log has no epoch from before %s", since.Format(time.RFC3339))
				}
			}
			return h.Compromised(rest[0], since, c)
		})
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%s is marked as compromised since %s.\n", rest[0], since.UTC().Format(time.RFC3339))
		if c != nil {
			fmt.Fprintf(stdout, "What it signed counts up to epoch %d (%s), with an anchor proof.\n", c.Epoch, c.Digest)
		} else {
			fmt.Fprintln(stdout, "Nothing that it signed counts any more, because there is no --anchor to show what is older.")
		}
		if h.Current().KeyID == rest[0] {
			fmt.Fprintln(stdout, "It is the key in use, so no server starts with it. Next: seigo key rotate")
		}
		fmt.Fprintf(stdout, "Give %s to everybody who verifies.\n", filepath.Join(dir, proof.HistoryFilename))
		return 0
	}
	return usage()
}
