package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/archive"
	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/store"
)

const archiveUsage = `usage: seigo anchor export --file <log> --out <dir> [--older-than 720h] [--config <seigo.yaml>] [--state <dir>] [--dsn <dsn>]
       seigo anchor prune <bundle>... --file <log> [--older-than 720h] [--dry-run] [--config <seigo.yaml>] [--state <dir>] [--dsn <dsn>]`

// runArchive is seigo anchor export and seigo anchor prune.
func runArchive(args []string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("anchor "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "", "shared state directory")
	dsn := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	configFile := fs.String("config", filepath.Join(workDir(), config.DefaultConfigFile), "configuration of the servers, for its longest window")
	var logs inputList
	fs.Var(&logs, "file", "anchor log, from where the anchor keeps it (repeatable)")
	olderThan := fs.Duration("older-than", archive.DefaultMinAge, "for how long a run must have been over")
	export := args[0] == "export"
	var out *string
	dry := new(bool)
	if export {
		out = fs.String("out", "", "directory for the bundles")
	} else {
		dry = fs.Bool("dry-run", false, "say what would be deleted, and delete nothing")
	}
	files, err := parseAround(fs, args[1:])
	if err != nil {
		return exitUsage
	}
	if len(logs) == 0 || export != (len(files) == 0) || export && *out == "" {
		fmt.Fprintln(stderr, archiveUsage)
		return exitUsage
	}
	cfg, err := config.Load(*configFile)
	if err != nil {
		return fail(fmt.Errorf("the configuration says for how long a run is needed; name it with --config: %w", err))
	}
	if least := max(cfg.LongestWindow(), store.MinPruneAge); *olderThan < least {
		return fail(fmt.Errorf("--older-than %s is too short: %s counts runs for %s after their end", *olderThan, *configFile, least))
	}
	ctx := context.Background()
	dir := statedir.Resolve(workDir(), resolveStateFlag(*state)).Dir
	be, _, err := store.OpenBackend(ctx, dir, resolveDSNFlag(*dsn))
	if err != nil {
		return fail(err)
	}
	defer func() { _ = be.Close() }()
	id, _, err := openIdentity(dir)
	if err != nil {
		return fail(err)
	}
	for _, path := range logs {
		if err := outsideOf(dir, path); err != nil {
			return fail(fmt.Errorf("the anchor file: %w", err))
		}
	}
	a := &archive.Archive{Store: be, MinAge: *olderThan, Now: time.Now}
	if a.Keys, err = proof.ServerKeyring(dir, id); err != nil {
		return fail(err)
	}
	if a.Log, err = openAnchorLog(logs, a.Keys, stderr); err != nil {
		return fail(err)
	}
	if export {
		if err := atomicfile.MkdirAll(*out, 0o700); err != nil {
			return fail(err)
		}
		if err := outsideOf(dir, filepath.Join(*out, "bundle")); err != nil {
			return fail(err)
		}
		done, err := a.Export(ctx, id, func(b proof.EpochBundle, v *proof.VerifiedEpochBundle) error {
			raw, err := json.Marshal(b)
			if err != nil {
				return err
			}
			if len(raw) > proof.MaxEpochBundle {
				return errors.New("a bundle would be too large")
			}
			path := filepath.Join(*out, fmt.Sprintf("epochs-%d-%d-%s.json", v.First, v.Last, v.Digest[:12]))
			if err := atomicfile.Create(path, raw, 0o600); err != nil {
				return err
			}
			// What counts is what the disk gives back.
			if _, _, err := readEpochBundle(path, a.Keys, a.Log); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			fmt.Fprintf(stdout, "%s has %d runs with %d events of epochs %d to %d\n", path, v.Runs, v.Events, v.First, v.Last)
			return nil
		})
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "exported %d runs with %d events; nothing was deleted\n", done.Runs, done.Events)
		printKept(stdout, done.Kept)
		return 0
	}
	for _, path := range files {
		b, _, err := readEpochBundle(path, a.Keys, a.Log)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", path, err))
		}
		res, err := a.Prune(ctx, b, *dry)
		did := "deleted"
		if *dry {
			did = "would delete"
		}
		fmt.Fprintf(stdout, "%s: %s %d runs with %d events; %d were gone already\n", path, did, res.Pruned, res.Events, res.Gone)
		reasons := map[string]int{}
		for _, why := range res.Kept {
			reasons[why]++
		}
		printKept(stdout, reasons)
		if err != nil {
			return fail(err)
		}
	}
	return 0
}

func printKept(w io.Writer, reasons map[string]int) {
	for _, why := range slices.Sorted(maps.Keys(reasons)) {
		fmt.Fprintf(w, "  %d runs stay: %s\n", reasons[why], why)
	}
}

// isEpochBundle reports whether a file claims to be an epoch bundle. Its first field says so.
func isEpochBundle(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	dec := json.NewDecoder(io.LimitReader(f, 4096))
	for _, want := range []json.Token{json.Delim('{'), "schema", proof.EpochBundleSchema} {
		if got, err := dec.Token(); err != nil || got != want {
			return false
		}
	}
	return true
}

// readEpochBundle reads and verifies a bundle. log may be nil.
func readEpochBundle(path string, keys *proof.Keyring, log *proof.AnchorLog) (proof.EpochBundle, *proof.VerifiedEpochBundle, error) {
	info, err := os.Stat(path)
	if err != nil {
		return proof.EpochBundle{}, nil, err
	}
	if info.Size() > proof.MaxEpochBundle {
		return proof.EpochBundle{}, nil, fmt.Errorf("%w: it is too large", proof.ErrEpochBundle)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return proof.EpochBundle{}, nil, err
	}
	b, err := proof.ParseEpochBundle(raw)
	if err != nil {
		return b, nil, err
	}
	v, err := keys.VerifyEpochBundle(b, log)
	return b, v, err
}

// verifyEpochBundle is seigo verify for an epoch bundle.
func verifyEpochBundle(file string, keys *proof.Keyring, logs []string, stdout, stderr io.Writer) int {
	if keys == nil {
		fmt.Fprintln(stderr, "error: an epoch bundle needs a --key or --key-history that you got from the operator")
		return exitUsage
	}
	refuse := func(err error) int {
		fmt.Fprintf(stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	var log *proof.AnchorLog
	if len(logs) > 0 {
		var err error
		if log, err = openAnchorLog(logs, keys, stderr); err != nil {
			return refuse(err)
		}
	}
	b, v, err := readEpochBundle(file, keys, log)
	if err != nil {
		return refuse(err)
	}
	title := "EPOCH BUNDLE VERIFIED (trusted keys; its epochs were not compared with an anchor log, see --anchor)"
	if log != nil {
		title = "EPOCH BUNDLE VERIFIED AND ANCHORED"
	}
	fmt.Fprintf(stdout, "%s\n  Log:    %s\n  Epochs: %d, from %d to %d\n  Runs:   %d\n  Events: %d\n  Digest: %s\n", title, oneLine(b.Scope), len(b.Epochs), v.First, v.Last, v.Runs, v.Events, v.Digest)
	return 0
}
