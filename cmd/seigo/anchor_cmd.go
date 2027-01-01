package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/store"
)

func cmdAnchor(args []string) int { return runAnchor(args, os.Stdout, os.Stderr) }

func runAnchor(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, archiveUsage)
		fmt.Fprintln(stderr, `       seigo anchor publish [--file <log>] [--url <https://...>] [--new-log] [--state <dir>] [--dsn <dsn>]
       seigo anchor prove <run-id> [--state <dir>] [--dsn <dsn>]   (prints the anchor proof of the run's events)
       seigo anchor check <log>... --key-history <keys.json> | --key <signing.pub>`)
		return exitUsage
	}
	if len(args) == 0 {
		return usage()
	}
	if args[0] == "export" || args[0] == "prune" {
		return runArchive(args, stdout, stderr)
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("anchor "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	state := fs.String("state", "", "shared state directory")
	dsn := fs.String("dsn", "", "PostgreSQL DSN (or set SEIGO_DSN)")
	file := fs.String("file", "", "publish: anchor log to append to")
	target := fs.String("url", "", "publish: HTTPS URL that keeps each record")
	fresh := fs.Bool("new-log", false, "publish: start a new log, after a backup was restored; it needs a new file")
	var trusted verifyKeys
	fs.Var(&trusted, "key", "check: public key that you trust (repeatable)")
	historyFile := fs.String("key-history", "", "check: key history that you trust")
	rest, err := parseAround(fs, args[1:])
	if err != nil {
		return exitUsage
	}
	ctx := context.Background()
	switch args[0] {
	case "check":
		if len(rest) == 0 {
			return usage()
		}
		keys, err := trusted.keyring(*historyFile)
		if err != nil {
			return fail(err)
		}
		if keys == nil {
			return usage()
		}
		return checkAnchorLog(rest, keys, stdout, stderr)
	case "publish", "prove":
		if (args[0] == "publish") == (*file == "" && *target == "") || (args[0] == "prove") != (len(rest) == 1) || len(rest) > 1 {
			return usage()
		}
		dir := statedir.Resolve(workDir(), resolveStateFlag(*state)).Dir
		be, _, err := store.OpenBackend(ctx, dir, resolveDSNFlag(*dsn))
		if err != nil {
			return fail(err)
		}
		defer func() { _ = be.Close() }()
		if args[0] == "prove" {
			events, err := be.ListEvents(ctx, rest[0])
			if err != nil {
				return fail(err)
			}
			if len(events) == 0 {
				return fail(fmt.Errorf("run %s has no events", rest[0]))
			}
			var hashes []string
			for _, ev := range events {
				hashes = append(hashes, ev.EventHash)
			}
			p, err := store.ProveAnchored(ctx, be, hashes)
			if err != nil {
				return fail(err)
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(p); err != nil {
				return fail(err)
			}
			return 0
		}
		id, _, err := openIdentity(dir)
		if err != nil {
			return fail(err)
		}
		anchors, err := newAnchors(dir, id, *file, *target)
		if err != nil {
			return fail(err)
		}
		if *fresh {
			if err := store.NewEpochLog(ctx, be); err != nil {
				return fail(err)
			}
		}
		for _, a := range anchors {
			head, err := notify.PublishAnchors(ctx, be, id, a, time.Now())
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "%s holds %d epochs of %s, up to %s\n", a.Name(), head.Epoch, head.Scope, head.Digest)
		}
		return 0
	}
	return usage()
}

// newAnchors returns the anchors that the operator named. A file must be outside of
// the state directory: whoever restores or deletes that must not take it along.
func newAnchors(stateDir string, id *proof.Identity, file, target string) ([]notify.Anchor, error) {
	var out []notify.Anchor
	if file != "" {
		if err := outsideOf(stateDir, file); err != nil {
			return nil, fmt.Errorf("the anchor file: %w", err)
		}
		keys, err := proof.ServerKeyring(stateDir, id)
		if err != nil {
			return nil, err
		}
		out = append(out, &notify.FileAnchor{Path: file, Keys: keys})
	}
	if target != "" {
		a, err := notify.NewWebhookAnchor(id, target, time.Now)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// runAnchors publishes to the anchors until ctx ends, and once more then. An anchor
// that does not answer holds back nothing else. Each failure is logged and counted.
func runAnchors(ctx context.Context, be store.Backend, id *proof.Identity, anchors []notify.Anchor, every time.Duration, log *slog.Logger, count *metrics.Registry) {
	publish := func(ctx context.Context, last bool) {
		for _, a := range anchors {
			if !last && ctx.Err() != nil {
				return // it stops, and the last round begins with all of them
			}
			if _, err := notify.PublishAnchors(ctx, be, id, a, time.Now()); err != nil {
				count.AlertFailed(metrics.Anchor, false)
				log.Error("new events are not anchored", "anchor", a.Name(), "error", err)
			}
		}
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		publish(ctx, false)
		select {
		case <-tick.C:
		case <-ctx.Done():
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			publish(last, true)
			return
		}
	}
}

func checkAnchorLog(files []string, keys *proof.Keyring, stdout, stderr io.Writer) int {
	log, err := openAnchorLog(files, keys, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ANCHOR LOG REFUSED: %v\n", err)
		return 1
	}
	head := log.Head()
	fmt.Fprintf(stdout, "ANCHOR LOG VERIFIED\n  Log:    %s\n  Epochs: %d\n  Head:   %s\n", oneLine(head.Scope), head.Epoch, head.Digest)
	return 0
}

// openAnchorLog joins the logs in files, which can be copies from several places,
// and verifies them.
func openAnchorLog(files []string, keys *proof.Keyring, warnings io.Writer) (*proof.AnchorLog, error) {
	var recs []proof.AnchorRecord
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		got, skipped, err := proof.ReadAnchorLog(f)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if skipped > 0 {
			fmt.Fprintf(warnings, "warning: %s has %d lines that are no record\n", path, skipped)
		}
		recs = slices.Concat(recs, got)
	}
	return keys.VerifyAnchorLog(recs)
}

// openAnchored verifies the anchor logs and what a proof file says is in them.
func openAnchored(logs []string, proofFile string, keys *proof.Keyring, warnings io.Writer) (*proof.Anchored, error) {
	log, err := openAnchorLog(logs, keys, warnings)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(proofFile)
	if err != nil {
		return nil, err
	}
	var p proof.AnchorProof
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, errors.New("the anchor proof is no JSON of seigo anchor prove")
	}
	return log.VerifyProof(p)
}
