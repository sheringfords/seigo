package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func operatorJSON(method, base, path string, body any) int {
	raw, err := json.Marshal(body)
	if err != nil {
		return txFail(err)
	}
	req, err := http.NewRequest(method, strings.TrimRight(base, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return txFail(err)
	}
	req.Header.Set("Authorization", "Bearer "+os.Getenv("SEIGO_TOKEN"))
	req.Header.Set("Content-Type", "application/json")
	resp, err := directClient(20 * time.Second).Do(req)
	if err != nil {
		return txFail(fmt.Errorf("operator server unavailable"))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return txFail(fmt.Errorf("operator request refused (HTTP %d)", resp.StatusCode))
	}
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return txFail(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		return txFail(err)
	}
	txPrint(out)
	return 0
}
func cmdManifest(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: seigo manifest <show|diff|approve> <target> [--digest <tm1:digest>] [--server <url> | --state <dir>]")
		return 2
	}
	sub, target := args[0], args[1]
	if sub != "show" && sub != "diff" && sub != "approve" {
		return 2
	}
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	base := fs.String("server", "", "operator HTTP server; SEIGO_TOKEN authenticates")
	state := fs.String("state", "", "local state directory (its owner is the local operator)")
	digest := fs.String("digest", "", "exact reviewed observed digest")
	if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
		return 2
	}
	if sub == "approve" && *digest == "" {
		fmt.Fprintln(os.Stderr, "approve requires --digest from a reviewed show or diff")
		return 2
	}
	if *base != "" {
		method, path := http.MethodGet, "/v1/manifests/"+url.PathEscape(target)
		var body any
		if sub == "approve" {
			method = http.MethodPost
			path += "/approve"
			body = map[string]string{"digest": *digest}
		}
		return operatorJSON(method, *base, path, body)
	}
	dir := config.ResolveStateDir(workDir(), resolveStateFlag(*state)).Dir
	be, _, err := store.OpenBackend(context.Background(), dir, "")
	if err != nil {
		return txFail(err)
	}
	defer be.Close()
	st, err := admission.ReadManifest(context.Background(), be, target)
	if err == nil && sub == "approve" {
		err = confirmManifestApproval(target, *digest, st)
	}
	if err == nil && sub == "approve" {
		id, _, e := proof.LoadOrCreateIdentity(dir)
		if e != nil {
			return txFail(e)
		}
		st, err = admission.ApproveManifest(context.Background(), be, id, target, *digest, "local-operator")
	}
	if err != nil {
		return txFail(err)
	}
	if sub == "diff" {
		txPrint(map[string]any{"observed": st.Observed, "changes": st.Changes, "events": st.Events})
	} else {
		txPrint(st)
	}
	return 0
}

// manifestConfirmLen is how many hex digits of the digest a person types.
const manifestConfirmLen = 12

// confirmManifestApproval shows the reviewed change and asks a person at a
// terminal to type the start of the digest. Owning the state directory is not
// enough: an agent that runs as the same user could otherwise pin a manifest
// it was shown. There is no flag that skips this; an approval by a program
// needs a server (--server) and an operator token.
func confirmManifestApproval(target, digest string, st admission.ManifestState) error {
	in := approveTerminal()
	if in == nil {
		return errors.New("a person has to confirm this manifest approval at a terminal; there is no flag to skip it. An approval by a program needs a server (--server) and an operator token")
	}
	if st.Observed == nil || st.Observed.Digest != digest || !st.Complete {
		return admission.ErrManifestDrift
	}
	hexDigits := strings.TrimPrefix(digest, "tm1:")
	if len(hexDigits) < manifestConfirmLen {
		return admission.ErrManifestDrift
	}
	approved := "none"
	if st.Approved != nil {
		approved = st.Approved.Digest
	}
	// Definitions come from the downstream server: quoted, they cannot write
	// to the screen.
	fmt.Printf("Target:      %+q\nApproved:    %s\nObserved:    %s\nChanges:     %d\n", target, approved, digest, len(st.Changes))
	for _, c := range st.Changes {
		fmt.Printf("  tool %+q\n    before: %+q\n    after:  %+q\n", c.Name, string(c.Before), string(c.After))
	}
	if st.Approved == nil {
		for _, name := range slices.Sorted(maps.Keys(st.Observed.Tools)) {
			fmt.Printf("  tool %+q: %+q\n", name, string(st.Observed.Tools[name]))
		}
	}
	fmt.Printf("Type the first %d characters after tm1: of the observed digest to approve: ", manifestConfirmLen)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" || strings.TrimSpace(line) != hexDigits[:manifestConfirmLen] {
		return errors.New("not approved")
	}
	return nil
}

func cmdMemory(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: seigo memory <revoke|influence> <origin> [--server <url>]")
		return 2
	}
	sub, origin := args[0], args[1]
	if sub != "revoke" && sub != "influence" {
		return 2
	}
	fs := flag.NewFlagSet("memory", flag.ContinueOnError)
	base := fs.String("server", "http://127.0.0.1:7700", "operator HTTP server; SEIGO_TOKEN authenticates")
	if err := fs.Parse(args[2:]); err != nil || fs.NArg() != 0 {
		return 2
	}
	if sub == "revoke" {
		return operatorJSON(http.MethodPost, *base, "/v1/memory/revoke", map[string]string{"origin": origin})
	}
	return operatorJSON(http.MethodGet, *base, "/v1/memory/influence?origin="+url.QueryEscape(origin), nil)
}
