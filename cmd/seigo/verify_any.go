package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/witness"
)

// verifyKeys is the --key flag of seigo verify. The same key signs events and
// witnesses, but their formats give it different IDs.
type verifyKeys struct {
	files keyFiles
	pins  witnessPins
	paths []string
}

func (k *verifyKeys) String() string { return "" }

func (k *verifyKeys) Set(v string) error {
	if k.pins == nil {
		k.pins = witnessPins{}
	}
	if _, err := os.Stat(v); err != nil && strings.Contains(v, "=") {
		return k.pins.Set(v)
	}
	if err := k.files.Set(v); err != nil {
		return err
	}
	k.paths = append(k.paths, v)
	return nil
}

// events returns the keys by the ID that events carry.
func (k *verifyKeys) events() keyFiles {
	out := keyFiles{}
	for id, pub := range k.files {
		out[id] = pub
	}
	for _, pub := range k.pins {
		out[proof.KeyIDFor(pub)] = pub
	}
	return out
}

// keyring returns what the caller trusts: the pinned keys, or the key history in a
// file. It is nil if there is neither.
func (k *verifyKeys) keyring(historyFile string) (*proof.Keyring, error) {
	if historyFile == "" {
		var pubs []ed25519.PublicKey
		for _, pub := range k.events() {
			pubs = append(pubs, pub)
		}
		if len(pubs) == 0 {
			return nil, nil
		}
		return proof.TrustEd25519(pubs...), nil
	}
	if len(k.files)+len(k.pins) > 0 {
		return nil, errors.New("give --key or --key-history, not both")
	}
	raw, err := os.ReadFile(historyFile)
	if err != nil {
		return nil, err
	}
	h, err := proof.ParseKeyHistory(raw)
	if err != nil {
		return nil, err
	}
	// A witness and a receipt have one signature and no place in an anchor log, so
	// a compromised key counts for neither.
	k.pins = witnessPins{}
	for _, pub := range h.SafeKeys() {
		k.pins[witness.KeyID(pub)] = pub
	}
	return h.Keyring()
}

// verify checks what is not a proof bundle.
func (k *verifyKeys) verify(v *verification, kind, file string, ring *proof.Keyring, requireTerminal bool) int {
	switch kind {
	case kindProbePack:
		if ring != nil {
			fmt.Fprintln(v.stderr, "error: a probe pack is tried on lying answers and has no signature; its attestation is checked when seigo.yaml is loaded")
			return 2
		}
		return runProbeCmd([]string{"verify", file}, v.stdout, v.stderr)
	case kindAnchorLog:
		if ring == nil {
			v.missing = []string{"--key"}
			fmt.Fprintln(v.stderr, "error: an anchor log needs a --key or --key-history that you got from the operator")
			return 2
		}
		return checkAnchorLog([]string{file}, ring, v.stdout, v.stderr)
	case kindExecutionReceipt:
		if ring == nil {
			v.missing = []string{"--key"}
			fmt.Fprintln(v.stderr, "error: --require-terminal needs a --key or --key-history that you got from the operator")
			return 2
		}
		return verifyReceipt(file, k.events(), requireTerminal, v.stdout, v.stderr)
	case "receipt":
		if len(k.paths) != 1 || len(k.pins) > 0 {
			v.missing = []string{"--key"}
			fmt.Fprintln(v.stderr, "error: a shadow receipt needs one --key <signing.pub>")
			return 2
		}
		return checkShadowReceipt(k.paths[0], file, false, v.stdout, v.stderr)
	}
	return verifyWitness(file, k.witnessPins(), false, v.stdout, v.stderr)
}

// verifyAnchored checks the witness of a run against an anchor log.
func (k *verifyKeys) verifyAnchored(v *verification, data []byte, bundleFile string, ring *proof.Keyring, anchored *proof.Anchored) int {
	raw, err := os.ReadFile(bundleFile)
	var b proof.Bundle
	if err == nil {
		err = json.Unmarshal(raw, &b)
	}
	if err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: %s: %v\n", bundleFile, err)
		return 1
	}
	r, epoch, err := witness.VerifyAnchored(data, k.witnessPins(), b, ring, anchored)
	if err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(v.stdout, "WITNESS VERIFIED AND ANCHORED\n  Run ID:          %s\n  Finality:        %s\n  Last Epoch:      %d\n", oneLine(r.RunID), oneLine(fmt.Sprint(r.Finality)), epoch)
	return 0
}

func (k *verifyKeys) witnessPins() witnessPins {
	pins := witnessPins{}
	for id, pub := range k.pins {
		pins[id] = pub
	}
	for _, pub := range k.files {
		pins[witness.KeyID(pub)] = pub
	}
	return pins
}

const (
	kindExecutionReceipt = "execution receipt"
	kindAnchorLog        = "anchor log"
	kindProbePack        = "probe pack"
)

var probePackLine = regexp.MustCompile(`(?m)^schema:\s*["']?seigo\.probe-pack\.v`)

// evidenceKind tells what a file claims to be: "witness", "receipt" of a shadow
// session (or a session with one), one of the kinds above, or "proof". The check
// that follows does not trust it.
func evidenceKind(raw []byte) string {
	if probePackLine.Match(raw) {
		return kindProbePack
	}
	if recs, _, err := proof.ReadAnchorLog(bytes.NewReader(raw)); err == nil && len(recs) > 0 {
		return kindAnchorLog
	}
	var top struct {
		SchemaVersion string          `json:"schema_version"`
		Schema        string          `json:"schema"`
		Type          string          `json:"_type"`
		PayloadType   string          `json:"payloadType"`
		Receipt       json.RawMessage `json:"receipt"`
		App           string          `json:"app"`
	}
	switch _ = json.Unmarshal(raw, &top); {
	case top.Schema == witness.Schema, top.Type != "", top.PayloadType != "":
		return "witness"
	case top.Schema == shadow.ReceiptSchema, len(top.Receipt) > 0 && top.App != "":
		return "receipt"
	case top.SchemaVersion == protocol.ReceiptSchemaVersion:
		return kindExecutionReceipt
	}
	return "proof"
}

// pinOf renders a key as seigo witness key and --key do.
func pinOf(pub []byte) string {
	return witness.KeyID(pub) + "=" + base64.StdEncoding.EncodeToString(pub)
}
