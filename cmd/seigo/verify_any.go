package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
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

// verify checks an Execution Witness or a shadow receipt.
func (k *verifyKeys) verify(kind, file string) int {
	if kind == "receipt" {
		if len(k.paths) != 1 || len(k.pins) > 0 {
			fmt.Fprintln(os.Stderr, "error: a shadow receipt needs one --key <signing.pub>")
			return 2
		}
		return checkShadowReceipt(k.paths[0], file, false, os.Stdout, os.Stderr)
	}
	pins := witnessPins{}
	for id, pub := range k.pins {
		pins[id] = pub
	}
	for _, pub := range k.files {
		pins[witness.KeyID(pub)] = pub
	}
	return verifyWitness(file, pins, false, os.Stdout, os.Stderr)
}

// evidenceKind tells what a file claims to be: "witness", "receipt" (or a
// session with one) or "proof". The check that follows does not trust it.
func evidenceKind(raw []byte) string {
	var top struct {
		Schema      string          `json:"schema"`
		Type        string          `json:"_type"`
		PayloadType string          `json:"payloadType"`
		Receipt     json.RawMessage `json:"receipt"`
		App         string          `json:"app"`
	}
	switch _ = json.Unmarshal(raw, &top); {
	case top.Schema == witness.Schema, top.Type != "", top.PayloadType != "":
		return "witness"
	case top.Schema == shadow.ReceiptSchema, len(top.Receipt) > 0 && top.App != "":
		return "receipt"
	}
	return "proof"
}

// pinOf renders a key as seigo witness key and --key do.
func pinOf(pub []byte) string {
	return witness.KeyID(pub) + "=" + base64.StdEncoding.EncodeToString(pub)
}
