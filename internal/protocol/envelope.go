package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrAmbiguousEnvelope is returned for a JSON-RPC message whose meaning
// depends on the parser: an object with a duplicate key, or with two keys
// that differ only in case.
//
// Go's encoding/json matches struct fields case-insensitively and keeps the
// last duplicate, while many MCP servers match keys exactly. A message with
// such keys can be classified as one tool by Seigo and executed as another by
// the downstream server, so it is rejected before classification.
var ErrAmbiguousEnvelope = errors.New("protocol: ambiguous JSON-RPC envelope")

const maxEnvelopeDepth = 128

// CheckEnvelopeKeys rejects data unless every object in it has keys that are
// unique under exact comparison and under the case folding Go's encoding/json
// applies when matching struct fields.
func CheckEnvelopeKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkEnvelopeValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data", ErrAmbiguousEnvelope)
	}
	return nil
}

func checkEnvelopeValue(dec *json.Decoder, depth int) error {
	if depth > maxEnvelopeDepth {
		return fmt.Errorf("%w: nesting too deep", ErrAmbiguousEnvelope)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]string{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
			}
			k, _ := kt.(string)
			f := foldEnvelopeKey(k)
			if prev, dup := seen[f]; dup {
				return fmt.Errorf("%w: object keys %q and %q collide", ErrAmbiguousEnvelope, prev, k)
			}
			seen[f] = k
			if err := checkEnvelopeValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token() // '}'
	case json.Delim('['):
		for dec.More() {
			if err := checkEnvelopeValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token() // ']'
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAmbiguousEnvelope, err)
	}
	return nil
}

// foldEnvelopeKey folds ASCII letters to lower case and maps the two
// non-ASCII code points that Go's case-insensitive field matching treats as
// ASCII letters: KELVIN SIGN (U+212A) to "k" and LATIN SMALL LETTER LONG S
// (U+017F) to "s".
func foldEnvelopeKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		switch {
		case r >= 'A' && r <= 'Z':
			r += 'a' - 'A'
		case r == 'K':
			r = 'k'
		case r == 'ſ':
			r = 's'
		}
		b.WriteRune(r)
	}
	return b.String()
}
