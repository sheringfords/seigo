package canonjson

import (
	"bytes"
	"encoding/json"
)

// Legacy returns the canonical form that Seigo used before it had RFC 8785: the
// members sorted by their UTF-8 bytes, numbers as encoding/json spells them, and
// the string escapes of encoding/json without those for HTML.
//
// Signed events, receipts, leases and the hashes of inputs and identities have this
// form, and the format version that they name fixes it: with another form, every
// ledger and receipt that exists would stop verifying, here and in the verifiers in
// Python and Node. Nothing new may use it. TestOneCanonicalJSON lists who does.
func Legacy(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return legacyForm.encode(generic)
}

func writeLegacyText(b *bytes.Buffer, s string) error {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return err
	}
	b.Truncate(b.Len() - 1) // the newline
	return nil
}

// LegacyArguments returns the form that the digest of a signed IFC exception
// covers: encoding/json with its escapes for HTML. A stored exception names such a
// digest, so the form stays. Nothing new may use it.
func LegacyArguments(v any) ([]byte, error) { return json.Marshal(v) }
