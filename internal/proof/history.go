package proof

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// KeyHistorySchema versions KeyHistory.
const KeyHistorySchema = "seigo.key-history.v1"

var (
	// ErrUntrustedKey: a record names a key that the caller did not pin.
	ErrUntrustedKey = errors.New("proof: untrusted key")
	// ErrKeyCompromised: a record is signed by a key that somebody else had, and
	// nothing shows that it is older than that.
	ErrKeyCompromised = errors.New("proof: signed by a compromised key")
)

// Checkpoint names one epoch root of an anchor log, and with it all before it.
type Checkpoint struct {
	Scope  string `json:"scope"`
	Epoch  uint64 `json:"epoch"`
	Digest string `json:"digest"`
}

// KeyRecord is one version of a server's signing key.
type KeyRecord struct {
	Version   int    `json:"version"`
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	PublicKey []byte `json:"public_key"`
	CreatedAt string `json:"created_at,omitempty"`
	// RetiredAt says when the next version took over. It is there to read: a
	// retired key still verifies what it signed.
	RetiredAt string `json:"retired_at,omitempty"`
	// CompromisedAt is the earliest time at which somebody else may have had the
	// key. What the key signed counts only if it says that it is older, and if it
	// is in an epoch up to Checkpoint. The signature alone cannot show the time:
	// a thief writes any time into a record.
	CompromisedAt string      `json:"compromised_at,omitempty"`
	Checkpoint    *Checkpoint `json:"checkpoint,omitempty"`
}

// KeyHistory lists every key that a server has signed with, the oldest first. It
// has no signature: whoever verifies pins the file, as they would a public key, and
// gets it from the operator and not from the server.
type KeyHistory struct {
	Schema string      `json:"schema"`
	Keys   []KeyRecord `json:"keys"`
}

// ParseKeyHistory reads and checks a history.
func ParseKeyHistory(data []byte) (KeyHistory, error) {
	var h KeyHistory
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		return KeyHistory{}, fmt.Errorf("read the key history: %w", err)
	}
	if dec.More() {
		return KeyHistory{}, errors.New("the key history has text after its end")
	}
	return h, h.validate()
}

func (h KeyHistory) validate() error {
	if h.Schema != KeyHistorySchema {
		return fmt.Errorf("unsupported key history schema %q (expected %q)", h.Schema, KeyHistorySchema)
	}
	if len(h.Keys) == 0 {
		return errors.New("the key history is empty")
	}
	seen := map[string]bool{}
	for i, k := range h.Keys {
		if k.Version != i+1 {
			return fmt.Errorf("key history: position %d holds version %d", i+1, k.Version)
		}
		v, err := NewVerifier(k.Algorithm, k.PublicKey)
		if err != nil {
			return fmt.Errorf("key history: version %d: %w", k.Version, err)
		}
		if v.KeyID() != k.KeyID || seen[k.KeyID] {
			return fmt.Errorf("key history: version %d: key_id %q is not that of its public key, or is there twice", k.Version, k.KeyID)
		}
		seen[k.KeyID] = true
		for _, at := range []string{k.CreatedAt, k.RetiredAt, k.CompromisedAt} {
			if _, err := time.Parse(time.RFC3339Nano, at); at != "" && err != nil {
				return fmt.Errorf("key history: version %d: %w", k.Version, err)
			}
		}
		if (k.RetiredAt == "") != (i == len(h.Keys)-1) {
			return fmt.Errorf("key history: version %d: the last key, and only that one, is in use", k.Version)
		}
		if c := k.Checkpoint; c != nil && (k.CompromisedAt == "" || c.Scope == "" || c.Epoch == 0 || !isDigest(c.Digest)) {
			return fmt.Errorf("key history: version %d: malformed checkpoint", k.Version)
		}
	}
	return nil
}

// Add returns the history with a new current key. The one before it retires at.
// A key that was there before cannot come back.
func (h KeyHistory) Add(v Verifier, public []byte, at time.Time) (KeyHistory, error) {
	now := at.UTC().Format(time.RFC3339)
	h.Schema, h.Keys = KeyHistorySchema, slices.Clone(h.Keys)
	if n := len(h.Keys); n > 0 {
		h.Keys[n-1].RetiredAt = now
	}
	h.Keys = append(h.Keys, KeyRecord{Version: len(h.Keys) + 1, KeyID: v.KeyID(), Algorithm: v.Algorithm(), PublicKey: public, CreatedAt: now})
	return h, h.validate()
}

// Compromised returns the history with keyID marked. A second mark can only move
// the time and the checkpoint back.
func (h KeyHistory) Compromised(keyID string, at time.Time, c *Checkpoint) (KeyHistory, error) {
	h.Keys = slices.Clone(h.Keys)
	i := slices.IndexFunc(h.Keys, func(k KeyRecord) bool { return k.KeyID == keyID })
	if i < 0 {
		return KeyHistory{}, fmt.Errorf("the key history has no key %q", keyID)
	}
	k := &h.Keys[i]
	if k.CompromisedAt != "" {
		was, err := time.Parse(time.RFC3339Nano, k.CompromisedAt)
		if err != nil {
			return KeyHistory{}, err
		}
		if at.After(was) || c != nil && (k.Checkpoint == nil || c.Scope != k.Checkpoint.Scope || c.Epoch > k.Checkpoint.Epoch) {
			return KeyHistory{}, fmt.Errorf("%s is marked as compromised at %s already, and a mark can only move back", keyID, k.CompromisedAt)
		}
	}
	k.CompromisedAt, k.Checkpoint = at.UTC().Format(time.RFC3339Nano), c
	return h, h.validate()
}

// SafeKeys returns the Ed25519 keys that were not compromised, by their key IDs.
func (h KeyHistory) SafeKeys() map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for _, k := range h.Keys {
		if k.CompromisedAt == "" && k.Algorithm == AlgEd25519 {
			out[k.KeyID] = ed25519.PublicKey(k.PublicKey)
		}
	}
	return out
}

// Current is the key in use.
func (h KeyHistory) Current() KeyRecord {
	if len(h.Keys) == 0 {
		return KeyRecord{}
	}
	return h.Keys[len(h.Keys)-1]
}

// Keyring returns the keys of the history to verify with.
func (h KeyHistory) Keyring() (*Keyring, error) {
	if err := h.validate(); err != nil {
		return nil, err
	}
	r := &Keyring{keys: map[string]ringKey{}}
	for _, k := range h.Keys {
		v, err := NewVerifier(k.Algorithm, k.PublicKey)
		if err != nil {
			return nil, err
		}
		key := ringKey{v: v, version: k.Version, checkpoint: k.Checkpoint}
		if k.CompromisedAt != "" {
			if key.compromised, err = time.Parse(time.RFC3339Nano, k.CompromisedAt); err != nil {
				return nil, err
			}
		}
		r.keys[k.KeyID] = key
	}
	return r, nil
}

// Keyring holds the keys that a caller trusts. It is never filled from the record
// that it verifies. The nil Keyring trusts nothing.
type Keyring struct{ keys map[string]ringKey }

type ringKey struct {
	v Verifier
	// version orders the keys of one history. It is 0 for a key that was pinned
	// by itself.
	version     int
	compromised time.Time // zero for a good key
	checkpoint  *Checkpoint
}

// Trust returns a keyring of keys whose order is not known.
func Trust(vs ...Verifier) *Keyring {
	r := &Keyring{keys: map[string]ringKey{}}
	for _, v := range vs {
		r.keys[v.KeyID()] = ringKey{v: v}
	}
	return r
}

// TrustEd25519 is Trust for Ed25519 keys. A key of the wrong size is left out, so
// nothing verifies with it.
func TrustEd25519(pubs ...ed25519.PublicKey) *Keyring {
	var vs []Verifier
	for _, pub := range pubs {
		if v, err := newEd25519Verifier(pub); err == nil {
			vs = append(vs, v)
		}
	}
	return Trust(vs...)
}

// Len is the number of keys.
func (r *Keyring) Len() int {
	if r == nil {
		return 0
	}
	return len(r.keys)
}

func (r *Keyring) key(id string) (ringKey, error) {
	if r != nil {
		if k, ok := r.keys[id]; ok {
			return k, nil
		}
	}
	return ringKey{}, fmt.Errorf("%w: key_id %.100q", ErrUntrustedKey, id)
}

// verify checks a signature by a key that is not compromised.
func (r *Keyring) verify(keyID string, message []byte, signature string) error {
	k, err := r.key(keyID)
	if err != nil {
		return err
	}
	if !k.compromised.IsZero() {
		return fmt.Errorf("%w: %s, since %s", ErrKeyCompromised, keyID, k.compromised.Format(time.RFC3339))
	}
	return verify64(k.v, message, signature)
}

// admit decides whether ev may count although somebody else had its key.
// anchored says which events are in the anchor log.
func (k ringKey) admit(ev Event, anchored *Anchored) error {
	if k.compromised.IsZero() {
		return nil
	}
	at, err := time.Parse(time.RFC3339Nano, ev.TimestampUTC)
	if err != nil || !at.Before(k.compromised) {
		return fmt.Errorf("%w: %s, and the event is not older than %s", ErrKeyCompromised, ev.KeyID, k.compromised.Format(time.RFC3339))
	}
	if !anchored.before(ev.EventHash, k.checkpoint) {
		return fmt.Errorf("%w: %s, and no anchored epoch up to the checkpoint of the key has the event", ErrKeyCompromised, ev.KeyID)
	}
	return nil
}

func isDigest(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// canonical64 says whether s is the one spelling of its bytes in base64.
func canonical64(s string) bool {
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && base64.StdEncoding.EncodeToString(raw) == s
}
