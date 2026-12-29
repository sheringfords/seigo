package proof

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// An algorithm is a name and a way to read a public key. The key ID begins with the
// name, and the ID is part of what is signed, so a signature of one algorithm is
// never taken for one of another.
//
// The formats that use this are events, epoch roots, epoch heads, leases and
// revocation lists. seigo.execution-witness.v1 does not, and never will: it is
// Ed25519 only.

// algorithms is filled before main and only read after that.
var algorithms = map[string]func(public []byte) (Verifier, error){AlgEd25519: newEd25519Verifier}

// registerAlgorithm adds an algorithm. Call it from init only.
func registerAlgorithm(name string, open func(public []byte) (Verifier, error)) {
	if _, ok := algorithms[name]; ok || name == "" || strings.Contains(name, ":") {
		panic("proof: algorithm " + name + " is registered twice or has a bad name")
	}
	algorithms[name] = open
}

// Algorithms lists what this build can verify.
func Algorithms() []string {
	var out []string
	for name := range algorithms {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// NewVerifier returns the verifier of a public key in the raw encoding of its
// algorithm.
func NewVerifier(algorithm string, public []byte) (Verifier, error) {
	open, ok := algorithms[algorithm]
	if !ok {
		return nil, fmt.Errorf("%w: %.40q; this build knows %s", ErrAlgorithm, algorithm, strings.Join(Algorithms(), ", "))
	}
	return open(public)
}

// keyIDOf names a key of any algorithm but Ed25519, whose IDs are older and
// shorter (KeyIDFor).
func keyIDOf(algorithm string, public []byte) string {
	sum := sha256.Sum256(public)
	return algorithm + ":" + hex.EncodeToString(sum[:])
}

var errBadSignature = errors.New("proof: the signature does not verify")

type ed25519Verifier struct {
	pub ed25519.PublicKey
	id  string
}

func newEd25519Verifier(public []byte) (Verifier, error) {
	if len(public) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("proof: an Ed25519 public key has %d bytes, not %d", ed25519.PublicKeySize, len(public))
	}
	pub := ed25519.PublicKey(slices.Clone(public))
	return ed25519Verifier{pub, KeyIDFor(pub)}, nil
}

func (ed25519Verifier) Algorithm() string { return AlgEd25519 }
func (v ed25519Verifier) KeyID() string   { return v.id }

func (v ed25519Verifier) Verify(message, signature []byte) error {
	if !ed25519.Verify(v.pub, message, signature) {
		return errBadSignature
	}
	return nil
}

// verify64 checks a signature in base64, of which it takes one spelling only.
func verify64(v Verifier, message []byte, signature string) error {
	raw, err := base64.StdEncoding.Strict().DecodeString(signature)
	if err != nil || strings.ContainsAny(signature, "\r\n") {
		return errors.New("proof: the signature is not base64")
	}
	return v.Verify(message, raw)
}
